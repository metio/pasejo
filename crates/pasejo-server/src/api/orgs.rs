// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::{BTreeSet, HashMap};

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Append, Appended, Cosign, CreateOrg, Enrollment, EnrollmentRequest, EnrollmentStatus,
    Enrollments, ErrorCode, LogPage, Me, OrgCreation, OrgSummary, Proposal, Proposals,
    ScimTokenCreated, ScimTokens, ServerInfo, Users,
};
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::encoding::{Fixed, b64, random, sha256};
use pasejo_protocol::envelope::{Context, Envelope, verify_signature};
use pasejo_protocol::log::{Body, Entry, Rejection, Role};
use pasejo_protocol::policy::Protection;
use pasejo_server_core::log::cosign_proposal;
pub use pasejo_server_core::orgs::{MAX_ENTRY_SKEW, require_fresh};
use pasejo_server_core::storage::{Directory, LogStorage, MemberStorage, ScimStorage};

use crate::audit::{self, Event};
use crate::auth::flows::emergency_until;
use crate::auth::{Authed, OrgAccess, SessionKind, revoke_sessions_of_key};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};
use crate::{founding, users};

/// `GET /v1/server`
pub async fn server(State(state): State<AppState>) -> ApiResult<Json<ServerInfo>> {
    Ok(Json(ServerInfo {
        version: env!("CARGO_PKG_VERSION").to_owned(),
        checkpoint_key: Fixed(state.keys.checkpoint.ed25519.verifying_key().to_bytes()),
        checkpoint_endorsement: Some(state.keys.endorsement.clone()),
        oidc: state.oidc.is_some(),
        passkeys: state.passkeys.is_some(),
        break_glass: state.config.break_glass.enabled,
        emergency_until: emergency_until(&state).await?,
        policy: crate::policy::operator_settings(&state.config),
    }))
}

/// The organizations `user` belongs to or asked to join.
async fn orgs_of(state: &AppState, user: Id) -> ApiResult<Vec<OrgSummary>> {
    let pending = state.db.orgs_enrolling(user).await?;
    let mut orgs = Vec::new();
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if log.state().members.contains_key(&user) || pending.contains(&org.id) {
            orgs.push(org);
        }
    }
    Ok(orgs)
}

/// `GET /v1/me`
pub async fn me(State(state): State<AppState>, authed: Authed) -> ApiResult<Json<Me>> {
    let user = authed.user()?;
    let summary = users::summary(&state, user)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown user"))?;
    let org_creation = founding::verdict(&state, user, &summary.email).await?;
    Ok(Json(Me {
        user,
        name: summary.name,
        email: summary.email,
        machine: summary.machine,
        orgs: orgs_of(&state, user).await?,
        org_creation: Some(org_creation),
    }))
}

/// `POST /v1/orgs`
pub async fn create(
    State(state): State<AppState>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<OrgSummary>)> {
    let user = authed.user()?;
    let request: CreateOrg = authed.json()?;
    let email = users::summary(&state, user)
        .await?
        .map_or_else(String::new, |summary| summary.email);
    if founding::verdict(&state, user, &email).await? != OrgCreation::Allowed {
        audit::record(&state, Some(&authed.ctx), Event::denied("org.create")).await?;
        return Err(ApiError::forbidden("you may not create organizations"));
    }
    let entry: Entry = request.genesis.open()?;
    let Body::Genesis {
        founder, device, ..
    } = &entry.body
    else {
        return Err(ApiError::bad_request("the first entry must be a genesis"));
    };
    if *founder != user || !authed.session.speaks_for(device) {
        return Err(ApiError::forbidden(
            "the genesis must name your user and this device",
        ));
    }
    crate::policy::admit_genesis(&entry, &crate::policy::operator(&state.config))?;
    if let Err(error) = crate::plans::require_org_slot(&state, user).await {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::denied("org.create").detail(error.message.clone()),
        )
        .await?;
        return Err(error);
    }
    let log = state
        .logs
        .create(&state.db, request.genesis, state.now())
        .await?;
    let org = log.state().org;
    crate::plans::assign_default(&state, org).await?;
    authed.ctx.set_device(Some(device.id));
    audit::record(&state, Some(&authed.ctx), Event::ok("org.create").org(org)).await?;
    Ok((
        StatusCode::CREATED,
        Json(OrgSummary {
            id: org,
            name: log.state().name.clone(),
        }),
    ))
}

/// `GET /v1/orgs/{org}/log`
pub async fn log(
    State(state): State<AppState>,
    Path(org): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<LogPage>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load_any_version(&state, &authed, org).await?;
    let allowed = access.device.is_some()
        || access.role.is_some()
        || match access.user {
            Some(user) => state.db.has_enrollment(org, user).await?,
            None => false,
        };
    if !allowed {
        return Err(ApiError::forbidden("you are not part of this organization"));
    }
    let since: Option<u64> = query.get("since").and_then(|since| since.parse().ok());
    let entries = access.log.entries();
    let start = since.map_or(0, |since| usize::try_from(since + 1).unwrap_or(usize::MAX));
    Ok(Json(LogPage {
        entries: entries.get(start..).unwrap_or_default().to_vec(),
    }))
}

/// Applies what the server does beyond storing an accepted entry.
async fn after_append(state: &AppState, org: Id, entry: &Entry) -> ApiResult<()> {
    match &entry.body {
        Body::DeviceAdd { device } => {
            state.db.delete_enrollment(org, device.id).await?;
        }
        Body::DeviceRevoke { device } => {
            let log = state.logs.get(&state.db, org).await?;
            if let Some(revoked) = log.state().devices.get(device) {
                revoke_sessions_of_key(state, &revoked.record.signing_key).await?;
            }
        }
        Body::MemberRole { user, role } => {
            state.db.delete_join_request(org, *user).await?;
            if role.role().is_none() {
                let log = state.logs.get(&state.db, org).await?;
                for device in log
                    .state()
                    .devices
                    .values()
                    .filter(|device| device.record.user == *user)
                {
                    revoke_sessions_of_key(state, &device.record.signing_key).await?;
                }
            }
        }
        Body::StoreCreate { store } => {
            state.db.create_store(org, *store, entry.time).await?;
        }
        _ => {}
    }
    Ok(())
}

async fn append_entry(
    state: &AppState,
    authed: &Authed,
    org: Id,
    envelope: Envelope,
) -> ApiResult<Appended> {
    let entry: Entry = envelope.open()?;
    let kind = crate::policy::describe(&entry.body);
    let store = entry.body.store();
    let admitted = match crate::policy::admit_network(&entry, authed.ctx.ip) {
        Ok(()) => crate::policy::admit_machine(state, &entry).await,
        Err(error) => Err(error),
    };
    let admitted = match admitted {
        Ok(()) => admit_paper(state, authed, org, &entry).await,
        Err(error) => Err(error),
    };
    let admitted = match admitted {
        Ok(()) if matches!(entry.body, Body::DeviceAdd { .. }) => {
            match state.logs.get(&state.db, org).await {
                Ok(log) => crate::policy::admit_attestation(state, &log, &entry),
                Err(error) => Err(error),
            }
        }
        other => other,
    };
    let admitted = match admitted {
        Ok(()) => match state.logs.get(&state.db, org).await {
            Ok(log) => crate::plans::admit_entry(state, &log, &entry.body).await,
            Err(error) => Err(error),
        },
        Err(error) => Err(error),
    };
    let result = match admitted {
        Ok(()) => {
            state
                .logs
                .append(
                    &state.db,
                    org,
                    envelope,
                    &crate::policy::operator(&state.config),
                )
                .await
        }
        Err(error) => Err(error),
    };
    let mut event = match &result {
        Ok(_) => Event::ok("log.append"),
        Err(error) => Event::denied("log.append").detail(error.message.clone()),
    }
    .org(org);
    event.detail = Some(
        event
            .detail
            .map_or_else(|| kind.clone(), |detail| format!("{kind}: {detail}")),
    );
    if let Some(store) = store {
        event = event.store(store);
    }
    audit::record(state, Some(&authed.ctx), event).await?;
    let (_, seq, head) = result?;
    after_append(state, org, &entry).await?;
    Ok(Appended { seq, head })
}

/// What paper devices and their sessions may append beyond the log's own
/// rules. A paper device is enrolled from a person's session, never from a
/// machine, emergency or paper session, so its key never travelled through
/// a sign-in. A paper session adds only a device its user enrolled through
/// a sign-in of their own, exactly as enrolled, so the key file alone
/// cannot bring in a device of whoever holds it; it revokes devices, which
/// the log limits to its own user's.
async fn admit_paper(state: &AppState, authed: &Authed, org: Id, entry: &Entry) -> ApiResult<()> {
    let paper_session = authed.session.kind == SessionKind::Paper;
    match &entry.body {
        Body::DeviceAdd { device } if device.is_paper() => {
            if authed.session.kind == SessionKind::Person {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "paper devices are added from a person's own session",
                ))
            }
        }
        Body::DeviceAdd { device } if paper_session => {
            let enrolled = pending_enrollments(state, org)
                .await?
                .into_iter()
                .any(|enrollment| enrollment.device == *device);
            if enrolled {
                Ok(())
            } else {
                Err(ApiError::forbidden(
                    "a paper device adds only a device its user enrolled",
                ))
            }
        }
        Body::DeviceAdd { .. } | Body::DeviceRevoke { .. } => Ok(()),
        _ if paper_session => Err(ApiError::forbidden(
            "a paper device's session may not do this",
        )),
        _ => Ok(()),
    }
}

/// `POST /v1/orgs/{org}/log`
pub async fn append(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Appended>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?;
    let request: Append = authed.json()?;
    let entry: Entry = request.entry.open()?;
    require_fresh(entry.time, state.now())?;
    if entry.author != device.id {
        return Err(ApiError::forbidden(
            "entries must be authored by this device",
        ));
    }
    Ok(Json(
        append_entry(&state, &authed, org, request.entry).await?,
    ))
}

/// `POST /v1/orgs/{org}/log/proposals`
pub async fn propose(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<Proposal>)> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?;
    let request: Append = authed.json()?;
    let entry: Entry = request.entry.open()?;
    require_fresh(entry.time, state.now())?;
    if entry.author != device.id {
        return Err(ApiError::forbidden(
            "entries must be authored by this device",
        ));
    }
    let mut trial = (*access.log).clone();
    match trial.append(request.entry.clone()) {
        Err(Rejection::SecondAdminRequired) => {}
        Ok(_) => {
            return Err(ApiError::bad_request(
                "this entry needs no second admin; append it",
            ));
        }
        Err(rejection) => return Err(rejection.into()),
    }
    crate::policy::admit(&entry, &access.log, &crate::policy::operator(&state.config))?;
    crate::policy::admit_network(&entry, authed.ctx.ip)?;
    crate::policy::admit_machine(&state, &entry).await?;
    crate::policy::admit_attestation(&state, &access.log, &entry)?;
    crate::plans::admit_entry(&state, &access.log, &entry.body).await?;
    let proposal = Proposal {
        id: Id::random(),
        entry: request.entry,
        created: state.now(),
    };
    state.db.put_proposal(org, &proposal).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("log.propose")
            .org(org)
            .detail(crate::policy::describe(&entry.body)),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(proposal)))
}

/// `GET /v1/orgs/{org}/log/proposals`
pub async fn proposals(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Proposals>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    Ok(Json(Proposals {
        proposals: state.db.proposals(org).await?,
    }))
}

/// `POST /v1/orgs/{org}/log/proposals/{id}/cosign`
pub async fn cosign(
    State(state): State<AppState>,
    Path((org, id)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Appended>> {
    let org = parse_id(&org)?;
    let id = parse_id(&id)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.require(&[Role::Admin])?.clone();
    let request: Cosign = authed.json()?;
    if request.signature.device != device.id {
        return Err(ApiError::forbidden("co-sign with this device"));
    }
    let proposal = state
        .db
        .proposals(org)
        .await?
        .into_iter()
        .find(|proposal| proposal.id == id)
        .ok_or_else(|| ApiError::not_found("no such proposal"))?;
    let mut envelope = proposal.entry;
    verify_signature(
        Context::LogEntry,
        &envelope.payload.0,
        &device.keys(),
        &request.signature,
    )?;
    cosign_proposal(&mut envelope, request.signature);
    let mut trial = (*access.log).clone();
    match trial.append(envelope.clone()) {
        Err(Rejection::SecondAdminRequired) => {
            state.db.update_proposal(id, &envelope).await?;
            Err(ApiError::new(
                ErrorCode::Rejected,
                "still needs another admin's signature",
            ))
        }
        Err(Rejection::WrongSequence | Rejection::WrongPredecessor) => {
            state.db.delete_proposal(id).await?;
            Err(ApiError::new(
                ErrorCode::Conflict,
                "the log moved on; propose the entry again",
            ))
        }
        _ => {
            let appended = append_entry(&state, &authed, org, envelope).await?;
            state.db.delete_proposal(id).await?;
            Ok(Json(appended))
        }
    }
}

/// Pending enrollments of `org`: requests whose device is not in the log,
/// from active users SCIM has not deactivated.
///
/// # Errors
///
/// Fails when the database does.
pub async fn pending_enrollments(state: &AppState, org: Id) -> ApiResult<Vec<Enrollment>> {
    let log = state.logs.get(&state.db, org).await?;
    let mut enrollments = Vec::new();
    for stored in state.db.enrollments(org).await? {
        let user = stored.record.user;
        if log.state().devices.contains_key(&stored.record.id)
            || !stored.user_active
            || crate::auth::scim_suspended(state, org, user).await?
        {
            continue;
        }
        enrollments.push(Enrollment {
            fingerprint: stored.record.fingerprint(),
            device: stored.record,
            requested: stored.requested,
            user_name: stored.user_name,
            user_email: stored.user_email,
        });
    }
    Ok(enrollments)
}

/// The protection an enrolling device declares. A machine session's device
/// is a machine's whatever it declares, and only a machine session may
/// declare a machine's protection.
fn declared_protection(
    authed: &Authed,
    declared: Option<Protection>,
) -> ApiResult<Option<Protection>> {
    match (authed.session.kind == SessionKind::Machine, declared) {
        (true, _) => Ok(Some(Protection::Machine)),
        (false, Some(Protection::Machine)) => Err(ApiError::policy(
            "key_protection",
            "only devices of machine users declare a machine's protection",
        )),
        // A paper device's keys never sign in to enroll: its owner's device
        // adds it to the log directly.
        (false, Some(Protection::Paper)) => Err(ApiError::bad_request(
            "paper devices are added to the log, not enrolled",
        )),
        (false, declared) => Ok(declared),
    }
}

/// The record an enrollment request describes, once it passes the
/// organization's `key_protection` and `attestation_required`.
fn enrollment_record(
    state: &AppState,
    authed: &Authed,
    access: &OrgAccess,
    user: Id,
) -> ApiResult<DeviceRecord> {
    let request: EnrollmentRequest = authed.json()?;
    let record = DeviceRecord {
        id: request.id,
        user,
        kind: request.kind,
        recipient: request.recipient,
        signing_key: authed.session.signing_key,
        ml_dsa_key: authed.session.ml_dsa_key.clone(),
        label: request.label,
        protection: declared_protection(authed, request.protection)?,
        attestation: request.attestation,
    };
    record.validate()?;
    let effective = crate::policy::effective(state, &access.log);
    if !effective.admits(&record) {
        return Err(ApiError::policy(
            "key_protection",
            format!(
                "the device's key protection falls short of {}",
                effective.key_protection.as_str()
            ),
        ));
    }
    crate::policy::require_attestation(
        &crate::policy::attestation_policy(&state.config, &access.log),
        &state.attestation,
        &record,
        state.now() / 1000,
    )?;
    Ok(record)
}

/// `POST /v1/orgs/{org}/enrollments`
pub async fn enroll(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<Enrollment>)> {
    let org = parse_id(&org)?;
    let user = authed.user()?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    if access.device.is_some() {
        return Err(ApiError::bad_request("this device is already active"));
    }
    if crate::auth::scim_suspended(&state, org, user).await? {
        return Err(ApiError::forbidden(
            "your account is deactivated in this organization",
        ));
    }
    // A key stays with the device that first held it: once that device is
    // revoked, the key must not come back under a new identifier.
    if access
        .log
        .state()
        .devices
        .values()
        .any(|device| device.record.signing_key == authed.session.signing_key)
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "this signing key belonged to a revoked device; create new device keys",
        ));
    }
    let record = enrollment_record(&state, &authed, &access, user)?;
    if access.log.state().devices.contains_key(&record.id) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the device identifier is taken",
        ));
    }
    let now = state.now();
    if !state.db.put_enrollment(org, &record, now).await? {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the device identifier is taken",
        ));
    }
    if access.log.state().settings.auto_join && !access.log.state().members.contains_key(&user) {
        // A request from an earlier enrollment stays as it is.
        let _ = state.db.put_join_request(org, user, now).await;
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("device.enroll")
            .org(org)
            .detail(record.id.to_string()),
    )
    .await?;
    let summary = users::summary(&state, user)
        .await?
        .ok_or_else(ApiError::internal)?;
    Ok((
        StatusCode::CREATED,
        Json(Enrollment {
            fingerprint: record.fingerprint(),
            device: record,
            requested: now,
            user_name: summary.name,
            user_email: summary.email,
        }),
    ))
}

/// `GET /v1/orgs/{org}/enrollments`
pub async fn enrollments(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Enrollments>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let all = pending_enrollments(&state, org).await?;
    let enrollments = if access.has_role(&[Role::Admin, Role::Approver]) {
        all
    } else {
        let user = authed.user()?;
        all.into_iter()
            .filter(|enrollment| enrollment.device.user == user)
            .collect()
    };
    Ok(Json(Enrollments { enrollments }))
}

/// `GET /v1/orgs/{org}/enrollments/{device}`
pub async fn enrollment_status(
    State(state): State<AppState>,
    Path((org, device)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<EnrollmentStatus>> {
    let org = parse_id(&org)?;
    let device = parse_id(&device)?;
    let user = authed.user()?;
    let access = OrgAccess::load_any_version(&state, &authed, org).await?;
    let active = access
        .log
        .state()
        .active_device(device)
        .is_some_and(|record| record.user == user);
    let pending = pending_enrollments(&state, org)
        .await?
        .iter()
        .any(|enrollment| enrollment.device.id == device && enrollment.device.user == user);
    if !active && !pending {
        return Err(ApiError::not_found("no such enrollment"));
    }
    Ok(Json(EnrollmentStatus { pending, active }))
}

/// `GET /v1/orgs/{org}/users`
pub async fn org_users(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Users>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let mut ids: BTreeSet<Id> = access.log.state().members.keys().copied().collect();
    for enrollment in pending_enrollments(&state, org).await? {
        ids.insert(enrollment.device.user);
    }
    ids.extend(state.db.join_requests(org).await?.into_keys());
    ids.extend(
        state
            .db
            .scim_users(org, false)
            .await?
            .into_iter()
            .map(|scim| scim.user),
    );
    Ok(Json(Users {
        users: users::summaries(&state, ids).await?,
    }))
}

/// `POST /v1/orgs/{org}/scim-tokens`
pub async fn create_scim_token(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<ScimTokenCreated>)> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    let id = Id::random();
    let token = format!("pasejo-scim-{}", b64(&random::<32>()));
    state
        .db
        .put_scim_token(org, id, &sha256(token.as_bytes()), state.now())
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("scim.token.create")
            .org(org)
            .detail(id.to_string()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(ScimTokenCreated { id, token })))
}

/// `GET /v1/orgs/{org}/scim-tokens`
pub async fn list_scim_tokens(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<ScimTokens>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    let tokens = state.db.scim_tokens(org).await?;
    Ok(Json(ScimTokens { tokens }))
}

/// `DELETE /v1/orgs/{org}/scim-tokens/{id}`
pub async fn delete_scim_token(
    State(state): State<AppState>,
    Path((org, id)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let org = parse_id(&org)?;
    let id = parse_id(&id)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    let revoked = state.db.revoke_scim_token(org, id).await?;
    if !revoked {
        return Err(ApiError::not_found("no such token"));
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("scim.token.revoke")
            .org(org)
            .detail(id.to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
