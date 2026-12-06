// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;
use std::sync::atomic::Ordering;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pasejo_protocol::api::{
    Commit, Committed, EpochUpload, ErrorCode, IndexResponse, Keys, LookupResponse, ObjectsRequest,
    ObjectsResponse, OfflineReadsRequest, Purged, RecoveryExport, RecoveryStore, Rotation,
    RotationItem, StoreSummary, Stores, WrappingsUpload,
};
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Recipients, Role};
use pasejo_protocol::store::IndexPayload;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{
    CommitOutcome, CommitPlan, DailyAllowance, OrgStorage, StoreHead,
};
use pasejo_server_core::stores::{self as rules, unknown_store};

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess, SessionKind};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

/// The devices that may receive `store`'s keys: the entitled ones whose
/// protection meets the effective policy.
fn eligible(state: &AppState, access: &OrgAccess, store: Id, now: Millis) -> ApiResult<Recipients> {
    rules::entitled(&access.log, store, now)?;
    Ok(crate::policy::effective(state, &access.log).eligible(access.log.state(), store, now))
}

/// Requires this device to hold `store`'s keys now: full keys, or at least
/// the names key.
fn require_keys(access: &OrgAccess, store: Id, now: Millis, full: bool) -> ApiResult<Id> {
    let device = access.device()?.id;
    rules::require_keys(&access.log, device, store, now, full)?;
    Ok(device)
}

async fn store_head(state: &AppState, org: Id, store: Id) -> ApiResult<StoreHead> {
    state
        .db
        .store_head(org, store)
        .await?
        .ok_or_else(unknown_store)
}

/// The keys `device` needs for `store`: its wrappings, the chain links and
/// whether a classic wrapping of the store remains.
async fn keys_of(state: &AppState, store: Id, device: Id) -> ApiResult<Keys> {
    Ok(Keys {
        wrappings: state.db.wrappings(store, device).await?,
        chain: state.db.chain(store).await?,
        classic: rules::any_classic(&state.db.all_wrappings(store).await?),
    })
}

/// Whether the organization or this server requires post-quantum wrappings.
fn post_quantum_required(state: &AppState, access: &OrgAccess) -> bool {
    rules::post_quantum_required(&access.log, state.config.orgs.require_pq_wrappings)
}

/// `GET /v1/orgs/{org}/stores`
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Stores>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?.id;
    let now = state.now();
    let overseer = access.has_role(&[Role::Admin, Role::Auditor]);
    let mut stores = Vec::new();
    for (id, store) in &access.log.state().stores {
        if store.deleted {
            continue;
        }
        let recipients = access.log.state().entitled(*id, now);
        if !(overseer
            || recipients.full.contains(&device)
            || recipients.names_only.contains(&device))
        {
            continue;
        }
        stores.push(StoreSummary {
            id: *id,
            epoch: store.current_epoch(),
            version: store_head(&state, org, *id).await?.version,
            role: access
                .user
                .and_then(|user| access.log.state().store_role(*id, user, now)),
        });
    }
    Ok(Json(Stores { stores }))
}

/// `GET /v1/orgs/{org}/stores/{store}/keys`
pub async fn keys(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Keys>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = require_keys(&access, store, state.now(), false)?;
    let keys = keys_of(&state, store, device).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("keys.read").org(org).store(store),
    )
    .await?;
    Ok(Json(keys))
}

/// `GET /v1/orgs/{org}/recovery`: what the offline recovery identity needs
/// to decrypt every store.
///
/// Only admins may export, and every export is audited; the wrappings open
/// only with the offline identity.
pub async fn recovery(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<RecoveryExport>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    if !access.has_role(&[Role::Admin]) {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::denied("recovery.export").org(org),
        )
        .await?;
        return Err(ApiError::forbidden("only admins export for recovery"));
    }
    let Some(recipient) = access.log.state().recovery.clone() else {
        return Err(ApiError::new(
            ErrorCode::NotFound,
            "the organization has no recovery recipient",
        ));
    };
    let device = pasejo_protocol::device::recovery_id(&recipient);
    let mut stores = Vec::new();
    for (id, store) in &access.log.state().stores {
        if store.deleted {
            continue;
        }
        let keys = keys_of(&state, *id, device).await?;
        let version = store_head(&state, org, *id).await?.version;
        let objects = state.db.latest_objects(*id).await?;
        stores.push(RecoveryStore {
            id: *id,
            keys,
            index: current_index(&state, *id, version).await?,
            objects,
        });
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("recovery.export")
            .org(org)
            .detail(format!("{} stores", stores.len())),
    )
    .await?;
    Ok(Json(RecoveryExport { stores }))
}

/// `PUT /v1/orgs/{org}/stores/{store}/epochs/{epoch}`
pub async fn upload_epoch(
    State(state): State<AppState>,
    Path((org, store, epoch)): Path<(String, String, u64)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?.id;
    let now = state.now();
    let recipients = eligible(&state, &access, store, now)?;
    if !rules::store_admin(&access.log, access.user, store, now) {
        return Err(ApiError::forbidden("only store admins upload epochs"));
    }
    if access.log.epoch(store, epoch).is_none() {
        return Err(ApiError::not_found("the log has no such epoch"));
    }
    let request: EpochUpload = authed.json()?;
    rules::check_targets(&recipients, &request.wrappings)?;
    rules::check_post_quantum(post_quantum_required(&state, &access), &request.wrappings)?;
    if let Some(chain) = rules::epoch_chain(epoch, request.chain.as_ref())? {
        match state.db.chain_link(store, epoch).await? {
            Some(stored) => rules::check_stored_chain(&stored, chain)?,
            None => state.db.put_chain_link(store, chain).await?,
        }
    }
    let stored = state
        .db
        .put_wrappings(store, epoch, device, true, &request.wrappings)
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("epoch.upload")
            .org(org)
            .store(store)
            .detail(format!("epoch {epoch}, {stored} wrappings")),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/orgs/{org}/stores/{store}/wrappings`
pub async fn upload_wrappings(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    let now = state.now();
    let request: WrappingsUpload = authed.json()?;
    let carries_data = request.wrappings.iter().any(|wrapping| wrapping.full);
    let device = require_keys(&access, store, now, carries_data)?;
    if rules::current_epoch(&access.log, store) != Some(request.epoch) {
        return Err(ApiError::bad_request("wrappings go to the current epoch"));
    }
    rules::check_targets(&eligible(&state, &access, store, now)?, &request.wrappings)?;
    // A paper session wraps keys only for devices of its own user: the
    // device it just approved.
    if authed.session.kind == SessionKind::Paper
        && !request.wrappings.iter().all(|wrapping| {
            access
                .log
                .state()
                .active_device(wrapping.device)
                .is_some_and(|device| Some(device.user) == access.user)
        })
    {
        return Err(ApiError::forbidden(
            "a paper device wraps keys only for devices of its own user",
        ));
    }
    rules::check_post_quantum(post_quantum_required(&state, &access), &request.wrappings)?;
    let held = state.db.held_wrapping(store, request.epoch, device).await?;
    rules::require_held(held, carries_data)?;
    let stored = state
        .db
        .put_wrappings(
            store,
            request.epoch,
            device,
            rules::store_admin(&access.log, access.user, store, now),
            &request.wrappings,
        )
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("wrappings.upload")
            .org(org)
            .store(store)
            .detail(format!("epoch {}, {stored} wrappings", request.epoch)),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/orgs/{org}/stores/{store}/purge`.
///
/// Deletes every classic wrapping of the store and the object versions
/// sealed under an epoch one of them exposed. Only store admins purge, once the
/// current epoch is post-quantum and every entry is sealed under it.
pub async fn purge(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Purged>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    let now = state.now();
    rules::entitled(&access.log, store, now)?;
    if !rules::store_admin(&access.log, access.user, store, now) {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::denied("store.purge").org(org).store(store),
        )
        .await?;
        return Err(ApiError::forbidden("only store admins purge"));
    }
    let current = rules::current_epoch(&access.log, store)
        .ok_or_else(|| ApiError::new(ErrorCode::Conflict, "the store has no keys yet"))?;
    let wrappings = state.db.all_wrappings(store).await?;
    let latest = state.db.latest_objects(store).await?;
    let plan = rules::purge_plan(
        current,
        &wrappings,
        latest.iter().map(|object| object.epoch),
    )?;
    let epochs: Vec<u64> = plan.epochs.iter().copied().collect();
    let (wrappings, objects) = state
        .db
        .purge_wrappings(store, &plan.wrappings, &epochs)
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("store.purge")
            .org(org)
            .store(store)
            .detail(format!("{wrappings} wrappings, {objects} object versions")),
    )
    .await?;
    Ok(Json(Purged { wrappings, objects }))
}

async fn current_index(state: &AppState, store: Id, version: u64) -> ApiResult<Option<Envelope>> {
    if version == 0 {
        return Ok(None);
    }
    Ok(Some(
        state
            .db
            .index(store, version)
            .await?
            .ok_or_else(ApiError::internal)?,
    ))
}

/// `GET /v1/orgs/{org}/stores/{store}/index`
pub async fn index(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    headers: HeaderMap,
    authed: Authed,
) -> ApiResult<Response> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    require_keys(&access, store, state.now(), false)?;
    let head = store_head(&state, org, store).await?;
    let etag = format!("\"{}\"", head.version);
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value == etag)
    {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }
    let envelope = current_index(&state, store, head.version).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("index.read")
            .org(org)
            .store(store)
            .detail(format!("version {}", head.version)),
    )
    .await?;
    let mut response = Json(IndexResponse { index: envelope }).into_response();
    if let Ok(value) = HeaderValue::from_str(&etag) {
        response.headers_mut().insert(header::ETAG, value);
    }
    Ok(response)
}

/// `GET /v1/orgs/{org}/stores/{store}/lookup`
pub async fn lookup(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<LookupResponse>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    require_keys(&access, store, state.now(), true)?;
    let stored = state
        .db
        .store_lookup(org, store)
        .await?
        .ok_or_else(unknown_store)?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("lookup.read")
            .org(org)
            .store(store)
            .detail(format!("version {}", stored.version)),
    )
    .await?;
    Ok(Json(LookupResponse {
        version: stored.version,
        lookup: stored.lookup.map(Bytes),
    }))
}

/// `POST /v1/orgs/{org}/stores/{store}/objects`
pub async fn objects(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<ObjectsResponse>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    require_keys(&access, store, state.now(), true)?;
    let request: ObjectsRequest = authed.json()?;
    if request.objects.len() > rules::MAX_REFERENCES {
        return Err(ApiError::bad_request("too many objects in one request"));
    }
    let tenant = rules::tenant_detail(
        request.tenant.as_deref(),
        authed.session.kind == SessionKind::Machine,
    )?;
    let mut objects = Vec::with_capacity(request.objects.len());
    for reference in request.objects {
        let object = state
            .db
            .object(store, reference.id, reference.version)
            .await?;
        let Some(object) = object else {
            audit::record(
                &state,
                Some(&authed.ctx),
                Event::denied("object.read")
                    .org(org)
                    .store(store)
                    .object(reference.id, reference.version)
                    .detail(tenant.as_ref().map_or_else(
                        || "no such version".to_owned(),
                        |tenant| format!("no such version; {tenant}"),
                    )),
            )
            .await?;
            return Err(ApiError::not_found("no such object version"));
        };
        let mut event = Event::ok("object.read")
            .org(org)
            .store(store)
            .object(reference.id, reference.version);
        if let Some(tenant) = &tenant {
            event = event.detail(tenant.clone());
        }
        audit::record(&state, Some(&authed.ctx), event).await?;
        state.metrics.object_reads.fetch_add(1, Ordering::Relaxed);
        objects.push(object);
    }
    Ok(Json(ObjectsResponse { objects }))
}

/// `POST /v1/orgs/{org}/stores/{store}/offline-reads`: records the reads a
/// device made from its offline copy.
///
/// Every read must fall in a period in which the membership log allowed
/// offline reads; the time is the device's own and the server cannot check
/// it further. Any active device may report, including one that has since
/// lost access to the store, because a report only ever names its own
/// device.
pub async fn offline_reads(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let request: OfflineReadsRequest = authed.json()?;
    if request.reads.len() > rules::MAX_REFERENCES {
        return Err(ApiError::bad_request("too many reads in one request"));
    }
    store_head(&state, org, store).await?;
    let now = state.now();
    for read in &request.reads {
        let latest = state.db.latest_object_version(store, read.id).await?;
        rules::check_offline_read(&access.log, read.time, read.version, latest, now)?;
    }
    for read in request.reads {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::ok("object.read.offline")
                .org(org)
                .store(store)
                .object(read.id, read.version)
                .detail(format!("read at {}", crate::time::rfc3339(read.time))),
        )
        .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/orgs/{org}/stores/{store}/commits`
pub async fn commit(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Committed>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?.id;
    let now = state.now();
    rules::entitled(&access.log, store, now)?;
    let request: Commit = authed.json()?;
    let head = store_head(&state, org, store).await?;
    let payload = match rules::check_commit(
        &access.log,
        access.user,
        store,
        device,
        &head,
        &request,
        now,
    ) {
        Ok(payload) => payload,
        Err(error) => {
            audit::record(
                &state,
                Some(&authed.ctx),
                Event::denied("commit")
                    .org(org)
                    .store(store)
                    .detail(error.message.clone()),
            )
            .await?;
            return Err(error.into());
        }
    };
    let current_epoch = current_index(&state, store, head.version)
        .await?
        .map(|index| index.open::<IndexPayload>())
        .transpose()?
        .map(|current| current.epoch);
    let added = request
        .objects
        .iter()
        .map(|object| u64::try_from(object.ciphertext.0.len()).unwrap_or(u64::MAX))
        .fold(0u64, u64::saturating_add);
    let allowance =
        crate::plans::admit_commit(&state, org, store, &payload, current_epoch, added).await?;
    let plan = CommitPlan {
        store,
        device,
        expected: head.version,
        version: payload.version,
        commit: &request,
        now,
        allowance,
    };
    match state.db.commit(plan).await? {
        CommitOutcome::Written => {}
        CommitOutcome::StaleObjectVersion => {
            return Err(ApiError::bad_request("object versions must grow"));
        }
        CommitOutcome::VersionMoved => {
            return Err(ApiError::conflict(
                store_head(&state, org, store).await?.version,
            ));
        }
        CommitOutcome::AllowanceSpent => {
            return Err(allowance_spent(&state, &authed, org, store, allowance).await?);
        }
    }
    state.metrics.commits.fetch_add(1, Ordering::Relaxed);
    for object in &request.objects {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::ok("object.write")
                .org(org)
                .store(store)
                .object(object.id, object.version),
        )
        .await?;
    }
    for id in &payload.deleted {
        let mut event = Event::ok("object.delete").org(org).store(store);
        event.object = Some(*id);
        audit::record(&state, Some(&authed.ctx), event).await?;
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("commit")
            .org(org)
            .store(store)
            .detail(if allowance.is_some() {
                format!("version {}, lapsed replacement", payload.version)
            } else {
                format!("version {}", payload.version)
            }),
    )
    .await?;
    Ok(Json(Committed {
        version: payload.version,
    }))
}

/// Records that a lapsed organization's commit found its daily
/// `allowance` used, and answers the refusal.
async fn allowance_spent(
    state: &AppState,
    authed: &Authed,
    org: Id,
    store: Id,
    allowance: Option<DailyAllowance>,
) -> ApiResult<ApiError> {
    let limit = allowance.map_or(0, |allowance| allowance.limit);
    audit::record(
        state,
        Some(&authed.ctx),
        Event::denied("commit")
            .org(org)
            .store(store)
            .detail(format!("lapsed: {limit} replacements today")),
    )
    .await?;
    Ok(ApiError::plan_lapsed_limit(limit))
}

/// `GET /v1/orgs/{org}/stores/{store}/rotation?user=`
pub async fn rotation(
    State(state): State<AppState>,
    Path((org, store)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<Rotation>> {
    let (org, store) = (parse_id(&org)?, parse_id(&store)?);
    let user = parse_id(query.get("user").map_or("", String::as_str))?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let now = state.now();
    if !(rules::store_admin(&access.log, access.user, store, now)
        || access.has_role(&[Role::Admin, Role::Auditor]))
    {
        return Err(ApiError::forbidden(
            "only store admins, admins and auditors see rotation lists",
        ));
    }
    if !access.log.state().stores.contains_key(&store) {
        return Err(unknown_store());
    }
    let ended = rules::access_ended(&access.log, store, user, now);
    let cutoff = ended.flatten().unwrap_or(now);
    let existing = rules::existing_at(&state.db.index_versions(store).await?, cutoff)?;
    let fetched = state.db.objects_read_by(org, user, store).await?;
    let mut items = Vec::new();
    if ended.flatten().is_some() {
        for id in existing.union(&fetched) {
            items.push(RotationItem {
                id: *id,
                fetched: fetched.contains(id),
                rewritten: state.db.object_written_after(store, *id, cutoff).await?,
            });
        }
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("rotation.read")
            .org(org)
            .store(store)
            .detail(format!("user {user}")),
    )
    .await?;
    Ok(Json(Rotation {
        user,
        ended: ended.flatten(),
        items,
    }))
}
