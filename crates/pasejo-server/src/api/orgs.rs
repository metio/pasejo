// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Appended, CreateOrg, Enrollment, EnrollmentStatus, Enrollments, LogPage, Me, OrgCreation,
    OrgSummary, PlanView, Proposal, Proposals, ScimTokenCreated, ScimTokens, ServerInfo, Users,
};
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::log::{Entry, Role};
use pasejo_server_core::api as core;
use pasejo_server_core::api::{ServerFacts, server_info};
pub use pasejo_server_core::orgs::{MAX_ENTRY_SKEW, require_fresh};
use pasejo_server_core::storage::{Directory, ScimStorage};
use pasejo_server_core::workloads::require_binding;

use crate::audit::{self, Event};
use crate::auth::flows::emergency_until;
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};
use crate::{billing, founding, users};

/// `GET /v1/server`
pub async fn server(State(state): State<AppState>) -> ApiResult<Json<ServerInfo>> {
    Ok(Json(server_info(ServerFacts {
        checkpoint_key: state.keys.checkpoint.public_key(),
        oidc: state.oidc.is_some(),
        passkeys: state.passkeys.is_some(),
        break_glass: state.config.break_glass.enabled,
        emergency_until: emergency_until(&state).await?,
        operator: &state.config.policy,
        checkout: state.config.billing.checkout().is_some(),
        billing_portal: state.paddle_portal.is_some(),
        require_pq_wrappings: state.config.orgs.require_pq_wrappings,
    })))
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
///
/// A session confined to an organization sees that one only, and founds
/// none.
pub async fn me(State(state): State<AppState>, authed: Authed) -> ApiResult<Json<Me>> {
    let user = authed.user()?;
    let summary = users::summary(&state, user)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown user"))?;
    let (orgs, org_creation) = match require_binding(&state, &authed.session).await? {
        Some(log) => {
            let org = OrgSummary {
                id: log.state().org,
                name: log.state().name.clone(),
            };
            (vec![org], OrgCreation::Forbidden)
        }
        None => (
            orgs_of(&state, user).await?,
            founding::verdict(&state, user, &summary.email).await?,
        ),
    };
    Ok(Json(Me {
        user,
        name: summary.name,
        email: summary.email,
        machine: summary.machine,
        orgs,
        org_creation: Some(org_creation),
        founding_request: None,
        invite_only: false,
    }))
}

/// The organization the genesis in a `POST /v1/orgs` body creates, or
/// `None` for a body without a readable genesis, which the founding itself
/// refuses.
fn founded_org(body: &[u8]) -> Option<Id> {
    let request: CreateOrg = serde_json::from_slice(body).ok()?;
    let entry: Entry = request.genesis.open().ok()?;
    Some(entry.org)
}

/// `POST /v1/orgs`
///
/// An account holding a paid subscription that pays for no organization
/// yet founds by that subscription: it is claimed for the new organization
/// before the genesis is stored, released when the founding fails, and
/// sets the organization's plan record once it is stored. Such a founding
/// needs neither `[orgs]` nor the operator's grant, and does not count
/// against `plans.orgs_per_account`, which caps the organizations nobody
/// pays for. Without one, the account founds by `[orgs]` or the operator's
/// grant, and the organization gets the default plan.
pub async fn create(
    State(state): State<AppState>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<OrgSummary>)> {
    let user = authed.user()?;
    let claim = match founded_org(&authed.body) {
        Some(org) => billing::claim_founding(&state, user, org).await?,
        None => None,
    };
    if claim.is_none() {
        let email = users::summary(&state, user)
            .await?
            .map_or_else(String::new, |summary| summary.email);
        if founding::granted_verdict(&state, user, &email).await? != OrgCreation::Allowed {
            audit::record(&state, Some(&authed.ctx), Event::denied("org.create")).await?;
            return Err(ApiError::forbidden("you may not create organizations"));
        }
        if let Err(error) = crate::plans::require_org_slot(&state, user).await {
            audit::record(
                &state,
                Some(&authed.ctx),
                Event::denied("org.create").detail(error.message.clone()),
            )
            .await?;
            return Err(error);
        }
    }
    let summary = match core::orgs::found(&state, &authed).await {
        Ok(summary) => summary,
        Err(error) => {
            if let Some(claim) = &claim {
                billing::release_claim(&state, claim).await?;
            }
            return Err(error);
        }
    };
    match &claim {
        Some(claim) => {
            billing::settle_founded(&state, Some(&authed.ctx), claim, summary.id).await?;
        }
        None => crate::plans::assign_default(&state, summary.id).await?,
    }
    Ok((StatusCode::CREATED, Json(summary)))
}

/// `GET /v1/orgs/{org}/log`
pub async fn log(
    State(state): State<AppState>,
    Path(org): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<LogPage>> {
    let org = parse_id(&org)?;
    let since: Option<u64> = query.get("since").and_then(|since| since.parse().ok());
    Ok(Json(
        core::orgs::log_page(&state, &authed, org, since).await?,
    ))
}

/// `POST /v1/orgs/{org}/log`
pub async fn append(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Appended>> {
    let org = parse_id(&org)?;
    Ok(Json(core::append(&state, &authed, org).await?))
}

/// `POST /v1/orgs/{org}/log/proposals`
pub async fn propose(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<Proposal>)> {
    let org = parse_id(&org)?;
    Ok((
        StatusCode::CREATED,
        Json(core::propose(&state, &authed, org).await?),
    ))
}

/// `GET /v1/orgs/{org}/log/proposals`
pub async fn proposals(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Proposals>> {
    let org = parse_id(&org)?;
    Ok(Json(core::proposals(&state, &authed, org).await?))
}

/// `POST /v1/orgs/{org}/log/proposals/{id}/cosign`
pub async fn cosign(
    State(state): State<AppState>,
    Path((org, id)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Appended>> {
    let org = parse_id(&org)?;
    let id = parse_id(&id)?;
    Ok(Json(core::cosign(&state, &authed, org, id).await?))
}

/// Pending enrollments of `org`: requests whose device is not in the log,
/// from active users SCIM has not deactivated.
///
/// # Errors
///
/// Fails when the database does.
pub async fn pending_enrollments(state: &AppState, org: Id) -> ApiResult<Vec<Enrollment>> {
    core::orgs::pending_enrollments(state, org).await
}

/// `POST /v1/orgs/{org}/enrollments`
pub async fn enroll(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<Enrollment>)> {
    let org = parse_id(&org)?;
    Ok((
        StatusCode::CREATED,
        Json(core::enroll(&state, &authed, org).await?),
    ))
}

/// `GET /v1/orgs/{org}/enrollments`
pub async fn enrollments(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Enrollments>> {
    let org = parse_id(&org)?;
    Ok(Json(core::enrollments(&state, &authed, org).await?))
}

/// `GET /v1/orgs/{org}/enrollments/{device}`
pub async fn enrollment_status(
    State(state): State<AppState>,
    Path((org, device)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<EnrollmentStatus>> {
    let org = parse_id(&org)?;
    let device = parse_id(&device)?;
    Ok(Json(
        core::orgs::enrollment_status(&state, &authed, org, device).await?,
    ))
}

/// `DELETE /v1/orgs/{org}/enrollments/{device}`
pub async fn refuse_enrollment(
    State(state): State<AppState>,
    Path((org, device)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let org = parse_id(&org)?;
    let device = parse_id(&device)?;
    core::refuse_enrollment(&state, &authed, org, device).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/orgs/{org}/users`
pub async fn org_users(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Users>> {
    let org = parse_id(&org)?;
    Ok(Json(core::users(&state, &authed, org).await?))
}

/// `GET /v1/orgs/{org}/plan`
pub async fn org_plan(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<PlanView>> {
    let org = parse_id(&org)?;
    Ok(Json(core::plan(&state, &authed, org).await?))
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
