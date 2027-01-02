// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use pasejo_protocol::api::{
    AuditAnchor, AuditPage, CheckpointEntry, Checkpoints, Cosign, TreeHeads,
};
use pasejo_protocol::log::Role;
use pasejo_server_core::audit::ACCOUNT_PREFIX;
use pasejo_server_core::workloads::require_binding;

use crate::audit::{self, Event, SERVER_CHAIN, account_chain};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

const PAGE: u64 = 1_000;

fn paging(query: &HashMap<String, String>) -> (u64, u64) {
    let since = query
        .get("since")
        .and_then(|since| since.parse().ok())
        .unwrap_or(0);
    let limit = query
        .get("limit")
        .and_then(|limit| limit.parse().ok())
        .unwrap_or(PAGE)
        .clamp(1, PAGE);
    (since, limit)
}

async fn page(
    state: &AppState,
    chain: &str,
    query: &HashMap<String, String>,
) -> ApiResult<AuditPage> {
    let (since, limit) = paging(query);
    let events = audit::events(state, chain, since, limit).await?;
    let next =
        (events.len() as u64 == limit).then(|| events.last().map_or(since, |event| event.seq));
    Ok(AuditPage { events, next })
}

async fn require_auditor(
    state: &AppState,
    authed: &Authed,
    org: pasejo_protocol::Id,
) -> ApiResult<()> {
    if authed.require_break_glass().is_ok() {
        return Ok(());
    }
    let access = OrgAccess::load(state, authed, org).await?;
    access.require(&[Role::Admin, Role::Auditor])?;
    Ok(())
}

/// `GET /v1/orgs/{org}/audit`
pub async fn events(
    State(state): State<AppState>,
    Path(org): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<AuditPage>> {
    let org = parse_id(&org)?;
    require_auditor(&state, &authed, org).await?;
    let result = page(&state, &org.to_string(), &query).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("audit.read")
            .org(org)
            .detail(format!("{} events", result.events.len())),
    )
    .await?;
    Ok(Json(result))
}

/// The chain a break-glass request names in `chain`: the operator's by
/// default, or an account's. Organization chains have their own routes.
fn operator_chain(query: &HashMap<String, String>) -> ApiResult<String> {
    match query.get("chain").map(String::as_str) {
        None | Some(SERVER_CHAIN) => Ok(SERVER_CHAIN.to_owned()),
        Some(chain)
            if chain
                .strip_prefix(ACCOUNT_PREFIX)
                .is_some_and(|user| parse_id(user).is_ok()) =>
        {
            Ok(chain.to_owned())
        }
        Some(_) => Err(ApiError::bad_request("unknown audit chain")),
    }
}

/// `GET /v1/audit`: the operator's chain or, with `chain`, an account's,
/// for break-glass sessions.
pub async fn server_events(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<AuditPage>> {
    authed.require_break_glass()?;
    let chain = operator_chain(&query)?;
    let result = page(&state, &chain, &query).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("audit.read").detail(format!("{} events", result.events.len())),
    )
    .await?;
    Ok(Json(result))
}

/// `GET /v1/orgs/{org}/audit/checkpoints`
pub async fn checkpoints(
    State(state): State<AppState>,
    Path(org): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<Checkpoints>> {
    let org = parse_id(&org)?;
    if authed.require_break_glass().is_err() {
        OrgAccess::load(&state, &authed, org).await?.device()?;
    }
    let (since, _) = paging(&query);
    let checkpoints = audit::checkpoints(&state, &org.to_string(), since)
        .await?
        .into_iter()
        .map(|(seq, checkpoint)| CheckpointEntry { seq, checkpoint })
        .collect();
    Ok(Json(Checkpoints { checkpoints }))
}

/// `GET /v1/audit/checkpoints`: the checkpoints of the operator's chain
/// or, with `chain`, an account's, for break-glass sessions.
pub async fn server_checkpoints(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<Checkpoints>> {
    authed.require_break_glass()?;
    let chain = operator_chain(&query)?;
    let (since, _) = paging(&query);
    let checkpoints = audit::checkpoints(&state, &chain, since)
        .await?
        .into_iter()
        .map(|(seq, checkpoint)| CheckpointEntry { seq, checkpoint })
        .collect();
    Ok(Json(Checkpoints { checkpoints }))
}

/// `GET /v1/orgs/{org}/audit/tree`: the latest tree head and the
/// organization chain's inclusion proof, for the organization's devices.
pub async fn tree(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<AuditAnchor>> {
    let org = parse_id(&org)?;
    if authed.require_break_glass().is_err() {
        OrgAccess::load(&state, &authed, org).await?.device()?;
    }
    Ok(Json(audit::anchor(&state, &org.to_string()).await?))
}

/// `GET /v1/audit/tree`: the latest tree head and the inclusion proof of
/// the operator's chain or, with `chain`, an account's, for break-glass
/// sessions.
pub async fn server_tree(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<AuditAnchor>> {
    authed.require_break_glass()?;
    let chain = operator_chain(&query)?;
    Ok(Json(audit::anchor(&state, &chain).await?))
}

/// `GET /v1/audit/trees?since=&until=`: signed tree heads, for every
/// session. They name no chain, only roots and the number of chains.
pub async fn tree_heads(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<TreeHeads>> {
    require_binding(&state, &authed.session).await?;
    let (since, limit) = paging(&query);
    let until = query
        .get("until")
        .and_then(|until| until.parse().ok())
        .unwrap_or(u64::MAX);
    let heads = audit::tree_heads(&state, since, until, limit).await?;
    let next = (heads.len() as u64 == limit).then_some(since + limit);
    Ok(Json(TreeHeads { heads, next }))
}

/// `GET /v1/me/audit`: the events of the session's account.
pub async fn account_events(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<AuditPage>> {
    let user = authed.user()?;
    let result = page(&state, &account_chain(user), &query).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("audit.read").detail(format!("{} events", result.events.len())),
    )
    .await?;
    Ok(Json(result))
}

/// `GET /v1/me/audit/checkpoints`: the checkpoints of the session's
/// account chain.
pub async fn account_checkpoints(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
    authed: Authed,
) -> ApiResult<Json<Checkpoints>> {
    let user = authed.user()?;
    let (since, _) = paging(&query);
    let checkpoints = audit::checkpoints(&state, &account_chain(user), since)
        .await?
        .into_iter()
        .map(|(seq, checkpoint)| CheckpointEntry { seq, checkpoint })
        .collect();
    Ok(Json(Checkpoints { checkpoints }))
}

/// `GET /v1/me/audit/tree`: the latest tree head and the inclusion proof
/// of the session's account chain.
pub async fn account_tree(
    State(state): State<AppState>,
    authed: Authed,
) -> ApiResult<Json<AuditAnchor>> {
    let user = authed.user()?;
    Ok(Json(audit::anchor(&state, &account_chain(user)).await?))
}

/// `POST /v1/orgs/{org}/audit/checkpoints/{seq}/cosign`
pub async fn cosign(
    State(state): State<AppState>,
    Path((org, seq)): Path<(String, u64)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    let device = access.device()?.clone();
    let request: Cosign = authed.json()?;
    if request.signature.device != device.id {
        return Err(ApiError::forbidden("co-sign with this device"));
    }
    audit::cosign(
        &state,
        &org.to_string(),
        seq,
        request.signature,
        &device.signing_key,
    )
    .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("checkpoint.cosign")
            .org(org)
            .detail(format!("checkpoint {seq}")),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use pasejo_server_core::audit::chain_org;

    use super::*;

    #[test]
    fn break_glass_reads_the_operator_chain_and_account_chains_only() {
        let mut query = HashMap::new();
        assert_eq!(operator_chain(&query).unwrap(), SERVER_CHAIN);
        let user = pasejo_protocol::Id::random();
        query.insert("chain".into(), account_chain(user));
        assert_eq!(operator_chain(&query).unwrap(), account_chain(user));
        query.insert("chain".into(), user.to_string());
        assert!(chain_org(&user.to_string()).is_some());
        assert!(operator_chain(&query).is_err());
        query.insert("chain".into(), "account:nope".into());
        assert!(operator_chain(&query).is_err());
    }

    #[test]
    fn paging_clamps_the_limit() {
        let mut query = HashMap::new();
        assert_eq!(paging(&query), (0, PAGE));
        query.insert("since".into(), "5".into());
        query.insert("limit".into(), "999999".into());
        assert_eq!(paging(&query), (5, PAGE));
        query.insert("limit".into(), "0".into());
        assert_eq!(paging(&query), (5, 1));
    }
}
