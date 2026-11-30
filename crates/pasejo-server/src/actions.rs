// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pending actions: the difference between the state the server wants and
//! the state the membership log describes, computed on every request.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, State};
use pasejo_protocol::api::{Action, Actions};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::actions::{
    Joiner, PendingInputs, current_epochs, membership_changes, pending, visible,
};
use pasejo_server_core::storage::{
    AuditStorage, MemberStorage, OrgStorage, ReviewStorage, ScimStorage,
};

use crate::api::orgs::pending_enrollments;
use crate::auth::{Authed, OrgAccess};
use crate::error::ApiResult;
use crate::state::{AppState, parse_id};
use crate::users;

/// Every pending action of `org`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn compute(state: &AppState, org: Id, now: Millis) -> ApiResult<Vec<Action>> {
    let log = state.logs.get(&state.db, org).await?;
    let org_state = log.state();
    let db = &state.db;
    let enrollments = pending_enrollments(state, org).await?;
    let changes = membership_changes(
        org_state,
        db.join_requests(org).await?.into_keys(),
        &db.scim_users(org, true).await?,
    );
    let mut joiners = Vec::new();
    for user in changes.joining {
        if let Some(summary) = users::summary(state, user).await?
            && summary.active
        {
            joiners.push(Joiner {
                user,
                name: summary.name,
                email: summary.email,
            });
        }
    }
    let groups = db.scim_groups(org, true).await?;
    let mut wrapped = BTreeMap::new();
    for (store, epoch) in current_epochs(org_state) {
        wrapped.insert(store, db.wrapped_devices(store, epoch).await?);
    }
    let reviews = db.reviews(org).await?;
    let uncosigned = db
        .uncosigned_checkpoints(&crate::audit::chain(Some(org)))
        .await?;
    let policy = crate::policy::effective(state, &log);
    Ok(pending(PendingInputs {
        state: org_state,
        policy: &policy,
        attestation_max_age: crate::policy::attestation_max_age(&state.config, &log),
        now,
        enrollments,
        joiners,
        leaving: &changes.leaving,
        groups: &groups,
        wrapped: &wrapped,
        reviews: &reviews,
        uncosigned: &uncosigned,
    }))
}

/// `GET /v1/orgs/{org}/actions`
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Actions>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let user = authed.user()?;
    let now = state.now();
    let actions = compute(&state, org, now)
        .await?
        .into_iter()
        .filter(|action| visible(access.log.state(), user, access.role, action, now))
        .collect();
    Ok(Json(Actions { actions }))
}
