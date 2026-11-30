// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pasejo_protocol::api::{Review, ReviewDecision, ReviewRequest, Reviews};
use pasejo_protocol::log::Role;
use pasejo_server_core::reviews as rules;
use pasejo_server_core::storage::ReviewStorage;

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

/// `POST /v1/orgs/{org}/reviews`
pub async fn create(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<Review>)> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let user = authed.user()?;
    let request: ReviewRequest = authed.json()?;
    let review = rules::open(
        access.log.state(),
        user,
        access.has_role(&[Role::Admin]),
        request,
        state.now(),
    )?;
    state.db.put_review(org, &review).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("review.create")
            .org(org)
            .store(review.store)
            .detail(review.id.to_string()),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(review)))
}

/// `GET /v1/orgs/{org}/reviews`
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Reviews>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let user = authed.user()?;
    let now = state.now();
    let overseer = access.has_role(&[Role::Admin, Role::Auditor]);
    let reviews = state
        .db
        .reviews(org)
        .await?
        .into_iter()
        .filter(|review| rules::visible(access.log.state(), review, user, overseer, now))
        .collect();
    Ok(Json(Reviews { reviews }))
}

/// `POST /v1/orgs/{org}/reviews/{id}/decisions`
pub async fn decide(
    State(state): State<AppState>,
    Path((org, id)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<Json<Review>> {
    let org = parse_id(&org)?;
    let id = parse_id(&id)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.device()?;
    let user = authed.user()?;
    let request: ReviewDecision = authed.json()?;
    let review = state
        .db
        .update_review(org, id, |review| {
            rules::decide(access.log.state(), review, user, &request)
        })
        .await?
        .ok_or_else(|| ApiError::not_found("no such review"))?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("review.decide")
            .org(org)
            .store(review.store)
            .detail(format!(
                "{id}: {:?} {:?}",
                request.principal, request.decision
            )),
    )
    .await?;
    Ok(Json(review))
}
