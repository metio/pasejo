// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invitations: organization admins create single-use links, and a person
//! who redeems one asks to join the organization.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    InvitationCreated, InvitationInfo, Invitations, RedeemInvitation, Redeemed,
};
use pasejo_protocol::log::Role;
use pasejo_server_core::invitations::{Invitation, new_token, require_found, token_hash};
use pasejo_server_core::plans::Gate;
use pasejo_server_core::storage::plans::PlanStorage;

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, RequestCtx, parse_id};

fn info(invitation: &Invitation) -> InvitationInfo {
    InvitationInfo {
        id: invitation.id,
        created_by: invitation.created_by,
        created: invitation.created,
        expires: invitation.expires,
        used: invitation.used.map(|(time, _)| time),
        used_by: invitation.used.map(|(_, user)| user),
        revoked: invitation.revoked,
    }
}

/// `POST /v1/orgs/{org}/invitations`
pub async fn create(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<(StatusCode, Json<InvitationCreated>)> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    let user = authed.user()?;
    crate::plans::require_free_seat(&state, &access.log).await?;
    let token = new_token();
    let invitation = Invitation::new(org, user, state.now());
    state
        .db
        .insert_invitation(&invitation, &token_hash(&token))
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("invitation.create")
            .org(org)
            .detail(invitation.id.to_string()),
    )
    .await?;
    Ok((
        StatusCode::CREATED,
        Json(InvitationCreated {
            id: invitation.id,
            token,
            expires: invitation.expires,
        }),
    ))
}

/// `GET /v1/orgs/{org}/invitations`
pub async fn list(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<Invitations>> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    Ok(Json(Invitations {
        invitations: state
            .db
            .invitations(org)
            .await?
            .into_iter()
            .map(|invitation| info(&invitation))
            .collect(),
    }))
}

/// `DELETE /v1/orgs/{org}/invitations/{id}`
pub async fn revoke(
    State(state): State<AppState>,
    Path((org, id)): Path<(String, String)>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let org = parse_id(&org)?;
    let id = parse_id(&id)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    access.require(&[Role::Admin])?;
    if !state.db.revoke_invitation(org, id).await? {
        return Err(ApiError::not_found("no such open invitation"));
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("invitation.revoke")
            .org(org)
            .detail(id.to_string()),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The open invitation `token` names, once its organization may take
/// another member.
///
/// # Errors
///
/// Fails with `not_found` for a token that does not work, with
/// `plan_lapsed`, `plan_disabled` or `plan_limit` when the organization's
/// plan does not allow another member, or when the database does.
pub async fn open(state: &AppState, token: &str) -> ApiResult<Invitation> {
    let invitation = require_found(state.db.invitation_by_token(&token_hash(token)).await?)?;
    invitation.require_open(state.now())?;
    crate::plans::standing(state, invitation.org)
        .await?
        .phase
        .admit(Gate::Grow)?;
    let log = state.logs.get(&state.db, invitation.org).await?;
    crate::plans::require_free_seat(state, &log).await?;
    Ok(invitation)
}

/// Redeems `token` for `user`, which records the user's request to join
/// the invitation's organization; answers the organization.
///
/// # Errors
///
/// Fails as [`open`] does, with `bad_request` for a user who is a member
/// already, and with `not_found` when another redemption won.
pub async fn redeem_token(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    token: &str,
    user: Id,
) -> ApiResult<Id> {
    let invitation = open(state, token).await?;
    let log = state.logs.get(&state.db, invitation.org).await?;
    if log.state().members.contains_key(&user) {
        return Err(ApiError::bad_request(
            "you are a member of this organization already",
        ));
    }
    if !state
        .db
        .redeem_invitation(&token_hash(token), user, state.now())
        .await?
    {
        return Err(ApiError::not_found("the invitation was used"));
    }
    audit::record(
        state,
        ctx,
        Event::ok("invitation.redeem")
            .org(invitation.org)
            .user(user)
            .detail(invitation.id.to_string()),
    )
    .await?;
    Ok(invitation.org)
}

/// `POST /v1/invitations/redeem`
pub async fn redeem(State(state): State<AppState>, authed: Authed) -> ApiResult<Json<Redeemed>> {
    let user = authed.user()?;
    let request: RedeemInvitation = authed.json()?;
    let org = redeem_token(&state, Some(&authed.ctx), &request.token, user).await?;
    Ok(Json(Redeemed { org }))
}
