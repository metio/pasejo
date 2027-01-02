// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paper device sign-in: a device key an admin generated offline signs a
//! challenge the server issued, without an identity provider or passkey.
//!
//! The session it gets is a [`SessionKind::Paper`] session that lasts
//! [`PAPER_LIFETIME`], reaches only the routes of
//! [`pasejo_server_core::paper::SCOPE`] and only the paper device's own
//! organization, and appends only `device.add` of a device its user enrolled
//! through a normal sign-in, or `device.revoke` of one of its user's
//! devices.

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use pasejo_protocol::Id;
use pasejo_protocol::api::{PaperChallenge, TokenRequest, TokenResponse, purpose};
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::envelope::PublicKey;
use pasejo_server_core::auth::PAPER_LIFETIME;
use pasejo_server_core::paper::{CHALLENGE_LIFETIME, issue_challenge, open_challenge};
use pasejo_server_core::storage::{AccountStorage, Directory};

use super::flows::{limit, parse};
use super::{SessionKind, SessionSource, check_claim, create_session};
use crate::audit::{self, Event};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, RequestCtx};
use crate::users;

/// `POST /v1/auth/paper/challenge`
pub async fn challenge(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
) -> ApiResult<Json<PaperChallenge>> {
    limit(&state, &ctx, "auth")?;
    let (challenge, expires) = issue_challenge(&state.keys.paper, state.now());
    Ok(Json(PaperChallenge { challenge, expires }))
}

/// The organization and record of the active paper device with `key`.
async fn paper_device(state: &AppState, key: &PublicKey) -> ApiResult<Option<(Id, DeviceRecord)>> {
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if let Some(device) = log
            .state()
            .devices
            .values()
            .find(|device| device.active && device.record.signing_key == *key)
        {
            return Ok(device
                .record
                .is_paper()
                .then(|| (org.id, device.record.clone())));
        }
    }
    Ok(None)
}

async fn refuse(state: &AppState, ctx: &RequestCtx, org: Option<Id>, why: &str) -> ApiResult<()> {
    let mut event = Event::denied("auth.paper").detail(why.to_owned());
    if let Some(org) = org {
        event = event.org(org);
    }
    audit::record(state, Some(ctx), event).await?;
    Ok(())
}

/// `POST /v1/auth/paper`: exchanges a challenge signed by a paper device's
/// key for a paper session bound to that key.
pub async fn sign_in(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    limit(&state, &ctx, "auth")?;
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = match check_claim(&request.claim, purpose::PAPER, now) {
        Ok(claim) => claim,
        Err(error) => {
            refuse(&state, &ctx, None, &error.message).await?;
            return Err(error);
        }
    };
    let nonce = match open_challenge(&state.keys.paper, &claim.value, now) {
        Ok(nonce) => nonce,
        Err(error) => {
            refuse(&state, &ctx, None, &error.message).await?;
            return Err(error);
        }
    };
    // Request nonces are base64url of 16 bytes, so the prefix keeps the two
    // apart in one table.
    if !state
        .db
        .remember_nonce(&format!("paper:{nonce}"), now + CHALLENGE_LIFETIME)
        .await?
    {
        refuse(&state, &ctx, None, "challenge answered before").await?;
        return Err(ApiError::unauthorized("the challenge was answered before"));
    }
    let Some((org, device)) = paper_device(&state, &claim.signing_key).await? else {
        refuse(&state, &ctx, None, "no active paper device has this key").await?;
        return Err(ApiError::unauthorized(
            "no active paper device has this key",
        ));
    };
    let user = device.user;
    if !users::summary(&state, user)
        .await?
        .is_some_and(|summary| summary.active)
    {
        refuse(&state, &ctx, Some(org), "user suspended").await?;
        return Err(ApiError::unauthorized("user suspended"));
    }
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.signing_key,
        SessionKind::Paper,
        SessionSource::Paper,
        PAPER_LIFETIME,
        None,
    )
    .await?;
    ctx.set_user(Some(user), SessionKind::Paper.label());
    ctx.set_device(Some(device.id));
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.paper")
            .org(org)
            .detail(format!("device {}", device.id)),
    )
    .await?;
    Ok(Json(TokenResponse {
        token,
        expires,
        user: Some(user),
        org: None,
    }))
}
