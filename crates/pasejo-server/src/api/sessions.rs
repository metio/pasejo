// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `/v1/me/sessions`: the signed-in account's live sessions.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pasejo_protocol::api::{AccountSessions, SessionsEnded};
use pasejo_server_core::api::sessions;

use crate::audit::{self, Event};
use crate::auth::Authed;
use crate::error::ApiResult;
use crate::state::AppState;

/// The audit action of ending other sessions of the own account.
const END: &str = "auth.session.end";

/// `GET /v1/me/sessions`
pub async fn list(
    State(state): State<AppState>,
    authed: Authed,
) -> ApiResult<Json<AccountSessions>> {
    Ok(Json(
        sessions::list(&state.db, &authed.session, state.now()).await?,
    ))
}

/// `DELETE /v1/me/sessions/{id}`
pub async fn end(
    State(state): State<AppState>,
    Path(id): Path<String>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let ended = sessions::end(&state.db, &authed.session, &id, state.now()).await?;
    let event = if ended.current {
        Event::ok("auth.logout")
    } else {
        Event::ok(END).detail(id)
    };
    audit::record(&state, Some(&authed.ctx), event).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/me/sessions/revoke-others`
pub async fn end_others(
    State(state): State<AppState>,
    authed: Authed,
) -> ApiResult<Json<SessionsEnded>> {
    let ended = sessions::end_others(&state.db, &authed.session, state.now()).await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok(END).detail(format!("{} others", ended.ended)),
    )
    .await?;
    Ok(Json(ended))
}
