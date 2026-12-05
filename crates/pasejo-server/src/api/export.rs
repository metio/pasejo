// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `GET /v1/orgs/{org}/export`: an organization's archive, signed by this
//! server, for `pasejo-server import` on another server.

use axum::extract::{Path, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::log::Role;
use pasejo_server_core::export;

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

/// `GET /v1/orgs/{org}/export`
///
/// Only an admin's active device exports. The export is audited before it
/// is read, so the archive's audit chain ends with the request that made
/// it.
pub async fn export(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Response> {
    let org = parse_id(&org)?;
    let access = OrgAccess::load(&state, &authed, org).await?;
    if !access.has_role(&[Role::Admin]) {
        audit::record(
            &state,
            Some(&authed.ctx),
            Event::denied("org.export").org(org),
        )
        .await?;
        return Err(ApiError::forbidden("only admins export the organization"));
    }
    audit::record(&state, Some(&authed.ctx), Event::ok("org.export").org(org)).await?;
    let archive = export::export(
        &state.db,
        org,
        &state.keys.checkpoint.public_key(),
        state.now(),
    )
    .await?;
    let bytes = export::seal(&archive, &state.keys.checkpoint)?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/json".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"pasejo-{org}.json\""),
            ),
        ],
        bytes,
    )
        .into_response())
}
