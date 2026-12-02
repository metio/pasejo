// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The organization's webhook: admins set its URL, rotate its secret and
//! remove it.

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use pasejo_protocol::Id;
use pasejo_protocol::api::{WebhookInfo, WebhookSecret, WebhookTarget};
use pasejo_protocol::log::Role;
use pasejo_server_core::org_webhook;
use pasejo_server_core::storage::WebhookStorage;
use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, parse_id};

/// The organization, after checking that the caller is one of its admins.
async fn admin_of(state: &AppState, authed: &Authed, org: &str) -> ApiResult<Id> {
    let org = parse_id(org)?;
    OrgAccess::load(state, authed, org)
        .await?
        .require(&[Role::Admin])?;
    Ok(org)
}

/// The host of `url`, which audit events name instead of the URL, since a
/// path or query may carry a credential of the receiver.
fn host(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(ToOwned::to_owned))
        .unwrap_or_default()
}

fn answer(url: String, secret: Option<Zeroizing<String>>) -> Json<WebhookSecret> {
    Json(WebhookSecret {
        url,
        secret: secret.map(|secret| secret.as_str().to_owned()),
    })
}

/// `GET /v1/orgs/{org}/webhook`
pub async fn get(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<WebhookInfo>> {
    let org = admin_of(&state, &authed, &org).await?;
    let webhook = state
        .db
        .org_webhook(org)
        .await?
        .ok_or_else(|| ApiError::not_found("the organization has no webhook"))?;
    Ok(Json(WebhookInfo {
        url: webhook.url,
        created: webhook.created,
        rotated: webhook.rotated,
    }))
}

/// `PUT /v1/orgs/{org}/webhook`
pub async fn put(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<WebhookSecret>> {
    let org = admin_of(&state, &authed, &org).await?;
    let target: WebhookTarget = authed.json()?;
    let url = org_webhook::check_url(&target.url, state.config.audit.org_webhook_targets)
        .map_err(|error| ApiError::bad_request(error.to_string()))?;
    let secret = org_webhook::set(
        &state.db,
        &state.keys.webhooks,
        org,
        url.clone(),
        state.now(),
    )
    .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("org.webhook.set").org(org).detail(host(&url)),
    )
    .await?;
    Ok(answer(url, secret))
}

/// `POST /v1/orgs/{org}/webhook/rotate`
pub async fn rotate(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<WebhookSecret>> {
    let org = admin_of(&state, &authed, &org).await?;
    let secret = org_webhook::rotate(&state.db, &state.keys.webhooks, org, state.now())
        .await?
        .ok_or_else(|| ApiError::not_found("the organization has no webhook"))?;
    let url = state
        .db
        .org_webhook(org)
        .await?
        .map_or_else(String::new, |webhook| webhook.url);
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("org.webhook.rotate").org(org).detail(host(&url)),
    )
    .await?;
    Ok(answer(url, Some(secret)))
}

/// `DELETE /v1/orgs/{org}/webhook`
pub async fn delete(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<StatusCode> {
    let org = admin_of(&state, &authed, &org).await?;
    if !state.db.delete_org_webhook(org).await? {
        return Err(ApiError::not_found("the organization has no webhook"));
    }
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("org.webhook.remove").org(org),
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
