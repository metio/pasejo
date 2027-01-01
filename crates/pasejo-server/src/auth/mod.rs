// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sessions, request proofs and the per-organization view of a session.

pub mod break_glass;
pub mod flows;
pub mod paper;
pub mod passkeys;

use std::str::FromStr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{FromRequest, Request};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::request::{
    Digested, NONCE_HEADER, PROOF_HEADER, Received, TIMESTAMP_HEADER, token_from_header,
};
use pasejo_protocol::{Id, Millis};
pub use pasejo_server_core::api::{Authed, OrgAccess};
pub use pasejo_server_core::auth::{
    BREAK_GLASS_LIFETIME, Binding, EMERGENCY_LIFETIME, PAPER_LIFETIME, PERSON_LIFETIME, Session,
    SessionKind, SessionSource, check_claim,
};
use pasejo_server_core::auth::{SessionGrant, load_session, start_session, verify_proof};
use pasejo_server_core::storage::{AccountStorage, ScimStorage};

use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, RequestCtx};

/// Creates a session bound to `key` for the sign-in route `source` and
/// returns its token. The session lasts `lifetime`, and never past
/// `ends_by`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn create_session(
    state: &AppState,
    user: Option<Id>,
    key: &PublicKey,
    kind: SessionKind,
    source: SessionSource,
    lifetime: Millis,
    ends_by: Option<Millis>,
) -> ApiResult<(String, Millis)> {
    let token = b64(&random::<32>());
    let grant = SessionGrant {
        user,
        key,
        kind,
        source: Some(source),
        lifetime,
        ends_by,
        binding: None,
    };
    let expires = start_session(&state.db, &token, grant, state.now()).await?;
    Ok((token, expires))
}

/// Creates the session `binding` starts for the machine `user`, bound to
/// `key` and confined to the binding's organization, and returns its token.
/// It ends with the workload's token at `expires`, and no later than any
/// other session.
///
/// # Errors
///
/// Fails when the database does.
pub async fn create_bound_session(
    state: &AppState,
    user: Id,
    key: &PublicKey,
    binding: &Binding,
    expires: Millis,
) -> ApiResult<(String, Millis)> {
    let token = b64(&random::<32>());
    let grant = SessionGrant {
        user: Some(user),
        key,
        kind: SessionKind::Workload,
        source: Some(SessionSource::Workload),
        lifetime: PERSON_LIFETIME,
        ends_by: Some(expires),
        binding: Some(binding),
    };
    let expires = start_session(&state.db, &token, grant, state.now()).await?;
    Ok((token, expires))
}

/// Revokes every session of `user`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn revoke_sessions_of(state: &AppState, user: Id) -> ApiResult<u64> {
    Ok(state.db.revoke_sessions_of_user(user).await?)
}

fn header<'a>(parts: &'a axum::http::request::Parts, name: &str) -> &'a str {
    parts
        .headers
        .get(name)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
}

impl FromRequest<AppState> for Authed {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &AppState) -> ApiResult<Self> {
        let (parts, body) = request.into_parts();
        let ctx = parts
            .extensions
            .get::<Arc<RequestCtx>>()
            .cloned()
            .ok_or_else(ApiError::internal)?;
        let token = token_from_header(header(&parts, "authorization"))
            .ok_or_else(|| ApiError::unauthorized("missing session token"))?
            .to_owned();
        let session = load_session(&state.db, &sha256(token.as_bytes()), state.now()).await?;
        ctx.set_user(session.user, session.kind.label());
        let method = parts.method.as_str().to_owned();
        if session.kind == SessionKind::Paper
            && !parts
                .extensions
                .get::<axum::extract::MatchedPath>()
                .is_some_and(|route| pasejo_server_core::paper::in_scope(&method, route.as_str()))
        {
            return Err(ApiError::forbidden(
                "a paper device's session may not do this",
            ));
        }
        // Nested routers see the URI without their prefix; the proof covers
        // the URI the client sent.
        let uri = parts
            .extensions
            .get::<axum::extract::OriginalUri>()
            .map_or(&parts.uri, |original| &original.0);
        let path = uri.path().to_owned();
        let path_and_query = uri
            .path_and_query()
            .map_or_else(|| path.clone(), ToString::to_string);
        let timestamp = header(&parts, TIMESTAMP_HEADER).to_owned();
        let nonce = header(&parts, NONCE_HEADER).to_owned();
        let proof = header(&parts, PROOF_HEADER).to_owned();
        let body = Bytes::from_request(Request::from_parts(parts, body), state)
            .await
            .map_err(|_| ApiError::new(ErrorCode::TooLarge, "request body too large"))?;
        let received = Received {
            method: &method,
            path_and_query: &path_and_query,
            timestamp: &timestamp,
            nonce: &nonce,
            proof: &proof,
            body: &body,
            token: &token,
        };
        verify_proof(&state.db, &session, &Digested::of(&received), state.now()).await?;
        Ok(Self {
            session,
            body,
            ctx,
            method,
            path,
        })
    }
}

/// Whether SCIM deactivated or deleted `user` in `org`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn scim_suspended(state: &AppState, org: Id, user: Id) -> ApiResult<bool> {
    Ok(state.db.scim_suspended(org, user).await?)
}

/// Parses an identifier.
///
/// # Errors
///
/// Fails with `bad_request`.
pub fn id(text: &str) -> ApiResult<Id> {
    Id::from_str(text).map_err(|_| ApiError::bad_request("malformed identifier"))
}
