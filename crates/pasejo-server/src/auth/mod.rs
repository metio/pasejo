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
use pasejo_protocol::encoding::{Fixed, b64, random, sha256};
use pasejo_protocol::envelope::PublicKeys;
use pasejo_protocol::request::{
    Digested, NONCE_HEADER, PROOF_HEADER, Received, TIMESTAMP_HEADER, token_from_header,
};
use pasejo_protocol::{Id, Millis};
pub use pasejo_server_core::api::{Authed, OrgAccess};
pub use pasejo_server_core::auth::{
    BREAK_GLASS_LIFETIME, EMERGENCY_LIFETIME, PAPER_LIFETIME, PERSON_LIFETIME, Session,
    SessionKind, check_claim,
};
use pasejo_server_core::auth::{load_session, session_end, verify_proof};
use pasejo_server_core::storage::{AccountStorage, NewSession, ScimStorage};

use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, RequestCtx};

/// Creates a session bound to `keys` and returns its token. The
/// session lasts `lifetime`, and never past `ends_by`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn create_session(
    state: &AppState,
    user: Option<Id>,
    keys: &PublicKeys,
    kind: SessionKind,
    lifetime: Millis,
    ends_by: Option<Millis>,
) -> ApiResult<(String, Millis)> {
    let token = b64(&random::<32>());
    let now = state.now();
    let expires = session_end(now, lifetime, ends_by);
    state
        .db
        .insert_session(NewSession {
            token_hash: &sha256(token.as_bytes()),
            user,
            signing_key: &keys.ed25519,
            ml_dsa_key: keys.ml_dsa.as_ref().map(|key| key.0.as_slice()),
            kind,
            created: now,
            expires,
        })
        .await?;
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

/// Revokes every session bound to `signing_key`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn revoke_sessions_of_key(state: &AppState, signing_key: &Fixed<32>) -> ApiResult<u64> {
    Ok(state.db.revoke_sessions_of_key(signing_key).await?)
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
