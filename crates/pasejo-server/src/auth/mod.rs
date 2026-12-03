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
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::encoding::{Fixed, b64, random, sha256};
use pasejo_protocol::envelope::PublicKeys;
use pasejo_protocol::log::{OrgLog, Role};
use pasejo_protocol::request::{
    NONCE_HEADER, PROOF_HEADER, Received, TIMESTAMP_HEADER, check, token_from_header,
};
use pasejo_protocol::{Id, Millis};
pub use pasejo_server_core::auth::{
    BREAK_GLASS_LIFETIME, EMERGENCY_LIFETIME, PAPER_LIFETIME, PERSON_LIFETIME, Session,
    SessionKind, check_claim,
};
use pasejo_server_core::auth::{NONCE_LIFETIME, session_end};
use pasejo_server_core::storage::{AccountStorage, NewSession, ScimStorage};
use serde::de::DeserializeOwned;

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

async fn load_session(state: &AppState, token: &str) -> ApiResult<Session> {
    state
        .db
        .session(&sha256(token.as_bytes()))
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown session"))?
        .check(state.now())
}

/// Records a request nonce; a nonce seen within the window is refused.
async fn remember_nonce(state: &AppState, nonce: &str, now: Millis) -> ApiResult<()> {
    if state.db.remember_nonce(nonce, now + NONCE_LIFETIME).await? {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::InvalidProof, "nonce already used"))
    }
}

/// An authenticated request: a live session, a verified request proof and
/// the request body the proof covers.
pub struct Authed {
    pub session: Session,
    pub body: Bytes,
    pub ctx: Arc<RequestCtx>,
    /// The request's method and path as the client sent them.
    pub method: String,
    pub path: String,
}

impl Authed {
    /// Parses the body as JSON.
    ///
    /// # Errors
    ///
    /// Fails with `bad_request` for malformed JSON.
    pub fn json<T: DeserializeOwned>(&self) -> ApiResult<T> {
        Ok(serde_json::from_slice(&self.body)?)
    }

    /// The session's user; break-glass sessions have none.
    ///
    /// # Errors
    ///
    /// Fails with `forbidden` for a session without a user.
    pub fn user(&self) -> ApiResult<Id> {
        self.session
            .user
            .ok_or_else(|| ApiError::forbidden("this session has no user"))
    }

    /// Requires a break-glass session.
    ///
    /// # Errors
    ///
    /// Fails with `forbidden` otherwise.
    pub fn require_break_glass(&self) -> ApiResult<()> {
        if self.session.kind == SessionKind::BreakGlass {
            Ok(())
        } else {
            Err(ApiError::forbidden("break-glass session required"))
        }
    }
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
        let session = load_session(state, &token).await?;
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
        let now = state.now();
        check(
            &Received {
                method: &method,
                path_and_query: &path_and_query,
                timestamp: &timestamp,
                nonce: &nonce,
                proof: &proof,
                body: &body,
                token: &token,
            },
            &session.keys(),
            now,
        )
        .map_err(|error| ApiError::new(ErrorCode::InvalidProof, error.to_string()))?;
        remember_nonce(state, &nonce, now).await?;
        Ok(Self {
            session,
            body,
            ctx,
            method,
            path,
        })
    }
}

/// A session's view of one organization.
pub struct OrgAccess {
    pub org: Id,
    pub log: Arc<OrgLog>,
    pub user: Option<Id>,
    pub device: Option<DeviceRecord>,
    pub role: Option<Role>,
    pub break_glass: bool,
}

impl OrgAccess {
    /// Resolves the session's device and role in `org`, refusing a client
    /// below the organization's minimum version.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` for an unknown organization and with
    /// `policy` for an outdated client.
    pub async fn load(state: &AppState, authed: &Authed, org: Id) -> ApiResult<Self> {
        let access = Self::load_any_version(state, authed, org).await?;
        crate::policy::require_version(
            &crate::policy::effective(state, &access.log),
            authed.ctx.user_agent.as_deref(),
        )?;
        Ok(access)
    }

    /// Resolves the session's device and role in `org` for clients of any
    /// version, so an outdated client can still read the log and its
    /// enrollment and show why it is refused. A user whom SCIM deactivated
    /// in the organization holds neither, even before the log removes them.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` for an unknown organization, with `policy`
    /// for a request from outside the organization's `allowed_networks`,
    /// and with `plan_lapsed` or `plan_disabled` for a request the
    /// organization's plan does not allow now.
    pub async fn load_any_version(state: &AppState, authed: &Authed, org: Id) -> ApiResult<Self> {
        let log = state.logs.get(&state.db, org).await?;
        crate::policy::require_network(&state.config, &log, authed.ctx.ip)?;
        crate::plans::admit_route(state, org, &authed.method, &authed.path).await?;
        let user = authed.session.user;
        let suspended = match user {
            Some(user) => scim_suspended(state, org, user).await?,
            None => false,
        };
        let paper = authed.session.kind == SessionKind::Paper;
        // A paper device's key acts only in a paper session, and a paper
        // session only through its paper device, so neither reaches what
        // the other may do.
        let device = if suspended {
            None
        } else {
            user.and_then(|user| {
                log.state()
                    .devices_of(user)
                    .find(|device| authed.session.speaks_for(device))
                    .filter(|device| device.is_paper() == paper)
                    .cloned()
            })
        };
        if paper && device.is_none() {
            return Err(ApiError::forbidden(
                "a paper device's session reaches only its own organization",
            ));
        }
        // The log limits what a paper device signs; on the server its
        // session holds no organization role either.
        let role = if suspended || paper {
            None
        } else {
            user.and_then(|user| log.state().members.get(&user).copied())
        };
        authed
            .ctx
            .set_device(device.as_ref().map(|device| device.id));
        Ok(Self {
            org,
            log,
            user,
            device,
            role,
            break_glass: authed.session.kind == SessionKind::BreakGlass,
        })
    }

    /// The session's active device in the organization.
    ///
    /// # Errors
    ///
    /// Fails with `pending_device` while the device is not in the log.
    pub fn device(&self) -> ApiResult<&DeviceRecord> {
        self.device.as_ref().ok_or_else(|| {
            ApiError::new(
                ErrorCode::PendingDevice,
                "this device is not active in the organization",
            )
        })
    }

    /// Requires an active device whose user holds one of `roles`.
    ///
    /// # Errors
    ///
    /// Fails with `pending_device` or `forbidden`.
    pub fn require(&self, roles: &[Role]) -> ApiResult<&DeviceRecord> {
        let device = self.device()?;
        match self.role {
            Some(role) if roles.contains(&role) => Ok(device),
            _ => Err(ApiError::forbidden("your role does not allow this")),
        }
    }

    #[must_use]
    pub fn has_role(&self, roles: &[Role]) -> bool {
        self.device.is_some() && self.role.is_some_and(|role| roles.contains(&role))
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
