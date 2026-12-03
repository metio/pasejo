// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Serving API requests with the handlers the self-hosted server runs.
//!
//! A request for an organization takes two hops. The front Worker sends
//! the account object named by the session token a [`Check`]: the digests
//! of the token and the body, and the request's proof headers. The account
//! object loads the session, verifies the proof, records the nonce and
//! answers [`Authenticated`]. The front then forwards the request to the
//! organization's object with a [`Forwarded`] actor in [`ACTOR_HEADER`],
//! and the object runs the shared handler over its own storage.
//!
//! The front builds the forwarded request from scratch, so no header the
//! client sent reaches the object, and the object is reachable only through
//! the Worker's binding; the object therefore trusts the actor it gets.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use pasejo_protocol::api::{ErrorCode, ServerInfo};
use pasejo_protocol::encoding::{Bytes, Fixed, b64, unb64};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::request::Digested;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::{
    Authed, Backend, Reply, ServerFacts, org_in_path, refusal, route_org, serve_org, server_info,
};
use pasejo_server_core::audit::{Event, Origin, Sealer, chain};
use pasejo_server_core::auth::{Session, SessionKind, load_session, verify_proof};
use pasejo_server_core::context::RequestCtx;
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::log::{catch_up, is_current, last_seq};
use pasejo_server_core::policy::OperatorTable;
use pasejo_server_core::storage::{AuditStorage, Directory, LogStorage, NewUser, StorageError};
use serde::{Deserialize, Serialize};

pub use self::sign_in::{
    Decide, GRANT_DECIDE_PATH, GRANT_OPEN_PATH, GRANT_REDEEM_PATH, LOGOUT_PATH, ME_PATH,
    MEMBERSHIP_PATH, MEMBERSHIPS_PATH, Membership, NetworkQuery, NetworkVerdict, OpenGrant,
    PersonSession, Redeem, Redeemed, SESSION_PATH, SIGN_IN_NETWORK_PATH,
};
use crate::sql::Connection;
use crate::{AccountDatabase, OrganizationDatabase, params};

/// The header carrying the [`Forwarded`] actor from the front to an
/// organization object.
pub const ACTOR_HEADER: &str = "pasejo-forwarded-actor";

/// The path of the front's [`Check`] at an account object.
pub const AUTHENTICATE_PATH: &str = "/_pasejo/authenticate";

/// The answer to a request this deployment does not serve yet.
#[must_use]
pub fn unavailable() -> Reply {
    Reply::error(ApiError::new(
        ErrorCode::Unavailable,
        "this deployment does not serve the request yet",
    ))
}

/// What the front asks an account object to check about a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub token_sha256: Fixed<32>,
    pub method: String,
    /// The path and query exactly as the client sent and signed them.
    pub path_and_query: String,
    pub timestamp: String,
    pub nonce: String,
    pub proof: String,
    pub body_sha256: Fixed<32>,
}

impl Check {
    fn digested(&self) -> Digested<'_> {
        Digested {
            method: &self.method,
            path_and_query: &self.path_and_query,
            timestamp: &self.timestamp,
            nonce: &self.nonce,
            proof: &self.proof,
            body_sha256: self.body_sha256.0,
            token_sha256: self.token_sha256.0,
        }
    }
}

/// The user of a session as the account object holds it, for the
/// organization object's copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub name: String,
    pub machine: bool,
    pub active: bool,
    pub created: Millis,
}

/// An accepted session, as the account object answers a [`Check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Authenticated {
    pub token_hash: Bytes,
    pub user: Option<Id>,
    pub signing_key: Fixed<32>,
    /// The ML-DSA-65 half of a hybrid session's key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_key: Option<Bytes>,
    pub kind: String,
    pub expires: Millis,
    pub record: Option<UserRecord>,
}

impl Authenticated {
    fn session(&self) -> ApiResult<Session> {
        Ok(Session {
            token_hash: self.token_hash.0.clone(),
            user: self.user,
            signing_key: self.signing_key,
            ml_dsa_key: self.ml_dsa_key.clone(),
            kind: SessionKind::parse(&self.kind).ok_or_else(ApiError::internal)?,
            expires: self.expires,
        })
    }
}

/// The actor the front hands an organization object: the accepted session
/// and where the request came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Forwarded {
    pub authenticated: Authenticated,
    pub ip: IpAddr,
    pub user_agent: Option<String>,
}

impl Forwarded {
    /// The header value: base64url of the JSON.
    ///
    /// # Errors
    ///
    /// Fails only when serialization does.
    pub fn encode(&self) -> anyhow::Result<String> {
        Ok(b64(&serde_json::to_vec(self)?))
    }

    /// The actor a header value carries.
    ///
    /// # Errors
    ///
    /// Fails for anything [`Forwarded::encode`] did not produce.
    pub fn decode(value: &str) -> anyhow::Result<Self> {
        Ok(serde_json::from_slice(&unb64(value)?)?)
    }
}

/// The client address the front reads from `CF-Connecting-IP`.
///
/// An absent or malformed value counts as the unspecified address, which
/// no `allowed_networks` range of an organization admits unless it admits
/// every address.
#[must_use]
pub fn client_address(header: Option<&str>) -> IpAddr {
    header
        .and_then(|value| value.trim().parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// `GET /v1/server` of the hosted deployment: no OIDC, no break-glass and
/// no operator policy. Sign-in is not served yet, so it does not announce
/// passkeys either.
#[must_use]
pub fn hosted_server_info(keys: &ServerKeys) -> ServerInfo {
    server_info(ServerFacts {
        checkpoint_key: Fixed(keys.checkpoint.ed25519.verifying_key().to_bytes()),
        checkpoint_endorsement: Some(keys.endorsement.clone()),
        oidc: false,
        passkeys: false,
        break_glass: false,
        emergency_until: None,
        operator: &OperatorTable::new(),
    })
}

/// The largest request body the front accepts, as the self-hosted
/// server's default `[limits] body_bytes`.
pub const BODY_LIMIT: usize = 1 << 20;

/// The largest commit body the front accepts: below the 32 MiB cap on what
/// a stub's call to an object may carry, which the forwarded commit has to
/// fit.
pub const COMMIT_BODY_LIMIT: usize = 16 << 20;

/// The body limit of a request to `path`.
#[must_use]
pub fn body_limit(path: &str) -> usize {
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if matches!(
        segments.as_slice(),
        ["v1", "orgs", _, "stores", _, "commits"]
    ) {
        COMMIT_BODY_LIMIT
    } else {
        BODY_LIMIT
    }
}

/// Refuses a body of `length` bytes above the limit of `path`.
///
/// # Errors
///
/// Fails with `too_large`.
pub fn require_body_size(path: &str, length: usize) -> ApiResult<()> {
    if length > body_limit(path) {
        Err(ApiError::new(ErrorCode::TooLarge, "request body too large"))
    } else {
        Ok(())
    }
}

/// Refuses an organization the directory does not list, so a request for
/// it answers `unknown_org` without constructing an object.
///
/// The directory lists an organization once its object stored the genesis,
/// so an organization whose directory write failed stays unreachable until
/// the write is repeated; it never names one the objects do not hold.
///
/// # Errors
///
/// Fails with `unknown_org`, and with `internal` when the directory fails.
pub async fn require_listed<D: Directory>(directory: &D, org: Id) -> ApiResult<()> {
    if directory.org_exists(org).await? {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::UnknownOrg, "unknown organization"))
    }
}

impl<C: Connection> AccountDatabase<C> {
    /// The record of `user`, for the organization object's copy.
    fn user_record(&self, user: Id) -> anyhow::Result<Option<UserRecord>> {
        self.db
            .optional(
                "SELECT issuer, subject, email, name, machine, active, created FROM users WHERE id = $1",
                params![user],
            )?
            .map(|row| {
                Ok(UserRecord {
                    issuer: row.text("issuer")?,
                    subject: row.text("subject")?,
                    email: row.text("email")?,
                    name: row.text("name")?,
                    machine: row.flag("machine")?,
                    active: row.flag("active")?,
                    created: row.uint("created")?,
                })
            })
            .transpose()
    }

    /// Checks a request for the front: its session and its proof, recording
    /// the nonce, exactly as the self-hosted server checks one.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` for a session this account does not hold
    /// or that ended, with `invalid_proof` for a bad proof or a reused
    /// nonce, and with `internal` when storage fails.
    pub async fn authenticate(&self, check: &Check, now: Millis) -> ApiResult<Authenticated> {
        let session = load_session(self, &check.token_sha256.0, now).await?;
        verify_proof(self, &session, &check.digested(), now).await?;
        let record = match session.user {
            Some(user) => self.user_record(user)?,
            None => None,
        };
        Ok(Authenticated {
            token_hash: Bytes(session.token_hash),
            user: session.user,
            signing_key: session.signing_key,
            ml_dsa_key: session.ml_dsa_key,
            kind: session.kind.label().to_owned(),
            expires: session.expires,
            record,
        })
    }
}

/// The replayed membership log an organization object keeps between
/// requests. Every request brings it up to the stored head first.
#[derive(Debug, Default)]
pub struct LogCache(RefCell<Option<Arc<OrgLog>>>);

impl LogCache {
    /// Forgets the replayed log, so the next request replays the stored
    /// entries again; a restore that moved the stored log backwards needs
    /// this.
    pub fn clear(&self) {
        self.0.borrow_mut().take();
    }
}

/// The shared handlers' view of one organization object during a request.
struct ObjectBackend<'a, C> {
    db: &'a OrganizationDatabase<C>,
    logs: &'a LogCache,
    operator: &'a OperatorTable,
    now: Millis,
}

impl<C: Connection> Backend for ObjectBackend<'_, C> {
    type Storage = OrganizationDatabase<C>;

    fn storage(&self) -> &OrganizationDatabase<C> {
        self.db
    }

    async fn log(&self, org: Id) -> ApiResult<Arc<OrgLog>> {
        let Some(stored) = self.db.log_last_seq(org).await? else {
            return Err(ApiError::new(ErrorCode::UnknownOrg, "unknown organization"));
        };
        let cached = self
            .logs
            .0
            .borrow()
            .clone()
            .filter(|log| log.state().org == org);
        if let Some(log) = &cached
            && is_current(log, stored)
        {
            return Ok(Arc::clone(log));
        }
        let envelopes = self
            .db
            .log_after(org, cached.as_deref().map(last_seq))
            .await?;
        let log = Arc::new(catch_up(org, cached.as_deref(), envelopes)?);
        *self.logs.0.borrow_mut() = Some(Arc::clone(&log));
        Ok(log)
    }

    fn operator(&self) -> &OperatorTable {
        self.operator
    }

    // The organization object holds no plan record, so no plan refuses a
    // route here.
    async fn admit_route(&self, _: Id, _: &str, _: &str) -> ApiResult<()> {
        Ok(())
    }

    fn now(&self) -> Millis {
        self.now
    }
}

/// A request as an organization object receives it from the front.
#[derive(Debug, Clone, Copy)]
pub struct ForwardedRequest<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: Option<&'a str>,
    pub body: &'a [u8],
    pub actor: &'a Forwarded,
}

/// What an organization object serves requests with besides its storage.
#[derive(Clone, Copy)]
pub struct ObjectContext<'a> {
    pub logs: &'a LogCache,
    pub keys: &'a ServerKeys,
    pub operator: &'a OperatorTable,
    pub now: Millis,
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Serves a forwarded request: refreshes the copy of the actor's user,
    /// runs the shared handler and records a refusal in the organization's
    /// chain, as the self-hosted server does.
    pub async fn serve(&self, context: ObjectContext<'_>, request: ForwardedRequest<'_>) -> Reply {
        let authenticated = &request.actor.authenticated;
        let session = match authenticated.session() {
            Ok(session) => session,
            Err(error) => return Reply::error(error),
        };
        if let (Some(user), Some(record)) = (authenticated.user, &authenticated.record)
            && let Err(error) = self.remember_user(
                NewUser {
                    id: user,
                    issuer: &record.issuer,
                    subject: &record.subject,
                    email: &record.email,
                    name: &record.name,
                    machine: record.machine,
                    created: record.created,
                },
                record.active,
            )
        {
            return Reply::error(error.into());
        }
        let ctx = Arc::new(RequestCtx::new(
            request.actor.ip,
            request.actor.user_agent.clone(),
        ));
        ctx.set_user(session.user, session.kind.label());
        let authed = Authed {
            session,
            body: request.body.to_vec().into(),
            ctx: Arc::clone(&ctx),
            method: request.method.to_owned(),
            path: request.path.to_owned(),
        };
        let backend = ObjectBackend {
            db: self,
            logs: context.logs,
            operator: context.operator,
            now: context.now,
        };
        let reply = match route_org(request.method, request.path) {
            Some((org, route)) => serve_org(&backend, &authed, org, route, request.query).await,
            None => unavailable(),
        };
        if !ctx.audited()
            && let Some(event) = refusal(request.method, request.path, reply.status, reply.code)
            && let Err(error) = self
                .record_refusal(&backend, context.keys, &ctx, request.path, event)
                .await
        {
            report_unrecorded(&error);
        }
        reply
    }

    /// Records a refusal in the chain of the organization the path names.
    /// A refusal for an organization this object does not hold records
    /// nothing: the object has no chain for it.
    async fn record_refusal(
        &self,
        backend: &ObjectBackend<'_, C>,
        keys: &ServerKeys,
        ctx: &RequestCtx,
        path: &str,
        event: Event,
    ) -> ApiResult<()> {
        let Some(org) = org_in_path(path) else {
            return Ok(());
        };
        let log = match backend.log(org).await {
            Ok(log) => log,
            Err(error) if error.code == ErrorCode::UnknownOrg => return Ok(()),
            Err(error) => return Err(error),
        };
        let actor = ctx.actor();
        let origin = Origin {
            user: actor.user,
            device: actor.device,
            session_kind: actor.session_kind,
            ip: Some(ctx.ip.to_string()),
            user_agent: ctx.user_agent.clone(),
        };
        let sealer = Sealer {
            now: backend.now,
            log_head: Some(log.head()),
            checkpoint_every: u64::MAX,
            key: &keys.checkpoint,
        };
        let event = event.org(org);
        self.append_audit(&chain(Some(org)), |head| {
            sealer
                .seal(head, event, origin)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await?;
        ctx.mark_audited();
        Ok(())
    }
}

/// Reports a refusal that could not be recorded; the reply still goes out,
/// as in the self-hosted server.
#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    allow(clippy::missing_const_for_fn)
)]
fn report_unrecorded(error: &ApiError) {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    worker::console_error!("cannot audit a refused request: {}", error.message);
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let _ = error;
}

pub mod pages;
mod sign_in;
#[cfg(test)]
mod tests;
