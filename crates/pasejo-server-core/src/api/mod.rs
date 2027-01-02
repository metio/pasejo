// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Request handling shared by every backend.
//!
//! Handlers are async functions over a [`Backend`] and an authenticated
//! request ([`Authed`]). The self-hosted server calls them from its axum
//! handlers; the Workers backend parses a request into its parts and
//! dispatches it through [`serve_org`]. Neither depends on the other's HTTP
//! stack, and a handler's future is `Send` exactly when the backend's
//! storage futures are.

mod access;
mod effects;
mod enrollments;
mod epochs;
pub mod grants;
mod log;
pub mod logins;
pub mod orgs;
pub mod passkeys;
mod plan;
mod refusal;
mod reply;
mod server;
pub mod sessions;

use std::sync::Arc;

use axum::body::Bytes;
use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Body, OrgLog};
use pasejo_protocol::{Id, Millis};
use serde::de::DeserializeOwned;

pub use self::access::OrgAccess;
pub use self::effects::{Effect, MembershipChange};
pub use self::enrollments::{enroll, enrollments, membership_of, refuse_enrollment, users};
pub use self::epochs::start_epoch;
pub use self::log::{append, cosign, proposals, propose};
pub use self::plan::plan;
pub use self::refusal::{audited_path, org_in_path, refusal};
pub use self::reply::Reply;
pub use self::server::{ServerFacts, server_info};
use crate::audit::Event;
use crate::auth::{Session, SessionKind};
use crate::context::RequestCtx;
use crate::error::{ApiError, ApiResult};
use crate::plans::{Limits, PlanRecord};
use crate::policy::OperatorTable;
use crate::storage::{LogStorage, MemberStorage, NewEpoch, NewOrg, ScimStorage};

/// What the shared handlers run against.
///
/// One backend's storage, its replayed membership logs, the operator's
/// policy, its clock, its audit chains and what it does beyond its own
/// storage when the log changes.
#[allow(async_fn_in_trait)]
pub trait Backend {
    type Storage: LogStorage + MemberStorage + ScimStorage;

    /// What [`Backend::lock_appends`] holds while an entry is checked and
    /// stored.
    type AppendGuard;

    fn storage(&self) -> &Self::Storage;

    /// The organization's current membership log.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` when the organization has no log.
    async fn log(&self, org: Id) -> ApiResult<Arc<OrgLog>>;

    /// The operator's policy table; empty when the operator sets none.
    fn operator(&self) -> &OperatorTable;

    /// Refuses a request to `org` by `method` on `path` that the
    /// organization's plan does not allow now.
    ///
    /// # Errors
    ///
    /// Fails with `plan_lapsed` or `plan_disabled`, or when storage fails.
    async fn admit_route(&self, org: Id, method: &str, path: &str) -> ApiResult<()>;

    /// Refuses an entry to `log`'s organization that its plan does not
    /// allow.
    ///
    /// # Errors
    ///
    /// Fails with `plan_lapsed`, `plan_disabled` or `plan_limit`, or when
    /// storage fails.
    async fn admit_entry(&self, log: &OrgLog, body: &Body) -> ApiResult<()>;

    /// The plan record of `org` with the catalog's limits of the plan it
    /// names, which are `None` for a plan the catalog lacks. Answers `None`
    /// for an organization without a record.
    ///
    /// # Errors
    ///
    /// Fails when storage does.
    async fn plan(&self, org: Id) -> ApiResult<Option<(PlanRecord, Option<Limits>)>>;

    /// The bytes of every stored object version of `org`'s stores.
    ///
    /// # Errors
    ///
    /// Fails when storage does.
    async fn storage_bytes(&self, org: Id) -> ApiResult<u64>;

    fn now(&self) -> Millis;

    /// Whether every organization of this backend takes post-quantum
    /// recipients only, whatever its own `pq_wrappings` setting says: its
    /// handlers then refuse an entry or enrollment that brings in a device
    /// or recovery recipient whose wrappings a classic key opens (see
    /// [`crate::admission::admit_post_quantum`]). The self-hosted server
    /// leaves recipients to each organization's log.
    fn post_quantum_only(&self) -> bool {
        false
    }

    /// Whether every organization's wrappings must be post-quantum, whatever
    /// its own `pq_wrappings` setting says: uploads then pass
    /// [`crate::stores::check_post_quantum`] as required.
    fn require_pq_wrappings(&self) -> bool {
        self.post_quantum_only()
    }

    /// The largest body of a request that carries a log entry alone. An
    /// entry that arrives with its epoch's wrappings, in a body that may be
    /// larger, keeps to it as well.
    fn entry_limit(&self) -> usize;

    /// The roots and revocations device attestations are checked against.
    fn anchors(&self) -> &Anchors;

    /// Serializes the appends to `org`'s log within this backend, so that
    /// an append checked against the current log is not overtaken by
    /// another before it is stored. Storage refuses a second entry at the
    /// same sequence number either way; the guard only spares concurrent
    /// requests a conflict answer.
    async fn lock_appends(&self, org: Id) -> Self::AppendGuard;

    /// Records `event` in its chain for the request behind `ctx`, and marks
    /// the request audited.
    ///
    /// # Errors
    ///
    /// Fails when the event cannot be stored; the handler must then not
    /// serve what the event describes.
    async fn record(&self, ctx: &RequestCtx, event: Event) -> ApiResult<()>;

    /// Carries out what a change of an organization asks of the rest of
    /// the backend: ending sessions, and keeping the organizations an
    /// account lists.
    ///
    /// # Errors
    ///
    /// Fails when the backend cannot.
    async fn carry_out(&self, effect: Effect) -> ApiResult<()>;

    /// Stores an accepted entry at `seq` together with the effects it asks
    /// for. A backend that delivers effects later keeps them in the same
    /// transaction as the entry, so no entry is stored without them.
    /// Answers `false` and stores and carries out nothing when another
    /// entry holds `seq`.
    ///
    /// # Errors
    ///
    /// Fails when storage does.
    async fn commit_entry(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        effects: Vec<Effect>,
    ) -> ApiResult<bool>;

    /// Stores an accepted `store.epoch` entry at `seq` together with the
    /// chain link and the wrappings of its epoch. Answers `false` and stores
    /// none of them when another entry holds `seq`.
    ///
    /// # Errors
    ///
    /// Fails when storage does; nothing is stored then.
    async fn commit_epoch(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        epoch: NewEpoch<'_>,
    ) -> ApiResult<bool> {
        Ok(self
            .storage()
            .append_epoch(org, seq, envelope, time, epoch)
            .await?)
    }

    /// Creates an organization with its genesis together with the effects
    /// the founding asks for, as [`Backend::commit_entry`] stores an entry.
    /// Answers `false` and stores and carries out nothing when the
    /// organization exists.
    ///
    /// # Errors
    ///
    /// Fails when storage does.
    async fn commit_genesis(&self, org: NewOrg<'_>, effects: Vec<Effect>) -> ApiResult<bool>;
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

/// An organization route the shared handlers serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrgRoute {
    /// `GET /v1/orgs/{org}/log`
    Log,
    /// `POST /v1/orgs/{org}/log`
    Append,
    /// `POST /v1/orgs/{org}/log/proposals`
    Propose,
    /// `GET /v1/orgs/{org}/log/proposals`
    Proposals,
    /// `POST /v1/orgs/{org}/log/proposals/{proposal}/cosign`
    Cosign { proposal: Id },
    /// `POST /v1/orgs/{org}/enrollments`
    Enroll,
    /// `GET /v1/orgs/{org}/enrollments`
    Enrollments,
    /// `GET /v1/orgs/{org}/enrollments/{device}`
    EnrollmentStatus { device: Id },
    /// `DELETE /v1/orgs/{org}/enrollments/{device}`
    RefuseEnrollment { device: Id },
    /// `GET /v1/orgs/{org}/users`
    Users,
    /// `GET /v1/orgs/{org}/plan`
    Plan,
    /// `POST /v1/orgs/{org}/stores/{store}/epochs`
    StartEpoch { store: Id },
}

impl OrgRoute {
    /// The method and route pattern the self-hosted server mounts this
    /// route at, the form `paper::in_scope` compares.
    #[must_use]
    pub const fn pattern(self) -> (&'static str, &'static str) {
        match self {
            Self::Log => ("GET", "/v1/orgs/{org}/log"),
            Self::Append => ("POST", "/v1/orgs/{org}/log"),
            Self::Propose => ("POST", "/v1/orgs/{org}/log/proposals"),
            Self::Proposals => ("GET", "/v1/orgs/{org}/log/proposals"),
            Self::Cosign { .. } => ("POST", "/v1/orgs/{org}/log/proposals/{id}/cosign"),
            Self::Enroll => ("POST", "/v1/orgs/{org}/enrollments"),
            Self::Enrollments => ("GET", "/v1/orgs/{org}/enrollments"),
            Self::EnrollmentStatus { .. } => ("GET", "/v1/orgs/{org}/enrollments/{device}"),
            Self::RefuseEnrollment { .. } => ("DELETE", "/v1/orgs/{org}/enrollments/{device}"),
            Self::Users => ("GET", "/v1/orgs/{org}/users"),
            Self::Plan => ("GET", "/v1/orgs/{org}/plan"),
            Self::StartEpoch { .. } => ("POST", "/v1/orgs/{org}/stores/{store}/epochs"),
        }
    }
}

/// The organization and route `method` and `path` name, or `None` for a
/// request the shared handlers do not serve.
#[must_use]
pub fn route_org(method: &str, path: &str) -> Option<(Id, OrgRoute)> {
    let rest = path.strip_prefix("/v1/orgs/")?;
    let mut segments = rest.split('/');
    let org = crate::parse_id(segments.next()?).ok()?;
    let route = match (method, segments.collect::<Vec<_>>().as_slice()) {
        ("GET", ["log"]) => OrgRoute::Log,
        ("POST", ["log"]) => OrgRoute::Append,
        ("POST", ["log", "proposals"]) => OrgRoute::Propose,
        ("GET", ["log", "proposals"]) => OrgRoute::Proposals,
        ("POST", ["log", "proposals", proposal, "cosign"]) => OrgRoute::Cosign {
            proposal: crate::parse_id(proposal).ok()?,
        },
        ("POST", ["enrollments"]) => OrgRoute::Enroll,
        ("GET", ["enrollments"]) => OrgRoute::Enrollments,
        ("GET", ["enrollments", device]) => OrgRoute::EnrollmentStatus {
            device: crate::parse_id(device).ok()?,
        },
        ("DELETE", ["enrollments", device]) => OrgRoute::RefuseEnrollment {
            device: crate::parse_id(device).ok()?,
        },
        ("GET", ["users"]) => OrgRoute::Users,
        ("GET", ["plan"]) => OrgRoute::Plan,
        ("POST", ["stores", store, "epochs"]) => OrgRoute::StartEpoch {
            store: crate::parse_id(store).ok()?,
        },
        _ => return None,
    };
    Some((org, route))
}

/// The value of `name` in a query string, decoded.
fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

/// `201` with the value, or the refusal.
fn created<T: serde::Serialize>(result: ApiResult<T>) -> Reply {
    match result {
        Ok(value) => Reply::json(201, &value),
        Err(error) => Reply::error(error),
    }
}

/// Serves an organization route for an authenticated request.
pub async fn serve_org<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    route: OrgRoute,
    query: Option<&str>,
) -> Reply {
    let (method, pattern) = route.pattern();
    if authed.session.kind == SessionKind::Paper && !crate::paper::in_scope(method, pattern) {
        return Reply::error(ApiError::forbidden(
            "a paper device's session may not do this",
        ));
    }
    match route {
        OrgRoute::Log => {
            let since = query_value(query, "since").and_then(|since| since.parse().ok());
            Reply::from_result(orgs::log_page(backend, authed, org, since).await)
        }
        OrgRoute::Append => Reply::from_result(append(backend, authed, org).await),
        OrgRoute::Propose => created(propose(backend, authed, org).await),
        OrgRoute::Proposals => Reply::from_result(proposals(backend, authed, org).await),
        OrgRoute::Cosign { proposal } => {
            Reply::from_result(cosign(backend, authed, org, proposal).await)
        }
        OrgRoute::Enroll => created(enroll(backend, authed, org).await),
        OrgRoute::Enrollments => Reply::from_result(enrollments(backend, authed, org).await),
        OrgRoute::EnrollmentStatus { device } => {
            Reply::from_result(orgs::enrollment_status(backend, authed, org, device).await)
        }
        OrgRoute::RefuseEnrollment { device } => {
            Reply::empty(refuse_enrollment(backend, authed, org, device).await)
        }
        OrgRoute::Users => Reply::from_result(users(backend, authed, org).await),
        OrgRoute::Plan => Reply::from_result(plan(backend, authed, org).await),
        OrgRoute::StartEpoch { store } => {
            Reply::from_result(start_epoch(backend, authed, org, store).await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_routes_name_their_organization_and_route() {
        let org = Id::random();
        let device = Id::random();
        assert_eq!(
            route_org("GET", &format!("/v1/orgs/{org}/log")),
            Some((org, OrgRoute::Log))
        );
        assert_eq!(
            route_org("GET", &format!("/v1/orgs/{org}/enrollments/{device}")),
            Some((org, OrgRoute::EnrollmentStatus { device }))
        );
        assert_eq!(
            route_org("DELETE", &format!("/v1/orgs/{org}/enrollments/{device}")),
            Some((org, OrgRoute::RefuseEnrollment { device }))
        );
        let proposal = Id::random();
        for (method, path, route) in [
            ("POST", "log".to_owned(), OrgRoute::Append),
            ("POST", "log/proposals".to_owned(), OrgRoute::Propose),
            ("GET", "log/proposals".to_owned(), OrgRoute::Proposals),
            (
                "POST",
                format!("log/proposals/{proposal}/cosign"),
                OrgRoute::Cosign { proposal },
            ),
            ("POST", "enrollments".to_owned(), OrgRoute::Enroll),
            ("GET", "enrollments".to_owned(), OrgRoute::Enrollments),
            ("GET", "users".to_owned(), OrgRoute::Users),
            ("GET", "plan".to_owned(), OrgRoute::Plan),
            (
                "POST",
                format!("stores/{device}/epochs"),
                OrgRoute::StartEpoch { store: device },
            ),
        ] {
            assert_eq!(
                route_org(method, &format!("/v1/orgs/{org}/{path}")),
                Some((org, route)),
                "{method} {path}"
            );
        }
    }

    #[test]
    fn paper_sessions_reach_only_the_routes_in_their_scope() {
        assert!(crate::paper::in_scope(
            OrgRoute::Log.pattern().0,
            OrgRoute::Log.pattern().1
        ));
        let device = Id::random();
        for route in [
            OrgRoute::EnrollmentStatus { device },
            OrgRoute::RefuseEnrollment { device },
        ] {
            let (method, pattern) = route.pattern();
            assert!(!crate::paper::in_scope(method, pattern), "{method}");
        }
    }

    #[test]
    fn other_requests_are_not_routed() {
        let org = Id::random();
        for (method, path) in [
            ("PUT", format!("/v1/orgs/{org}/log")),
            ("GET", format!("/v1/orgs/{org}/log/x")),
            ("POST", format!("/v1/orgs/{org}/log/proposals/nope/cosign")),
            ("POST", format!("/v1/orgs/{org}/users")),
            ("PUT", format!("/v1/orgs/{org}/plan")),
            ("GET", format!("/v1/orgs/{org}/plan/x")),
            ("GET", format!("/v1/orgs/{org}/enrollments/nope")),
            ("DELETE", format!("/v1/orgs/{org}/enrollments/nope")),
            ("DELETE", format!("/v1/orgs/{org}/enrollments")),
            ("GET", "/v1/orgs/nope/log".to_owned()),
            ("GET", format!("/v1/orgs/{org}")),
            ("GET", "/v1/server".to_owned()),
        ] {
            assert_eq!(route_org(method, &path), None, "{method} {path}");
        }
    }

    #[test]
    fn query_values_are_decoded() {
        assert_eq!(
            query_value(Some("a=1&since=%32"), "since"),
            Some("2".into())
        );
        assert_eq!(query_value(Some("a=1"), "since"), None);
        assert_eq!(query_value(None, "since"), None);
    }
}
