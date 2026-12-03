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
pub mod grants;
pub mod logins;
pub mod orgs;
pub mod passkeys;
mod refusal;
mod reply;
mod server;

use std::sync::Arc;

use axum::body::Bytes;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::{Id, Millis};
use serde::de::DeserializeOwned;

pub use self::access::OrgAccess;
pub use self::refusal::{audited_path, org_in_path, refusal};
pub use self::reply::Reply;
pub use self::server::{ServerFacts, server_info};
use crate::auth::{Session, SessionKind};
use crate::context::RequestCtx;
use crate::error::{ApiError, ApiResult};
use crate::policy::OperatorTable;
use crate::storage::{LogStorage, MemberStorage, ScimStorage};

/// What the shared handlers run against: one backend's storage, its
/// replayed membership logs, the operator's policy and its clock.
#[allow(async_fn_in_trait)]
pub trait Backend {
    type Storage: LogStorage + MemberStorage + ScimStorage;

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

    fn now(&self) -> Millis;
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
    /// `GET /v1/orgs/{org}/enrollments/{device}`
    EnrollmentStatus { device: Id },
}

impl OrgRoute {
    /// The method and route pattern the self-hosted server mounts this
    /// route at, the form `paper::in_scope` compares.
    #[must_use]
    pub const fn pattern(self) -> (&'static str, &'static str) {
        match self {
            Self::Log => ("GET", "/v1/orgs/{org}/log"),
            Self::EnrollmentStatus { .. } => ("GET", "/v1/orgs/{org}/enrollments/{device}"),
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
        ("GET", ["enrollments", device]) => OrgRoute::EnrollmentStatus {
            device: crate::parse_id(device).ok()?,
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
        OrgRoute::EnrollmentStatus { device } => {
            Reply::from_result(orgs::enrollment_status(backend, authed, org, device).await)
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
    }

    #[test]
    fn paper_sessions_reach_only_the_routes_in_their_scope() {
        assert!(crate::paper::in_scope(
            OrgRoute::Log.pattern().0,
            OrgRoute::Log.pattern().1
        ));
        let status = OrgRoute::EnrollmentStatus {
            device: Id::random(),
        };
        assert!(!crate::paper::in_scope(
            status.pattern().0,
            status.pattern().1
        ));
    }

    #[test]
    fn other_requests_are_not_routed() {
        let org = Id::random();
        for (method, path) in [
            ("POST", format!("/v1/orgs/{org}/log")),
            ("GET", format!("/v1/orgs/{org}/log/x")),
            ("GET", format!("/v1/orgs/{org}/enrollments/nope")),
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
