// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The machine users an organization creates, and what a session may do
//! that a SPIFFE ID bound in the organization's log started.
//!
//! The admins of one organization decide which workload signs in as which
//! machine user, and other organizations the user belongs to did not. The
//! session therefore reaches the organization whose log holds the binding
//! and nothing else, and only while that log still holds the same binding.

use std::collections::BTreeSet;
use std::sync::Arc;

use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::OrgLog;

use crate::api::Backend;
use crate::auth::{Binding, Session};
use crate::error::{ApiError, ApiResult};

/// The requests outside an organization that a confined session may make,
/// as method and route.
const OUTSIDE: [(&str, &str); 3] = [
    ("POST", "/v1/auth/logout"),
    ("GET", "/v1/me"),
    ("GET", "/v1/audit/trees"),
];

/// The most machine users the admins of one organization create. Users are
/// never deleted, so without a limit one organization could fill the
/// server's user table.
pub const MAX_MACHINES: usize = 1_000;

const MAX_MACHINE_NAME_LEN: usize = 64;

/// Checks the name of a machine user: 1 to 64 lowercase letters, digits,
/// dots, dashes and underscores, the first a letter or digit.
///
/// # Errors
///
/// Fails with `bad_request`.
pub fn check_machine_name(name: &str) -> ApiResult<()> {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    let valid = name.len() <= MAX_MACHINE_NAME_LEN
        && name.bytes().next().is_some_and(alphanumeric)
        && name
            .bytes()
            .all(|byte| alphanumeric(byte) || matches!(byte, b'.' | b'-' | b'_'));
    if valid {
        Ok(())
    } else {
        Err(ApiError::bad_request(
            "a machine's name is 1 to 64 of a-z, 0-9, '.', '-' and '_', starting with a letter or digit",
        ))
    }
}

/// Whether a confined session may call `route`, the pattern the request
/// matched, with `method`. Which organization a request names is not part
/// of the pattern; [`crate::api::OrgAccess`] compares it.
#[must_use]
pub fn in_scope(method: &str, route: &str) -> bool {
    route.starts_with("/v1/orgs/{org}/")
        || OUTSIDE
            .iter()
            .any(|(allowed, pattern)| *allowed == method && *pattern == route)
}

impl Binding {
    /// Refuses a session of `user` once `log`, the current log of the
    /// binding's organization, no longer holds the binding.
    ///
    /// The log drops it when an admin unbinds the machine, binds another
    /// ID, distrusts the trust domain or removes the member. Binding the
    /// same ID again makes another binding, so the session stays refused.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized`.
    pub fn require(&self, user: Option<Id>, log: &OrgLog) -> ApiResult<()> {
        let stands = user
            .and_then(|user| log.state().workloads.get(&user))
            .is_some_and(|workload| {
                workload.spiffe_id.as_ref() == Some(&self.spiffe_id)
                    && workload.bound_seq == Some(self.seq)
            });
        if stands {
            Ok(())
        } else {
            Err(no_longer_bound())
        }
    }
}

fn no_longer_bound() -> ApiError {
    ApiError::unauthorized("the binding that started this session has ended")
}

/// The users whose binding in `before` no longer stands in `after`, the log
/// of the same organization some entries later: unbound, bound to another
/// ID, distrusted with their domain, or removed.
#[must_use]
pub fn ended(before: &OrgLog, after: &OrgLog) -> BTreeSet<Id> {
    let now = &after.state().workloads;
    before
        .state()
        .workloads
        .iter()
        .filter(|(user, workload)| {
            workload.bound_seq.is_some()
                && now.get(user).and_then(|now| now.bound_seq) != workload.bound_seq
        })
        .map(|(user, _)| *user)
        .collect()
}

/// The log of the organization `session` is confined to, once it is found
/// to hold the binding that started the session.
///
/// Answers `None` for a session that is not confined. For requests outside the
/// organization, which load no log themselves.
///
/// # Errors
///
/// Fails with `unauthorized` when the binding or its organization is gone,
/// and when storage fails.
pub async fn require_binding<B: Backend>(
    backend: &B,
    session: &Session,
) -> ApiResult<Option<Arc<OrgLog>>> {
    let Some(binding) = &session.binding else {
        return Ok(None);
    };
    let log = backend.log(binding.org).await.map_err(|error| {
        if error.code == ErrorCode::UnknownOrg {
            no_longer_bound()
        } else {
            error
        }
    })?;
    binding.require(session.user, &log)?;
    Ok(Some(log))
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::log::{Body, MemberWorkload, RoleChange, SpiffeTrust};
    use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};

    use super::*;
    use crate::fixtures::Org;

    fn spiffe_id(path: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://example.org/{path}")).unwrap()
    }

    fn trust(org: &mut Org, trusted: bool) {
        org.append(Body::SpiffeTrust(SpiffeTrust {
            trust_domain: TrustDomain::parse("example.org").unwrap(),
            trusted,
        }));
    }

    fn bind(org: &mut Org, user: Id, path: Option<&str>) {
        org.append(Body::MemberWorkload(MemberWorkload {
            user,
            spiffe_id: path.map(spiffe_id),
            devices: Vec::new(),
        }));
    }

    /// The binding `user` has now.
    fn binding(org: &Org, user: Id) -> Binding {
        let workload = &org.log.state().workloads[&user];
        Binding {
            org: org.log.state().org,
            spiffe_id: workload.spiffe_id.clone().unwrap(),
            seq: workload.bound_seq.unwrap(),
        }
    }

    #[test]
    fn machine_names_are_short_and_plain() {
        for name in ["a", "0", "ci", "build-1.eu_west", &"x".repeat(64)] {
            assert!(check_machine_name(name).is_ok(), "{name}");
        }
        for name in [
            "",
            "-a",
            ".a",
            "_a",
            "CI",
            "a b",
            "a/b",
            "ä",
            &"x".repeat(65),
        ] {
            assert!(check_machine_name(name).is_err(), "{name}");
        }
    }

    #[test]
    fn confined_sessions_reach_their_organization_and_three_requests_outside() {
        for (method, route) in [
            ("GET", "/v1/orgs/{org}/log"),
            ("POST", "/v1/orgs/{org}/stores/{store}/objects"),
            ("POST", "/v1/auth/logout"),
            ("GET", "/v1/me"),
            ("GET", "/v1/audit/trees"),
        ] {
            assert!(in_scope(method, route), "{method} {route}");
        }
        for (method, route) in [
            ("POST", "/v1/orgs"),
            ("POST", "/v1/me"),
            ("GET", "/v1/me/audit"),
            ("POST", "/v1/invitations/redeem"),
            ("GET", "/v1/audit"),
            ("GET", "/v1/orgs/0123/log"),
            ("GET", ""),
        ] {
            assert!(!in_scope(method, route), "{method} {route}");
        }
    }

    #[test]
    fn a_binding_stands_for_its_user_and_id_until_the_log_ends_it() {
        let mut org = Org::new();
        let user = org.add_member();
        trust(&mut org, true);
        bind(&mut org, user, Some("ci"));
        let held = binding(&org, user);
        held.require(Some(user), &org.log).unwrap();
        // Restating the record keeps the binding.
        bind(&mut org, user, Some("ci"));
        held.require(Some(user), &org.log).unwrap();
        for (user, binding) in [
            (None, held.clone()),
            (Some(org.founder), held.clone()),
            (
                Some(user),
                Binding {
                    spiffe_id: spiffe_id("other"),
                    ..held.clone()
                },
            ),
            (
                Some(user),
                Binding {
                    seq: held.seq - 1,
                    ..held.clone()
                },
            ),
        ] {
            let error = binding.require(user, &org.log).unwrap_err();
            assert_eq!(error.code, ErrorCode::Unauthorized);
        }
    }

    #[test]
    fn a_new_binding_does_not_revive_an_ended_one() {
        type End = fn(&mut Org, Id);
        let ends: [End; 4] = [
            |org, user| bind(org, user, None),
            |org, user| bind(org, user, Some("other")),
            |org, _| {
                trust(org, false);
                trust(org, true);
            },
            |org, user| {
                for role in [RoleChange::None, RoleChange::Member] {
                    org.append(Body::MemberRole { user, role });
                }
            },
        ];
        for end in ends {
            let mut org = Org::new();
            let user = org.add_member();
            trust(&mut org, true);
            bind(&mut org, user, Some("ci"));
            let other = org.add_member();
            bind(&mut org, other, None);
            let held = binding(&org, user);
            let before = org.log.clone();
            end(&mut org, user);
            assert_eq!(ended(&before, &org.log), BTreeSet::from([user]));
            assert_eq!(ended(&org.log, &org.log), BTreeSet::new());
            assert!(held.require(Some(user), &org.log).is_err());
            let before = org.log.clone();
            bind(&mut org, user, Some("ci"));
            let rebound = before
                .state()
                .workloads
                .get(&user)
                .is_some_and(|workload| workload.bound_seq.is_some());
            assert_eq!(ended(&before, &org.log).contains(&user), rebound);
            assert!(held.require(Some(user), &org.log).is_err());
            binding(&org, user).require(Some(user), &org.log).unwrap();
        }
    }
}
