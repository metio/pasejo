// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Which part of the deployment answers a request.

use pasejo_protocol::Id;
use pasejo_server_core::parse_id;

/// The Durable Object namespace of the organization objects.
pub const ORGANIZATIONS: &str = "ORGANIZATIONS";

/// The Durable Object namespace of the account objects.
pub const ACCOUNTS: &str = "ACCOUNTS";

/// The Durable Object namespace of the device grant objects, one per user
/// code.
pub const GRANTS: &str = "GRANTS";

/// The D1 database of the directory.
pub const DIRECTORY: &str = "DIRECTORY";

/// The path of the watchdog's check, sent to objects by the cron trigger.
///
/// [`route`] keeps it at the front, so no client request reaches an
/// object with it; an object that received it anyway would only re-arm an
/// alarm that stopped.
pub const WATCHDOG_PATH: &str = "/_pasejo/watchdog";

/// Where every object is created and kept.
pub const JURISDICTION: &str = "eu";

/// The part of the deployment that answers a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The object of one organization, for `/v1/orgs/{org}/…`.
    Organization(Id),
    /// The front Worker, for everything else: the server's description,
    /// sign-in, the account, creating and listing organizations, the
    /// console.
    Front,
}

/// The route of a request for `path`. A path naming no well-formed
/// organization identifier stays at the front, which refuses it as the
/// self-hosted server would.
#[must_use]
pub fn route(path: &str) -> Route {
    path.strip_prefix("/v1/orgs/")
        .and_then(|rest| rest.split_once('/'))
        .and_then(|(org, _)| parse_id(org).ok())
        .map_or(Route::Front, Route::Organization)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn organization_requests_go_to_their_object() {
        let org = Id::random();
        assert_eq!(
            route(&format!("/v1/orgs/{org}/log")),
            Route::Organization(org)
        );
        assert_eq!(
            route(&format!("/v1/orgs/{org}/stores/x/index")),
            Route::Organization(org)
        );
    }

    #[test]
    fn everything_else_stays_at_the_front() {
        let org = Id::random();
        for path in [
            "/v1/orgs".to_owned(),
            "/v1/orgs/".to_owned(),
            format!("/v1/orgs/{org}"),
            "/v1/orgs/not-an-id/log".to_owned(),
            "/v1/server".to_owned(),
            format!("/v2/orgs/{org}/log"),
            "/auth/verify".to_owned(),
            WATCHDOG_PATH.to_owned(),
        ] {
            assert_eq!(route(&path), Route::Front, "{path}");
        }
    }
}
