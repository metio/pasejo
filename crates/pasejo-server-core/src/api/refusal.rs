// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The audit event of a refused request.

use std::str::FromStr;

use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;

use crate::audit::Event;

/// Whether a refused request on `path` is audited. Paths outside the API
/// are left out so that scanners probing for files cannot fill the chain.
#[must_use]
pub fn audited_path(path: &str) -> bool {
    path.starts_with("/v1/") || path.starts_with("/scim/") || path.starts_with("/auth/")
}

/// The organization a path names, for attributing a refusal.
#[must_use]
pub fn org_in_path(path: &str) -> Option<Id> {
    let rest = path
        .strip_prefix("/v1/orgs/")
        .or_else(|| path.strip_prefix("/scim/v2/"))?;
    Id::from_str(rest.split('/').next()?).ok()
}

/// The event recording a request answered with `status` and `code`.
///
/// `None` when it succeeded, is a client polling for a pending sign-in, or
/// lies outside the API. A request whose handler audited its own refusal
/// records nothing more; that check is the caller's.
#[must_use]
pub fn refusal(method: &str, path: &str, status: u16, code: Option<ErrorCode>) -> Option<Event> {
    let polling = matches!(
        code,
        Some(ErrorCode::AuthorizationPending | ErrorCode::SlowDown)
    );
    if status < 400 || polling || !audited_path(path) {
        return None;
    }
    let label = code.map_or_else(
        || status.to_string(),
        |code| {
            serde_json::to_value(code)
                .ok()
                .and_then(|value| value.as_str().map(ToOwned::to_owned))
                .unwrap_or_default()
        },
    );
    Some(Event::denied("request.refused").detail(format!("{method} {path} {status} {label}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_name_their_organization() {
        let org = Id([7; 16]);
        assert_eq!(org_in_path(&format!("/v1/orgs/{org}/stores")), Some(org));
        assert_eq!(org_in_path(&format!("/scim/v2/{org}/Users")), Some(org));
        assert_eq!(org_in_path("/v1/orgs/zzz/stores"), None);
        assert_eq!(org_in_path("/v1/me"), None);
    }

    #[test]
    fn only_api_paths_are_audited() {
        assert!(audited_path("/v1/me"));
        assert!(audited_path("/scim/v2/x/Users"));
        assert!(audited_path("/auth/callback"));
        assert!(!audited_path("/wp-login.php"));
        assert!(!audited_path("/console/x.js"));
    }

    #[test]
    fn refusals_are_labelled_by_their_code_or_status() {
        let event = refusal("GET", "/v1/me", 401, Some(ErrorCode::Unauthorized)).unwrap();
        assert_eq!(event.detail.as_deref(), Some("GET /v1/me 401 unauthorized"));
        let event = refusal("GET", "/v1/nothing", 404, None).unwrap();
        assert_eq!(event.detail.as_deref(), Some("GET /v1/nothing 404 404"));
    }

    #[test]
    fn successes_polls_and_other_paths_record_nothing() {
        assert!(refusal("GET", "/v1/me", 200, None).is_none());
        assert!(
            refusal(
                "POST",
                "/v1/auth/token",
                400,
                Some(ErrorCode::AuthorizationPending)
            )
            .is_none()
        );
        assert!(refusal("POST", "/v1/auth/token", 429, Some(ErrorCode::SlowDown)).is_none());
        assert!(refusal("GET", "/wp-login.php", 404, None).is_none());
    }
}
