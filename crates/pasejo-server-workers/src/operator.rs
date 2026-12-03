// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The operator's restore routes of the hosted service.
//!
//! `/_operator/orgs/{org}/…` sits behind a Cloudflare Access application
//! and answers only a request that carries both a valid Access token (see
//! [`crate::access`]) and a bearer token whose SHA-256, in lowercase hex,
//! is the Worker's `OPERATOR_TOKEN_SHA256` secret; without the secret or
//! the Access variables the routes do not exist. They list, take and
//! delete an organization's snapshots, restore its object from a snapshot
//! or from a point in time, and undo a point-in-time recovery. Organization
//! admins have no part in them: a restore rolls back the whole organization,
//! which is the operator's incident to run, and the organization learns of it
//! through the `org.restore` event in its audit chain.
//!
//! The front checks the token and calls the organization's object at the
//! internal paths below, which no outside request reaches, because the
//! front forwards only `/v1/orgs/{org}/…`.

use std::str::FromStr;

use pasejo_protocol::encoding::sha256;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

/// The secret holding the SHA-256 of the operator's token, in hex.
pub const TOKEN_SHA256: &str = "OPERATOR_TOKEN_SHA256";

/// The prefix of the operator's routes.
pub const PREFIX: &str = "/_operator/orgs/";

/// Takes a snapshot of the object now and writes it to the bucket.
pub const SNAPSHOT_TAKE_PATH: &str = "/_pasejo/snapshot/take";
/// Restores the object from a snapshot in the bucket ([`RestoreSnapshot`]).
pub const SNAPSHOT_RESTORE_PATH: &str = "/_pasejo/snapshot/restore";
/// Arranges a point-in-time recovery for the object's next start
/// ([`PointInTime`]); answers [`Scheduled`].
pub const RECOVERY_SCHEDULE_PATH: &str = "/_pasejo/recovery/schedule";
/// Arranges a recovery to a bookmark, such as the undo bookmark of an
/// earlier recovery, for the object's next start ([`RestoreBookmark`]);
/// answers [`Scheduled`].
pub const RECOVERY_BOOKMARK_PATH: &str = "/_pasejo/recovery/bookmark";
/// Restarts the object, which completes the arranged recovery.
pub const RECOVERY_RESTART_PATH: &str = "/_pasejo/recovery/restart";
/// Records the completed recovery in the organization's chain
/// ([`RecordRecovery`]).
pub const RECOVERY_RECORD_PATH: &str = "/_pasejo/recovery/record";

/// What the operator asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// `GET …/snapshots`: the days of the organization's snapshots.
    ListSnapshots,
    /// `POST …/snapshots`: a snapshot now, besides the nightly one.
    TakeSnapshot,
    /// `DELETE …/snapshots`: every snapshot of the organization.
    DeleteSnapshots,
    /// `POST …/restore/snapshot` with [`RestoreSnapshot`].
    RestoreSnapshot,
    /// `POST …/restore/point-in-time` with [`PointInTime`].
    RestorePointInTime,
    /// `POST …/restore/undo` with the undo bookmark of a recovery.
    UndoRecovery,
}

/// The organization and call of an operator route, or `None` for any
/// other path or method.
#[must_use]
pub fn route(method: &str, path: &str) -> Option<(Id, Call)> {
    let rest = path.strip_prefix(PREFIX)?;
    let (org, action) = rest.split_once('/')?;
    let org = Id::from_str(org).ok()?;
    let call = match (method, action) {
        ("GET", "snapshots") => Call::ListSnapshots,
        ("POST", "snapshots") => Call::TakeSnapshot,
        ("DELETE", "snapshots") => Call::DeleteSnapshots,
        ("POST", "restore/snapshot") => Call::RestoreSnapshot,
        ("POST", "restore/point-in-time") => Call::RestorePointInTime,
        ("POST", "restore/undo") => Call::UndoRecovery,
        _ => return None,
    };
    Some((org, call))
}

/// Whether the `Authorization` header carries the operator's token.
///
/// `expected` is the configured SHA-256 in hex; a missing or malformed one
/// admits nobody. The digests are compared without an early exit.
#[must_use]
pub fn authorized(header: Option<&str>, expected: Option<&str>) -> bool {
    let Some(expected) = expected.and_then(|hex| decode_hex(hex.trim())) else {
        return false;
    };
    let Some(token) = header.and_then(|value| value.strip_prefix("Bearer ")) else {
        return false;
    };
    let digest = sha256(token.trim().as_bytes());
    digest
        .iter()
        .zip(expected.iter())
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    let bytes = text.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (index, [high, low]) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let digit = |byte: u8| char::from(byte).to_digit(16);
        let value = digit(*high)? * 16 + digit(*low)?;
        out[index] = u8::try_from(value).ok()?;
    }
    Some(out)
}

/// The body of a snapshot restore: the day of the snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSnapshot {
    pub org: Id,
    pub day: String,
}

/// The body of a point-in-time recovery: the time to go back to, in
/// milliseconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PointInTime {
    pub org: Id,
    pub time: Millis,
}

/// The body of a recovery to a bookmark.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreBookmark {
    pub org: Id,
    pub bookmark: String,
}

/// The bookmarks of an arranged recovery: the one restored, and the one of
/// the state just before the recovery, which undoes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scheduled {
    pub bookmark: String,
    pub undo: String,
}

/// The completed recovery to record in the chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRecovery {
    pub org: Id,
    /// The point in time recovered to; `None` for a recovery to a bookmark.
    pub time: Option<Millis>,
    pub bookmark: String,
    pub undo: String,
}

/// What a restore answers the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// The sequence number of the `org.restore` event, once recorded.
    pub event: Option<u64>,
    /// Rows written by a snapshot restore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rows: Option<u64>,
    /// The bookmark of the state before a point-in-time recovery, which
    /// undoes it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub undo: Option<String>,
    /// The restored organization's name and creation time, which the
    /// front lists in the directory after a snapshot restore.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created: Option<Millis>,
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::encoding::sha256;

    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn routes_name_an_organization_and_a_call() {
        let org = Id::random();
        let path = |action: &str| format!("{PREFIX}{org}/{action}");
        assert_eq!(
            route("GET", &path("snapshots")),
            Some((org, Call::ListSnapshots))
        );
        assert_eq!(
            route("POST", &path("snapshots")),
            Some((org, Call::TakeSnapshot))
        );
        assert_eq!(
            route("DELETE", &path("snapshots")),
            Some((org, Call::DeleteSnapshots))
        );
        assert_eq!(
            route("POST", &path("restore/snapshot")),
            Some((org, Call::RestoreSnapshot))
        );
        assert_eq!(
            route("POST", &path("restore/point-in-time")),
            Some((org, Call::RestorePointInTime))
        );
        assert_eq!(
            route("POST", &path("restore/undo")),
            Some((org, Call::UndoRecovery))
        );
        assert_eq!(route("GET", &path("restore/snapshot")), None);
        assert_eq!(route("POST", &path("snapshots/extra")), None);
        assert_eq!(route("GET", "/_operator/orgs/not-an-id/snapshots"), None);
        assert_eq!(route("GET", &format!("/v1/orgs/{org}/snapshots")), None);
    }

    #[test]
    fn only_the_configured_token_is_authorized() {
        let expected = hex(&sha256(b"operator-token"));
        assert!(authorized(Some("Bearer operator-token"), Some(&expected)));
        assert!(authorized(
            Some("Bearer operator-token"),
            Some(&format!("{}\n", expected.to_uppercase()))
        ));
        assert!(!authorized(Some("Bearer other-token"), Some(&expected)));
        assert!(!authorized(Some("operator-token"), Some(&expected)));
        assert!(!authorized(None, Some(&expected)));
        assert!(!authorized(Some("Bearer operator-token"), None));
        assert!(!authorized(Some("Bearer operator-token"), Some("abc")));
        assert!(!authorized(
            Some("Bearer operator-token"),
            Some(&"zz".repeat(32))
        ));
    }
}
