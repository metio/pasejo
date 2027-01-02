// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Usage counters as Workers Analytics Engine data points.
//!
//! A data point carries the organization identifier as its index, labels as
//! blobs and numbers as doubles. Every label is a `&'static str` chosen by a
//! `match` over an enum, so no text that arrives with a request (a name, a
//! token, a path, an address) can reach a data point; the organization
//! identifier is a random value that names nothing.

use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;

/// Something worth counting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    /// A request answered with `status`.
    Request { status: u16 },
    /// A request refused with `code`.
    Refusal { code: ErrorCode },
    /// A commit that stored `objects` objects.
    Commit { objects: u64 },
    /// A read of `objects` objects.
    ObjectRead { objects: u64 },
    /// An audit event recorded, refused or not.
    AuditEvent { refused: bool },
    /// A run of an object's alarm, and how many of its tasks failed.
    Alarm { failed: u64 },
    /// A call to an account object that failed `attempts` times and is
    /// still retried; `revocation` tells a session revocation from a
    /// membership. It names no account.
    StuckEffect { revocation: bool, attempts: u64 },
}

/// One data point: what the Analytics Engine binding writes.
#[derive(Debug, Clone, PartialEq)]
pub struct DataPoint {
    /// The organization the point belongs to, written as its index.
    pub index: Option<Id>,
    pub blobs: Vec<&'static str>,
    pub doubles: Vec<f64>,
}

/// The label of an error code, as it is written on the wire.
#[must_use]
pub const fn code_label(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::BadRequest => "bad_request",
        ErrorCode::Unauthorized => "unauthorized",
        ErrorCode::InvalidProof => "invalid_proof",
        ErrorCode::Forbidden => "forbidden",
        ErrorCode::PendingDevice => "pending_device",
        ErrorCode::NotFound => "not_found",
        ErrorCode::UnknownOrg => "unknown_org",
        ErrorCode::UnknownStore => "unknown_store",
        ErrorCode::Conflict => "conflict",
        ErrorCode::Rejected => "rejected",
        ErrorCode::RateLimited => "rate_limited",
        ErrorCode::Locked => "locked",
        ErrorCode::TooLarge => "too_large",
        ErrorCode::AuthorizationPending => "authorization_pending",
        ErrorCode::SlowDown => "slow_down",
        ErrorCode::ExpiredToken => "expired_token",
        ErrorCode::AccessDenied => "access_denied",
        ErrorCode::Unavailable => "unavailable",
        ErrorCode::Internal => "internal",
        ErrorCode::Policy => "policy",
        ErrorCode::PlanLimit => "plan_limit",
        ErrorCode::PlanLapsed => "plan_lapsed",
        ErrorCode::PlanDisabled => "plan_disabled",
        ErrorCode::PlanLapsedLimit => "plan_lapsed_limit",
        ErrorCode::ClassicPasskey => "classic_passkey",
    }
}

// Counts stay far below 2^53, where f64 is exact.
#[allow(clippy::cast_precision_loss)]
const fn count(value: u64) -> f64 {
    value as f64
}

impl Metric {
    /// The data point of this metric for `org`: the metric's kind as the
    /// first blob, its label as the second where it has one, and its
    /// numbers as doubles.
    #[must_use]
    pub fn data_point(self, org: Option<Id>) -> DataPoint {
        let (blobs, doubles) = match self {
            Self::Request { status } => (vec!["request"], vec![f64::from(status)]),
            Self::Refusal { code } => (
                vec!["refusal", code_label(code)],
                vec![f64::from(code.status())],
            ),
            Self::Commit { objects } => (vec!["commit"], vec![count(objects)]),
            Self::ObjectRead { objects } => (vec!["object-read"], vec![count(objects)]),
            Self::AuditEvent { refused } => (
                vec!["audit-event", if refused { "refused" } else { "ok" }],
                vec![1.0],
            ),
            Self::Alarm { failed } => (vec!["alarm"], vec![count(failed)]),
            Self::StuckEffect {
                revocation,
                attempts,
            } => (
                vec![
                    "stuck-effect",
                    if revocation {
                        "revoke-sessions"
                    } else {
                        "membership"
                    },
                ],
                vec![count(attempts)],
            ),
        };
        DataPoint {
            index: org,
            blobs,
            doubles,
        }
    }
}

/// Where metrics go.
pub trait Recorder {
    /// Records `metric` for `org`. Recording never fails a request: a sink
    /// that cannot write drops the point.
    fn record(&self, org: Option<Id>, metric: Metric);
}

/// Drops every metric.
#[derive(Debug, Clone, Copy, Default)]
pub struct Discard;

impl Recorder for Discard {
    fn record(&self, _: Option<Id>, _: Metric) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_labels_are_the_wire_names() {
        for code in [
            ErrorCode::BadRequest,
            ErrorCode::Unauthorized,
            ErrorCode::InvalidProof,
            ErrorCode::Forbidden,
            ErrorCode::PendingDevice,
            ErrorCode::NotFound,
            ErrorCode::UnknownOrg,
            ErrorCode::UnknownStore,
            ErrorCode::Conflict,
            ErrorCode::Rejected,
            ErrorCode::RateLimited,
            ErrorCode::Locked,
            ErrorCode::TooLarge,
            ErrorCode::AuthorizationPending,
            ErrorCode::SlowDown,
            ErrorCode::ExpiredToken,
            ErrorCode::AccessDenied,
            ErrorCode::Unavailable,
            ErrorCode::Internal,
            ErrorCode::Policy,
            ErrorCode::PlanLimit,
            ErrorCode::PlanLapsed,
            ErrorCode::PlanDisabled,
            ErrorCode::PlanLapsedLimit,
            ErrorCode::ClassicPasskey,
        ] {
            assert_eq!(
                serde_json::to_value(code).unwrap(),
                serde_json::Value::from(code_label(code))
            );
        }
    }

    #[test]
    fn data_points_carry_only_the_organization_and_fixed_labels() {
        let org = Id::random();
        assert_eq!(
            Metric::Refusal {
                code: ErrorCode::RateLimited
            }
            .data_point(Some(org)),
            DataPoint {
                index: Some(org),
                blobs: vec!["refusal", "rate_limited"],
                doubles: vec![429.0],
            }
        );
        assert_eq!(
            Metric::Commit { objects: 3 }.data_point(None),
            DataPoint {
                index: None,
                blobs: vec!["commit"],
                doubles: vec![3.0],
            }
        );
        assert_eq!(
            Metric::AuditEvent { refused: true }.data_point(None).blobs,
            vec!["audit-event", "refused"]
        );
        assert_eq!(
            Metric::StuckEffect {
                revocation: true,
                attempts: 20
            }
            .data_point(None),
            DataPoint {
                index: None,
                blobs: vec!["stuck-effect", "revoke-sessions"],
                doubles: vec![20.0],
            }
        );
    }
}
