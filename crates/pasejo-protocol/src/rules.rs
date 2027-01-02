// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The rules every holder of a membership log applies before it accepts a
//! write: which commits, wrappings and chain links a store takes, and which
//! actions the log leaves pending.
//!
//! A server applies them to requests and a client to the files of a store it
//! keeps without a server, so they take the time as a parameter and do no
//! I/O.

// A rule's documentation names the refusals it answers.
#![allow(clippy::missing_errors_doc)]

pub mod actions;
#[cfg(test)]
pub(crate) mod fixtures;
pub mod stores;

use crate::Millis;
use crate::api::ErrorCode;

/// Why a rule refuses: a stable code, English diagnostics, and for a
/// conflict the version the store is at.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{code:?}: {message}")]
pub struct Refusal {
    pub code: ErrorCode,
    pub message: String,
    pub current_version: Option<u64>,
}

pub type RuleResult<T> = Result<T, Refusal>;

impl Refusal {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            current_version: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadRequest, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Forbidden, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    /// The store is at `current_version`, not at the version a write
    /// expected.
    #[must_use]
    pub fn conflict(current_version: u64) -> Self {
        Self {
            current_version: Some(current_version),
            ..Self::new(ErrorCode::Conflict, "the store moved on")
        }
    }
}

impl From<crate::Error> for Refusal {
    fn from(error: crate::Error) -> Self {
        Self::bad_request(error.to_string())
    }
}

/// How far an entry's or index version's time may lie from the clock of
/// whoever checks it.
///
/// The log checks grants and expiries at the time an entry names, so a
/// backdated entry could act on a grant that has already ended.
pub const MAX_ENTRY_SKEW: Millis = 5 * 60_000;

/// Refuses an entry whose time is far from `now`, the clock of whoever
/// checks it.
///
/// A server checks against its own clock when it accepts a
/// write; a file store has no such moment, because a write authored offline
/// reaches others later, so its readers do not apply this rule.
///
/// # Errors
///
/// Fails with `bad_request`.
pub fn require_fresh(time: Millis, now: Millis) -> RuleResult<()> {
    if time.abs_diff(now) > MAX_ENTRY_SKEW {
        return Err(Refusal::bad_request(
            "the entry's time is too far from the checker's clock",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_within_the_skew_on_either_side_are_fresh() {
        let now = 1_800_000_000_000;
        assert!(require_fresh(now, now).is_ok());
        assert!(require_fresh(now - MAX_ENTRY_SKEW, now).is_ok());
        assert!(require_fresh(now + MAX_ENTRY_SKEW, now).is_ok());
    }

    #[test]
    fn entries_beyond_the_skew_are_refused() {
        let now = 1_800_000_000_000;
        for time in [now - MAX_ENTRY_SKEW - 1, now + MAX_ENTRY_SKEW + 1] {
            let error = require_fresh(time, now).unwrap_err();
            assert_eq!(error.code, ErrorCode::BadRequest);
        }
    }

    #[test]
    fn protocol_errors_refuse_as_bad_requests() {
        let refusal = Refusal::from(crate::Error::Signature);
        assert_eq!(refusal.code, ErrorCode::BadRequest);
        assert_eq!(refusal.message, crate::Error::Signature.to_string());
        assert_eq!(Refusal::conflict(4).current_version, Some(4));
    }
}
