// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Rules for the membership log's entries.

use pasejo_protocol::Millis;

use crate::error::{ApiError, ApiResult};

/// How far an entry's or index version's time may lie from the server's
/// clock.
///
/// The log checks grants and expiries at the time an entry names, so a
/// backdated entry could act on a grant that has already ended.
pub const MAX_ENTRY_SKEW: Millis = 5 * 60_000;

/// Refuses an entry whose time is far from the server's clock.
///
/// # Errors
///
/// Fails with `bad_request`.
pub fn require_fresh(time: Millis, now: Millis) -> ApiResult<()> {
    if time.abs_diff(now) > MAX_ENTRY_SKEW {
        return Err(ApiError::bad_request(
            "the entry's time is too far from the server's clock",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::ErrorCode;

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
}
