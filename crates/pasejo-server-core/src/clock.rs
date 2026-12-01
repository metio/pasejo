// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::sync::atomic::{AtomicI64, Ordering};

use pasejo_protocol::Millis;

/// The earliest time a platform clock is trusted to answer:
/// 2026-01-01T00:00:00Z. workerd answers the Unix epoch outside a request,
/// and a clock that early would keep every expiry in the future.
pub const EARLIEST: Millis = 1_767_225_600_000;

/// The server's clock. Tests move it forward to expire sessions, grants and
/// windows without waiting.
#[derive(Debug, Default)]
pub struct Clock {
    offset: AtomicI64,
}

impl Clock {
    /// The current time plus the clock's offset.
    ///
    /// # Panics
    ///
    /// Panics when the platform answers a time before [`EARLIEST`]. Every
    /// expiry the server checks or sets is computed from this time, so no
    /// answer would fail closed in both directions: the epoch keeps old
    /// sessions and ceremonies live, and a far future mints expiries that
    /// never pass. A Worker that panics ends the request instead.
    #[must_use]
    pub fn now(&self) -> Millis {
        let real = trusted(platform_now()).unwrap_or_else(|| {
            panic!("the platform clock answered a time before {EARLIEST}");
        });
        let real = i64::try_from(real).unwrap_or(i64::MAX);
        u64::try_from(real.saturating_add(self.offset.load(Ordering::Relaxed))).unwrap_or(0)
    }

    pub fn advance(&self, millis: i64) {
        self.offset.fetch_add(millis, Ordering::Relaxed);
    }
}

/// `time` when it is not before [`EARLIEST`].
#[must_use]
pub const fn trusted(time: Millis) -> Option<Millis> {
    if time >= EARLIEST { Some(time) } else { None }
}

/// The system clock in milliseconds since the Unix epoch.
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
fn platform_now() -> Millis {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(Millis::MAX)
        })
}

/// JavaScript's `Date.now()`: `SystemTime::now` panics on
/// `wasm32-unknown-unknown`, and workerd keeps the time here. A value that
/// is not a finite non-negative number reads as the epoch, which
/// [`trusted`] refuses.
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
fn platform_now() -> Millis {
    let millis = js_sys::Date::now();
    if millis.is_finite() && millis >= 0.0 {
        // Below 2^53, so the conversion is exact.
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let millis = millis as Millis;
        millis
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advancing_moves_the_clock_forward() {
        let clock = Clock::default();
        let before = clock.now();
        clock.advance(3_600_000);
        assert!(clock.now() >= before + 3_600_000);
    }

    #[test]
    fn times_before_2026_are_not_trusted() {
        assert_eq!(trusted(0), None);
        assert_eq!(trusted(EARLIEST - 1), None);
        assert_eq!(trusted(EARLIEST), Some(EARLIEST));
        assert!(trusted(platform_now()).is_some());
    }
}
