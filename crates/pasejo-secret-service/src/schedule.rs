// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Timing decisions, as pure functions of the clock readings they are
//! given: when an idle collection locks, and when a burst of writes is
//! followed by one push.

use std::time::{Duration, Instant};

/// Whether a collection last used at `last_use` locks at `now` with the idle
/// timeout `lock_after`; `None` never locks on idle.
#[must_use]
pub fn idle_expired(last_use: Instant, now: Instant, lock_after: Option<Duration>) -> bool {
    lock_after.is_some_and(|after| now.saturating_duration_since(last_use) >= after)
}

/// Delays an action until `delay` has passed without another request, so a
/// burst of writes leads to one push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debounce {
    delay: Duration,
    due: Option<Instant>,
}

impl Debounce {
    #[must_use]
    pub const fn new(delay: Duration) -> Self {
        Self { delay, due: None }
    }

    /// Records a request at `now`, moving the deadline to `now + delay`.
    pub fn request(&mut self, now: Instant) {
        self.due = Some(now + self.delay);
    }

    /// Whether a request is waiting.
    #[must_use]
    pub const fn pending(&self) -> bool {
        self.due.is_some()
    }

    /// How long until the waiting request is due, zero when it is overdue;
    /// `None` when nothing waits.
    #[must_use]
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.due.map(|due| due.saturating_duration_since(now))
    }

    /// Takes the waiting request when it is due at `now`, or with `force`
    /// whenever one waits, as on lock and on exit.
    pub fn take(&mut self, now: Instant, force: bool) -> bool {
        match self.due {
            Some(due) if force || now >= due => {
                self.due = None;
                true
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_collections_lock_once_the_timeout_has_passed() {
        let start = Instant::now();
        let minute = Duration::from_secs(60);
        assert!(!idle_expired(
            start,
            start + minute - Duration::from_secs(1),
            Some(minute)
        ));
        assert!(idle_expired(start, start + minute, Some(minute)));
        assert!(!idle_expired(start, start + minute * 1000, None));
        assert!(idle_expired(start, start, Some(Duration::ZERO)));
    }

    #[test]
    fn a_burst_of_requests_is_due_once_after_the_last_one() {
        let start = Instant::now();
        let delay = Duration::from_secs(30);
        let mut debounce = Debounce::new(delay);
        assert!(!debounce.take(start, false));
        assert_eq!(debounce.remaining(start), None);
        debounce.request(start);
        debounce.request(start + Duration::from_secs(20));
        assert!(debounce.pending());
        assert!(!debounce.take(start + Duration::from_secs(40), false));
        assert_eq!(
            debounce.remaining(start + Duration::from_secs(40)),
            Some(Duration::from_secs(10))
        );
        assert!(debounce.take(start + Duration::from_secs(50), false));
        assert!(!debounce.pending());
        assert!(!debounce.take(start + Duration::from_secs(100), false));
    }

    #[test]
    fn a_forced_take_runs_a_waiting_request_at_once() {
        let start = Instant::now();
        let mut debounce = Debounce::new(Duration::from_secs(30));
        assert!(!debounce.take(start, true));
        debounce.request(start);
        assert!(debounce.take(start, true));
        assert!(!debounce.pending());
    }
}
