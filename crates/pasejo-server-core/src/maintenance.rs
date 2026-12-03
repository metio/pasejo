// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Periodic work as pure functions of a clock.
//!
//! The self-hosted server runs its tasks from one loop, and the hosted
//! service from one Durable Object alarm per organization and account. Both
//! keep a [`Schedule`]: when each task is next due and how often it failed
//! in a row. [`run_due`] runs the due tasks, turns a failure into a retry
//! with exponential backoff instead of an error, and reschedules every task
//! it ran, so the caller only arms its timer for [`Schedule::next`]. A
//! Durable Object retries a failing alarm at most six times and then drops
//! it, so the alarm handler must never fail; this keeps that true.
//!
//! [`watch`] is the decision of the cron watchdog, which looks at an
//! object's alarm and its schedule and re-arms an alarm that stopped.

use std::collections::BTreeMap;

use pasejo_protocol::Millis;
use serde::{Deserialize, Serialize};

/// One minute in milliseconds.
pub const MINUTE: Millis = 60_000;

/// One day in milliseconds.
pub const DAY: Millis = 86_400_000;

/// A periodic task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Task {
    /// Checkpoints every audit chain with events newer than its last
    /// checkpoint and no checkpoint within the interval.
    Checkpoint,
    /// Deletes expired nonces, grants, sign-in flows, cookies and sessions.
    Expiry,
    /// Deletes audit events older than the retention period.
    Retention,
    /// Delivers audit events to the webhook.
    Webhook,
    /// Writes a snapshot of the organization's rows to the backup bucket.
    Snapshot,
}

/// How a task's run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The task is done until its interval passes.
    Done,
    /// The task did work and may have more: it runs again at once.
    More,
}

/// Which tasks run, and how often.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    intervals: BTreeMap<Task, Millis>,
    max_backoff: Millis,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            intervals: BTreeMap::new(),
            max_backoff: 5 * MINUTE,
        }
    }
}

impl Policy {
    /// This policy running `task` every `interval` milliseconds.
    #[must_use]
    pub fn every(mut self, task: Task, interval: Millis) -> Self {
        self.intervals.insert(task, interval.max(1));
        self
    }

    /// This policy waiting at most `max_backoff` milliseconds before
    /// retrying a failed task.
    #[must_use]
    pub const fn max_backoff(mut self, max_backoff: Millis) -> Self {
        self.max_backoff = max_backoff;
        self
    }

    /// The interval of `task`, or `None` when the policy does not run it.
    #[must_use]
    pub fn interval(&self, task: Task) -> Option<Millis> {
        self.intervals.get(&task).copied()
    }

    /// The delay before the next try of a task that failed `failures` times
    /// in a row: one second, doubled per failure, at most the policy's
    /// maximum.
    #[must_use]
    pub fn backoff(&self, failures: u32) -> Millis {
        let exponent = failures.saturating_sub(1).min(32);
        1_000u64
            .saturating_mul(1u64 << exponent)
            .min(self.max_backoff)
    }
}

/// When a task is next due, and how often it failed since it last
/// succeeded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    pub next: Millis,
    pub failures: u32,
}

/// When each task of a policy is next due.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    tasks: BTreeMap<Task, Slot>,
}

impl Schedule {
    /// Brings the schedule in line with `policy`: a task the policy adds is
    /// due at `now`, a task it dropped is forgotten, and a task due later
    /// than one interval from `now` is moved to that time, so a shortened
    /// interval takes effect at once.
    pub fn reconcile(&mut self, policy: &Policy, now: Millis) {
        self.tasks
            .retain(|task, _| policy.interval(*task).is_some());
        for (task, interval) in &policy.intervals {
            let latest = now.saturating_add(*interval);
            let slot = self.tasks.entry(*task).or_insert(Slot {
                next: now,
                failures: 0,
            });
            if slot.failures == 0 && slot.next > latest {
                slot.next = latest;
            }
        }
    }

    /// The tasks due at `now`, in a fixed order.
    #[must_use]
    pub fn due(&self, now: Millis) -> Vec<Task> {
        self.tasks
            .iter()
            .filter(|(_, slot)| slot.next <= now)
            .map(|(task, _)| *task)
            .collect()
    }

    /// Reschedules `task` after a run that ended with `result` at `now`.
    pub fn finish<E>(
        &mut self,
        policy: &Policy,
        task: Task,
        result: &Result<Outcome, E>,
        now: Millis,
    ) {
        let Some(interval) = policy.interval(task) else {
            self.tasks.remove(&task);
            return;
        };
        let slot = self.tasks.entry(task).or_insert(Slot {
            next: now,
            failures: 0,
        });
        match result {
            Ok(Outcome::Done) => {
                slot.failures = 0;
                slot.next = now.saturating_add(interval);
            }
            Ok(Outcome::More) => {
                slot.failures = 0;
                slot.next = now;
            }
            Err(_) => {
                slot.failures = slot.failures.saturating_add(1);
                slot.next = now.saturating_add(policy.backoff(slot.failures));
            }
        }
    }

    /// Moves `task`, if scheduled, to `next` and forgets its failures: for
    /// a task due at a fixed time of day rather than one interval after its
    /// last run.
    pub fn reschedule(&mut self, task: Task, next: Millis) {
        if let Some(slot) = self.tasks.get_mut(&task) {
            slot.next = next;
            slot.failures = 0;
        }
    }

    /// The slot of `task`.
    #[must_use]
    pub fn slot(&self, task: Task) -> Option<Slot> {
        self.tasks.get(&task).copied()
    }

    /// When the earliest task is due, which is when the caller's timer has
    /// to fire; `None` when no task is scheduled.
    #[must_use]
    pub fn next(&self) -> Option<Millis> {
        self.tasks.values().map(|slot| slot.next).min()
    }
}

/// What a round of [`run_due`] did: every task it ran and how that ended,
/// with failures as text for the caller's log.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Report {
    pub ran: Vec<(Task, Result<Outcome, String>)>,
}

impl Report {
    /// The tasks that failed, with their errors.
    pub fn failures(&self) -> impl Iterator<Item = (Task, &str)> {
        self.ran.iter().filter_map(|(task, result)| match result {
            Err(error) => Some((*task, error.as_str())),
            Ok(_) => None,
        })
    }
}

/// Runs every task of `schedule` due at `now` through `run`.
///
/// The schedule is first brought in line with `policy`, and every task that
/// ran is rescheduled. A failing task is retried after its backoff and
/// keeps the others running; `run` never makes this fail.
pub async fn run_due<F, R, E>(
    schedule: &mut Schedule,
    policy: &Policy,
    now: Millis,
    mut run: F,
) -> Report
where
    F: FnMut(Task) -> R,
    R: Future<Output = Result<Outcome, E>>,
    E: std::fmt::Display,
{
    schedule.reconcile(policy, now);
    let mut report = Report::default();
    for task in schedule.due(now) {
        let result = run(task).await;
        schedule.finish(policy, task, &result, now);
        report
            .ran
            .push((task, result.map_err(|error| format!("{error:#}"))));
    }
    report
}

/// How long past its time an alarm may be outstanding before it counts as
/// stopped.
///
/// Alarm handlers may run for up to 15 minutes, and failed ones are retried
/// with backoff; this leaves room for both.
pub const WATCHDOG_GRACE: Millis = 30 * MINUTE;

/// What the watchdog does with one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Watch {
    /// The alarm is set and will fire in time, or nothing is scheduled.
    Armed,
    /// The alarm has to be set to this time.
    Rearm(Millis),
}

/// The watchdog's decision for an alarm set to `alarm` that is wanted at
/// `wanted`.
///
/// An alarm is re-armed when it is
/// missing, when it is overdue by more than `grace` (it stopped retrying),
/// or when it is set later than `grace` after the time the schedule wants
/// (a task would wait too long). A missing schedule time with a missing
/// alarm needs nothing.
#[must_use]
pub fn watch(alarm: Option<Millis>, wanted: Option<Millis>, now: Millis, grace: Millis) -> Watch {
    let wanted = wanted.map(|wanted| wanted.max(now));
    match (alarm, wanted) {
        (Some(alarm), _) if alarm.saturating_add(grace) < now => Watch::Rearm(now),
        (Some(alarm), Some(wanted)) if alarm <= wanted.saturating_add(grace) => Watch::Armed,
        (Some(_) | None, Some(wanted)) => Watch::Rearm(wanted),
        (_, None) => Watch::Armed,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use futures::executor::block_on;

    use super::*;

    const T0: Millis = 1_800_000_000_000;

    fn policy() -> Policy {
        Policy::default()
            .every(Task::Checkpoint, 60 * MINUTE)
            .every(Task::Expiry, MINUTE)
    }

    #[test]
    fn a_new_schedule_runs_every_task_at_once() {
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy(), T0);
        assert_eq!(schedule.due(T0), vec![Task::Checkpoint, Task::Expiry]);
        assert_eq!(schedule.next(), Some(T0));
    }

    #[test]
    fn a_finished_task_waits_for_its_interval() {
        let policy = policy();
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy, T0);
        schedule.finish::<()>(&policy, Task::Checkpoint, &Ok(Outcome::Done), T0);
        schedule.finish::<()>(&policy, Task::Expiry, &Ok(Outcome::Done), T0);
        assert_eq!(schedule.due(T0 + MINUTE - 1), vec![]);
        assert_eq!(schedule.due(T0 + MINUTE), vec![Task::Expiry]);
        assert_eq!(schedule.next(), Some(T0 + MINUTE));
        assert_eq!(
            schedule.due(T0 + 60 * MINUTE),
            vec![Task::Checkpoint, Task::Expiry]
        );
    }

    #[test]
    fn a_task_with_more_work_runs_again_at_once() {
        let policy = policy();
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy, T0);
        schedule.finish::<()>(&policy, Task::Checkpoint, &Ok(Outcome::More), T0);
        assert_eq!(schedule.slot(Task::Checkpoint).unwrap().next, T0);
    }

    #[test]
    fn failures_back_off_exponentially_up_to_the_maximum_and_reset_on_success() {
        let policy = policy().max_backoff(10_000);
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy, T0);
        let mut delays = Vec::new();
        for _ in 0..6 {
            schedule.finish(&policy, Task::Expiry, &Err("down"), T0);
            delays.push(schedule.slot(Task::Expiry).unwrap().next - T0);
        }
        assert_eq!(delays, vec![1_000, 2_000, 4_000, 8_000, 10_000, 10_000]);
        assert_eq!(schedule.slot(Task::Expiry).unwrap().failures, 6);
        schedule.finish::<()>(&policy, Task::Expiry, &Ok(Outcome::Done), T0);
        assert_eq!(
            schedule.slot(Task::Expiry).unwrap(),
            Slot {
                next: T0 + MINUTE,
                failures: 0
            }
        );
    }

    #[test]
    fn backoff_never_overflows() {
        assert_eq!(
            policy().max_backoff(Millis::MAX).backoff(u32::MAX),
            1_000 << 32
        );
    }

    #[test]
    fn reconciling_drops_tasks_the_policy_left_and_shortens_long_waits() {
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy(), T0);
        schedule.finish::<()>(&policy(), Task::Checkpoint, &Ok(Outcome::Done), T0);
        let shorter = Policy::default().every(Task::Checkpoint, MINUTE);
        schedule.reconcile(&shorter, T0 + 1);
        assert_eq!(schedule.slot(Task::Expiry), None);
        assert_eq!(
            schedule.slot(Task::Checkpoint).unwrap().next,
            T0 + 1 + MINUTE
        );
    }

    #[test]
    fn reconciling_keeps_the_backoff_of_a_failing_task() {
        let policy = Policy::default()
            .every(Task::Webhook, 1_000)
            .max_backoff(60_000);
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy, T0);
        for _ in 0..5 {
            schedule.finish(&policy, Task::Webhook, &Err("down"), T0);
        }
        schedule.reconcile(&policy, T0);
        assert_eq!(schedule.slot(Task::Webhook).unwrap().next, T0 + 16_000);
    }

    #[test]
    fn run_due_runs_only_due_tasks_and_survives_failures() {
        let policy = policy();
        let mut schedule = Schedule::default();
        let log = RefCell::new(Vec::new());
        let ran = &log;
        let report = block_on(run_due(&mut schedule, &policy, T0, |task| async move {
            ran.borrow_mut().push(task);
            if task == Task::Checkpoint {
                Err("signing failed")
            } else {
                Ok(Outcome::Done)
            }
        }));
        assert_eq!(*ran.borrow(), vec![Task::Checkpoint, Task::Expiry]);
        assert_eq!(
            report.failures().collect::<Vec<_>>(),
            vec![(Task::Checkpoint, "signing failed")]
        );
        assert_eq!(schedule.next(), Some(T0 + 1_000));

        ran.borrow_mut().clear();
        let report = block_on(run_due(
            &mut schedule,
            &policy,
            T0 + 1_000,
            |task| async move {
                ran.borrow_mut().push(task);
                Ok::<_, String>(Outcome::Done)
            },
        ));
        assert_eq!(*ran.borrow(), vec![Task::Checkpoint]);
        assert_eq!(report.failures().count(), 0);
        assert_eq!(schedule.next(), Some(T0 + MINUTE));
    }

    #[test]
    fn schedules_survive_a_round_trip_through_json() {
        let mut schedule = Schedule::default();
        schedule.reconcile(&policy(), T0);
        schedule.finish(&policy(), Task::Expiry, &Err("x"), T0);
        let text = serde_json::to_string(&schedule).unwrap();
        assert_eq!(serde_json::from_str::<Schedule>(&text).unwrap(), schedule);
    }

    #[test]
    fn the_watchdog_rearms_missing_stopped_and_late_alarms() {
        let grace = WATCHDOG_GRACE;
        assert_eq!(watch(None, None, T0, grace), Watch::Armed);
        assert_eq!(
            watch(None, Some(T0 + MINUTE), T0, grace),
            Watch::Rearm(T0 + MINUTE)
        );
        assert_eq!(watch(None, Some(T0 - DAY), T0, grace), Watch::Rearm(T0));
        assert_eq!(
            watch(Some(T0 + MINUTE), Some(T0 + MINUTE), T0, grace),
            Watch::Armed
        );
        // An alarm being retried is still within its grace.
        assert_eq!(
            watch(Some(T0 - MINUTE), Some(T0 - MINUTE), T0, grace),
            Watch::Armed
        );
        assert_eq!(
            watch(Some(T0 - grace - 1), Some(T0 - grace - 1), T0, grace),
            Watch::Rearm(T0)
        );
        assert_eq!(
            watch(Some(T0 + DAY), Some(T0 + MINUTE), T0, grace),
            Watch::Rearm(T0 + MINUTE)
        );
        assert_eq!(watch(Some(T0 + DAY), None, T0, grace), Watch::Armed);
    }
}
