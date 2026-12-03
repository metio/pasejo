// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The alarm work of the organization and account objects, and the
//! watchdog's paging through the directory.
//!
//! Each object keeps its [`Schedule`] in its own database and one alarm set
//! to the schedule's next time. An alarm runs the due tasks through
//! [`run_due`], which never fails, saves the schedule and answers the time
//! the next alarm has to fire. The functions here take the time, the
//! server's keys and the webhook transport as arguments, so the tests drive
//! them with a clock and a transport of their own; the Worker passes
//! `Date.now()`, the keys derived from its secret and `fetch`.

use pasejo_protocol::envelope::Signer;
use pasejo_protocol::{Hash, Id, Millis};
use pasejo_server_core::audit::{
    Sealer, chain_org, checkpoint_chain, prune_chains, retention_cutoff,
};
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::log::catch_up;
use pasejo_server_core::maintenance::{
    DAY, MINUTE, Outcome, Policy, Report, Schedule, Task, run_due,
};
use pasejo_server_core::org_webhook::{self, Targets};
use pasejo_server_core::storage::{
    AccountStorage, AuditStorage, ExpiryCutoffs, LogStorage, WebhookStorage,
};
use pasejo_server_core::webhook::{Delivered, Transport};

use crate::params;
use crate::snapshot::{Bucket, NoBucket, Snapshots, next_at, write_snapshot};
use crate::sql::{Connection, Database};
use crate::{AccountDatabase, OrganizationDatabase};

/// How an organization object maintains itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Settings {
    /// A chain with events newer than its last checkpoint gets a
    /// checkpoint once this long passed since that checkpoint.
    pub checkpoint_interval: Millis,
    /// Audit events older than this many days are pruned; `None` keeps
    /// them.
    pub retention_days: Option<u64>,
}

impl Default for Settings {
    /// Hourly checkpoints and no retention limit, as the self-hosted
    /// server's defaults.
    fn default() -> Self {
        Self {
            checkpoint_interval: 60 * MINUTE,
            retention_days: None,
        }
    }
}

fn positive(name: &str, text: &str) -> anyhow::Result<u64> {
    match text.trim().parse::<u64>() {
        Ok(value) if value > 0 => Ok(value),
        _ => anyhow::bail!("{name} must be a positive whole number, not {text:?}"),
    }
}

impl Settings {
    /// The settings from the Worker's variables: the checkpoint interval
    /// in seconds and the retention period in days, each optional.
    ///
    /// # Errors
    ///
    /// Fails when a value is not a positive whole number.
    pub fn from_vars(
        checkpoint_interval_seconds: Option<&str>,
        retention_days: Option<&str>,
    ) -> anyhow::Result<Self> {
        let mut settings = Self::default();
        if let Some(text) = checkpoint_interval_seconds {
            settings.checkpoint_interval =
                positive("the checkpoint interval", text)?.saturating_mul(1_000);
        }
        if let Some(text) = retention_days {
            settings.retention_days = Some(positive("the retention", text)?);
        }
        Ok(settings)
    }
}

/// How often an organization object with a webhook looks for undelivered
/// audit events. A round that fills a batch runs again at once.
pub const WEBHOOK_INTERVAL: Millis = MINUTE;

/// The schedule stored in `db`, or an empty one.
fn load(db: &Database<impl Connection>) -> anyhow::Result<Schedule> {
    db.optional("SELECT schedule FROM maintenance WHERE id = 1", &[])?
        .map_or_else(|| Ok(Schedule::default()), |row| row.json("schedule"))
}

fn save(db: &Database<impl Connection>, schedule: &Schedule) -> anyhow::Result<()> {
    db.run(
        "INSERT INTO maintenance (id, schedule) VALUES (1, $1) ON CONFLICT (id) DO UPDATE SET schedule = excluded.schedule",
        params![serde_json::to_string(schedule)?],
    )
}

/// The tasks of an organization object.
///
/// Without the server's keys the object writes no checkpoints, without a
/// retention period it prunes nothing, and without a webhook, or without
/// the keys that open its secret, it delivers nothing.
#[must_use]
pub fn organization_policy(settings: &Settings, signs: bool, delivers: bool) -> Policy {
    let mut policy = Policy::default();
    if signs {
        policy = policy.every(
            Task::Checkpoint,
            settings.checkpoint_interval.clamp(MINUTE, DAY),
        );
    }
    if settings.retention_days.is_some() {
        policy = policy.every(Task::Retention, DAY);
    }
    if delivers {
        policy = policy.every(Task::Webhook, WEBHOOK_INTERVAL);
    }
    policy
}

/// Gives a snapshot task the schedule has not seen yet its first run at
/// the next `time_of_day`, so the first snapshot, too, falls on the fixed
/// time rather than on the alarm that found the bucket and key.
fn place_snapshot(schedule: &mut Schedule, policy: &Policy, time_of_day: Millis, now: Millis) {
    if schedule.slot(Task::Snapshot).is_none() {
        schedule.reconcile(policy, now);
        schedule.reschedule(Task::Snapshot, next_at(now, time_of_day));
    }
}

/// `policy` with a daily snapshot when `snapshots` is set.
#[must_use]
pub fn with_snapshots(policy: Policy, snapshots: bool) -> Policy {
    if snapshots {
        policy.every(Task::Snapshot, DAY)
    } else {
        policy
    }
}

/// The tasks of an account object: expired sign-in state is pruned every
/// quarter hour.
#[must_use]
pub fn account_policy() -> Policy {
    Policy::default().every(Task::Expiry, 15 * MINUTE)
}

impl<C: Connection> OrganizationDatabase<C> {
    /// The schedule of this object's alarm work.
    pub fn schedule(&self) -> anyhow::Result<Schedule> {
        load(&self.db)
    }

    /// The head of `org`'s membership log, replayed from the stored
    /// entries, which checkpoints name; `None` when the organization has
    /// no log.
    pub async fn log_head(&self, org: Id) -> anyhow::Result<Option<Hash>> {
        if self.log_last_seq(org).await?.is_none() {
            return Ok(None);
        }
        let entries = self.log_after(org, None).await?;
        Ok(Some(catch_up(org, None, entries)?.head()))
    }

    /// Whether the organization has a webhook.
    fn has_webhook(&self) -> anyhow::Result<bool> {
        self.db.exists("SELECT 1 FROM org_webhooks", &[])
    }

    /// Delivers a batch of each organization's chain to its webhook. Hosted
    /// webhooks may only name public `https` hosts.
    async fn deliver_webhooks<T: Transport>(
        &self,
        transport: &T,
        keys: &ServerKeys,
        now: Millis,
    ) -> anyhow::Result<Delivered> {
        let mut delivered = Delivered::default();
        for (org, _) in self.org_webhooks().await? {
            let round = org_webhook::deliver(
                self,
                transport,
                &keys.webhooks,
                org,
                org_webhook::BATCH,
                Targets::Public,
                now,
            )
            .await?;
            delivered.events += round.events;
            delivered.more |= round.more;
        }
        Ok(delivered)
    }

    async fn checkpoint_due<S: Signer + ?Sized>(
        &self,
        settings: &Settings,
        key: &S,
        now: Millis,
    ) -> anyhow::Result<Outcome> {
        let cutoff = now.saturating_sub(settings.checkpoint_interval);
        for chain in self.chains_due(cutoff).await? {
            let log_head = match chain_org(&chain) {
                Some(org) => self.log_head(org).await?,
                None => None,
            };
            let sealer = Sealer {
                now,
                log_head,
                checkpoint_every: u64::MAX,
                key,
            };
            checkpoint_chain(self, &chain, &sealer).await?;
        }
        Ok(Outcome::Done)
    }

    /// Runs the organization's due tasks at `now` and stores the schedule.
    /// Answers what ran and when the next alarm has to fire.
    ///
    /// # Errors
    ///
    /// Fails only when the schedule cannot be read or stored; a failing
    /// task is retried with backoff instead.
    pub async fn alarm<T: Transport>(
        &self,
        settings: &Settings,
        keys: Option<&ServerKeys>,
        transport: &T,
        now: Millis,
    ) -> anyhow::Result<(Report, Option<Millis>)> {
        self.alarm_with(
            settings,
            keys,
            transport,
            None::<Snapshots<'_, NoBucket>>,
            now,
        )
        .await
    }

    /// [`Self::alarm`] with where nightly snapshots go. Snapshots need no
    /// server keys: their own key seals them.
    ///
    /// # Errors
    ///
    /// Fails only when the schedule cannot be read or stored.
    pub async fn alarm_with<T: Transport, B: Bucket>(
        &self,
        settings: &Settings,
        keys: Option<&ServerKeys>,
        transport: &T,
        snapshots: Option<Snapshots<'_, B>>,
        now: Millis,
    ) -> anyhow::Result<(Report, Option<Millis>)> {
        let delivers = keys.is_some() && self.has_webhook()?;
        let policy = with_snapshots(
            organization_policy(settings, keys.is_some(), delivers),
            snapshots.is_some(),
        );
        let snapshots = snapshots.as_ref();
        let mut schedule = self.schedule()?;
        if let Some(snapshots) = snapshots {
            place_snapshot(&mut schedule, &policy, snapshots.time_of_day, now);
        }
        let report = run_due(&mut schedule, &policy, now, |task| async move {
            match (task, keys) {
                (Task::Checkpoint, Some(keys)) => {
                    self.checkpoint_due(settings, &keys.checkpoint, now).await
                }
                (Task::Webhook, Some(keys)) => {
                    Ok(self.deliver_webhooks(transport, keys, now).await?.outcome())
                }
                (Task::Snapshot, _) => {
                    if let Some(snapshots) = snapshots {
                        write_snapshot(self, snapshots.bucket, snapshots.key, now).await?;
                    }
                    Ok(Outcome::Done)
                }
                (Task::Retention, _) => {
                    if let Some(days) = settings.retention_days {
                        prune_chains(self, retention_cutoff(now, days)).await?;
                    }
                    Ok(Outcome::Done)
                }
                _ => Ok(Outcome::Done),
            }
        })
        .await;
        // A snapshot that ran is next due at the fixed time of day, not one
        // day after this run; a failed one keeps its backoff.
        if let Some(snapshots) = snapshots
            && report
                .ran
                .iter()
                .any(|(task, result)| *task == Task::Snapshot && result.is_ok())
        {
            schedule.reschedule(Task::Snapshot, next_at(now, snapshots.time_of_day));
        }
        save(&self.db, &schedule)?;
        Ok((report, schedule.next()))
    }

    /// The time the alarm has to fire for the schedule as `settings`, the
    /// presence of the server's keys and the stored webhook would run it,
    /// without running anything.
    pub fn wanted_alarm(
        &self,
        settings: &Settings,
        keyed: bool,
        now: Millis,
    ) -> anyhow::Result<Option<Millis>> {
        self.wanted_alarm_with(settings, keyed, None, now)
    }

    /// [`Self::wanted_alarm`] for an object that writes snapshots at the
    /// time of day `snapshots` names, if any.
    pub fn wanted_alarm_with(
        &self,
        settings: &Settings,
        keyed: bool,
        snapshots: Option<Millis>,
        now: Millis,
    ) -> anyhow::Result<Option<Millis>> {
        let delivers = keyed && self.has_webhook()?;
        let mut schedule = self.schedule()?;
        let policy = with_snapshots(
            organization_policy(settings, keyed, delivers),
            snapshots.is_some(),
        );
        if let Some(time_of_day) = snapshots {
            place_snapshot(&mut schedule, &policy, time_of_day, now);
        }
        schedule.reconcile(&policy, now);
        Ok(schedule.next())
    }
}

impl<C: Connection> AccountDatabase<C> {
    /// The schedule of this object's alarm work.
    pub fn schedule(&self) -> anyhow::Result<Schedule> {
        load(&self.db)
    }

    /// Runs the account's due tasks at `now` and stores the schedule.
    /// Answers what ran and when the next alarm has to fire.
    ///
    /// # Errors
    ///
    /// Fails only when the schedule cannot be read or stored.
    pub async fn alarm(&self, now: Millis) -> anyhow::Result<(Report, Option<Millis>)> {
        let mut schedule = self.schedule()?;
        let report = run_due(&mut schedule, &account_policy(), now, |task| async move {
            if task == Task::Expiry {
                self.prune_expired(ExpiryCutoffs::at(now)).await?;
            }
            Ok::<_, pasejo_server_core::storage::StorageError>(Outcome::Done)
        })
        .await;
        save(&self.db, &schedule)?;
        Ok((report, schedule.next()))
    }

    /// The time the alarm has to fire, without running anything.
    pub fn wanted_alarm(&self, now: Millis) -> anyhow::Result<Option<Millis>> {
        let mut schedule = self.schedule()?;
        schedule.reconcile(&account_policy(), now);
        Ok(schedule.next())
    }
}

/// How many organizations one watchdog round touches. Each costs one
/// subrequest, and a Worker on the Paid plan may make 10,000 per
/// invocation (50 on Free).
pub const WATCHDOG_BATCH: u64 = 500;

/// Where the watchdog's next round starts after a round that looked at
/// `page` with room for `limit`: after the page's last organization, or
/// from the first again when the page was the directory's last.
#[must_use]
pub const fn next_cursor(page: &[Id], limit: u64) -> Option<Id> {
    if (page.len() as u64) < limit {
        None
    } else {
        page.last().copied()
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use ed25519_dalek::SigningKey;
    use pasejo_protocol::checkpoint::Checkpoint;
    use pasejo_protocol::device::{DeviceKind, DeviceRecord};
    use pasejo_protocol::encoding::Fixed;
    use pasejo_protocol::log::{Settings as LogSettings, genesis};
    use pasejo_server_core::audit::{Event, Origin};
    use pasejo_server_core::auth::SessionKind;
    use pasejo_server_core::storage::{NewOrg, NewSession};
    use pasejo_server_core::webhook::{Delivery, signature};
    use rand_core::OsRng;

    use super::*;
    use crate::memory::{Memory, ready};

    const T0: Millis = 1_800_000_000_000;

    /// A webhook receiver that keeps every request with its URL and
    /// accepts them unless `refuse` is set.
    #[derive(Default)]
    struct Receiver {
        requests: RefCell<Vec<(String, Delivery)>>,
        refuse: Cell<bool>,
    }

    impl Transport for Receiver {
        async fn post(&self, url: &str, delivery: Delivery) -> anyhow::Result<bool> {
            self.requests.borrow_mut().push((url.to_owned(), delivery));
            Ok(!self.refuse.get())
        }
    }

    const URL: &str = "https://hooks.example.com/pasejo";

    fn keys() -> ServerKeys {
        ServerKeys::derive(&[9; 32])
    }

    /// Configures the organization's webhook and answers its secret.
    fn configure(db: &OrganizationDatabase<Memory>, org: Id) -> String {
        ready(org_webhook::set(
            db,
            &keys().webhooks,
            org,
            URL.to_owned(),
            T0,
        ))
        .unwrap()
        .unwrap()
        .as_str()
        .to_owned()
    }

    /// The event ids of every request the receiver got, after checking
    /// each request's URL and signature.
    fn received(receiver: &Receiver, secret: &str) -> Vec<Vec<String>> {
        receiver
            .requests
            .borrow()
            .iter()
            .map(|(url, delivery)| {
                assert_eq!(url, URL);
                assert_eq!(
                    delivery.signature,
                    signature(secret.as_bytes(), delivery.timestamp, &delivery.body)
                );
                let body: serde_json::Value = serde_json::from_slice(&delivery.body).unwrap();
                body["events"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|event| event["id"].as_str().unwrap().to_owned())
                    .collect()
            })
            .collect()
    }

    /// An organization object with a genesis that replays.
    fn founded(key: &SigningKey) -> (OrganizationDatabase<Memory>, Id) {
        let db = OrganizationDatabase::open(Memory::new()).unwrap();
        let org = Id::random();
        let device = Id::random();
        let envelope = genesis(
            org,
            "Acme",
            DeviceRecord {
                id: device,
                user: Id::random(),
                kind: DeviceKind::Age,
                recipient: "age1test".into(),
                signing_key: Fixed(key.verifying_key().to_bytes()),
                ml_dsa_key: None,
                label: "laptop".into(),
                protection: None,
                attestation: None,
            },
            LogSettings::default(),
            T0,
            key,
        )
        .unwrap();
        assert!(
            ready(db.create_org(NewOrg {
                org,
                name: "Acme",
                created: T0,
                genesis: &envelope,
                time: T0,
            }))
            .unwrap()
        );
        (db, org)
    }

    fn record(db: &OrganizationDatabase<Memory>, org: Id, key: &SigningKey, now: Millis) {
        let sealer = Sealer {
            now,
            log_head: None,
            checkpoint_every: 1_000,
            key,
        };
        ready(db.append_audit(&org.to_string(), |head| {
            Ok(sealer
                .seal(head, Event::ok("object.read").org(org), Origin::default())
                .unwrap())
        }))
        .unwrap();
    }

    fn checkpoints(db: &OrganizationDatabase<Memory>, org: Id) -> Vec<(u64, Checkpoint)> {
        ready(db.checkpoints(&org.to_string(), 0)).unwrap()
    }

    #[test]
    fn the_log_head_is_the_replayed_head() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        let head = ready(db.log_head(org)).unwrap().unwrap();
        let entries = ready(db.log_after(org, None)).unwrap();
        assert_eq!(head, catch_up(org, None, entries).unwrap().head());
        assert_eq!(ready(db.log_head(Id::random())).unwrap(), None);
    }

    #[test]
    fn alarms_checkpoint_a_chain_once_its_interval_passed() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        let settings = Settings::default();
        record(&db, org, &key, T0);

        // A chain is due one interval after its first event.
        let (report, next) =
            ready(db.alarm(&settings, Some(&keys()), &Receiver::default(), T0)).unwrap();
        assert_eq!(report.ran.len(), 1);
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(T0 + 60 * MINUTE));
        assert!(checkpoints(&db, org).is_empty());

        let (_, next) = ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 60 * MINUTE,
        ))
        .unwrap();
        assert_eq!(next, Some(T0 + 120 * MINUTE));
        let written = checkpoints(&db, org);
        assert_eq!(written.len(), 1);
        let payload: serde_json::Value = serde_json::from_slice(&written[0].1.payload.0).unwrap();
        let head = ready(db.log_head(org)).unwrap().unwrap();
        assert_eq!(payload["log_head"], serde_json::to_value(head).unwrap());

        record(&db, org, &key, T0 + 61 * MINUTE);
        // Before the alarm is due nothing runs.
        let (report, _) = ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 90 * MINUTE,
        ))
        .unwrap();
        assert!(report.ran.is_empty());
        ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 120 * MINUTE,
        ))
        .unwrap();
        assert_eq!(checkpoints(&db, org).len(), 2);

        // No new events, no new checkpoint.
        ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 180 * MINUTE,
        ))
        .unwrap();
        assert_eq!(checkpoints(&db, org).len(), 2);
    }

    #[test]
    fn without_a_key_no_checkpoint_is_written_and_no_alarm_is_wanted() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        record(&db, org, &key, T0);
        let (report, next) =
            ready(db.alarm(&Settings::default(), None, &Receiver::default(), T0)).unwrap();
        assert!(report.ran.is_empty());
        assert_eq!(next, None);
        assert!(checkpoints(&db, org).is_empty());
        assert_eq!(
            db.wanted_alarm(&Settings::default(), false, T0).unwrap(),
            None
        );
    }

    #[test]
    fn alarms_prune_events_past_retention_and_keep_the_chain_verifiable() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        let settings = Settings {
            retention_days: Some(1),
            ..Settings::default()
        };
        record(&db, org, &key, T0);
        record(&db, org, &key, T0 + 1);
        ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 60 * MINUTE,
        ))
        .unwrap();
        assert_eq!(checkpoints(&db, org).len(), 1);
        record(&db, org, &key, T0 + 61 * MINUTE);
        let before = ready(db.audit_events(&org.to_string(), 0, 100))
            .unwrap()
            .len();
        assert_eq!(before, 3);

        // Two days on: the events before the checkpoint go, the one after
        // it stays, so the chain verifies from that checkpoint.
        let (report, _) = ready(db.alarm(
            &settings,
            Some(&keys()),
            &Receiver::default(),
            T0 + 61 * MINUTE + 2 * DAY,
        ))
        .unwrap();
        assert!(report.ran.iter().any(|(task, _)| *task == Task::Retention));
        let after = ready(db.audit_events(&org.to_string(), 0, 100)).unwrap();
        assert_eq!(
            after.iter().map(|event| event.seq).collect::<Vec<_>>(),
            vec![3]
        );
    }

    #[test]
    fn a_failing_task_backs_off_and_the_alarm_still_answers_a_next_time() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        record(&db, org, &key, T0);
        // A log that no longer replays makes the checkpoint fail.
        db.db
            .run("UPDATE log_entries SET envelope = '{}'", &[])
            .unwrap();
        let due = T0 + 60 * MINUTE;
        ready(db.alarm(
            &Settings::default(),
            Some(&keys()),
            &Receiver::default(),
            T0,
        ))
        .unwrap();
        let (report, next) = ready(db.alarm(
            &Settings::default(),
            Some(&keys()),
            &Receiver::default(),
            due,
        ))
        .unwrap();
        assert_eq!(report.failures().count(), 1);
        assert_eq!(next, Some(due + 1_000));
        let (_, next) = ready(db.alarm(
            &Settings::default(),
            Some(&keys()),
            &Receiver::default(),
            due + 1_000,
        ))
        .unwrap();
        assert_eq!(next, Some(due + 1_000 + 2_000));
        assert_eq!(
            db.schedule()
                .unwrap()
                .slot(Task::Checkpoint)
                .unwrap()
                .failures,
            2
        );
    }

    #[test]
    fn account_alarms_prune_expired_sessions() {
        let db = AccountDatabase::open(Memory::new()).unwrap();
        let count = || {
            db.db
                .one("SELECT COUNT(*) AS n FROM sessions", &[])
                .unwrap()
                .uint("n")
                .unwrap()
        };
        ready(db.insert_session(NewSession {
            token_hash: &[1; 32],
            user: None,
            signing_key: &Fixed([2; 32]),
            ml_dsa_key: None,
            kind: SessionKind::Person,
            created: T0,
            expires: T0 + MINUTE,
        }))
        .unwrap();
        let (_, next) = ready(db.alarm(T0)).unwrap();
        assert_eq!(next, Some(T0 + 15 * MINUTE));
        assert_eq!(count(), 1);
        ready(db.alarm(T0 + 3 * DAY)).unwrap();
        assert_eq!(count(), 0);
        assert_eq!(
            db.wanted_alarm(T0 + 3 * DAY).unwrap(),
            Some(T0 + 3 * DAY + 15 * MINUTE)
        );
    }

    #[test]
    fn alarms_deliver_the_organization_chain_and_run_again_while_a_batch_is_full() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        record(&db, org, &key, T0);
        let secret = configure(&db, org);
        let count = org_webhook::BATCH + 1;
        for offset in 0..count {
            record(&db, org, &key, T0 + 1 + offset);
        }
        let receiver = Receiver::default();
        let settings = Settings::default();
        let now = T0 + 1_000;

        let (report, next) = ready(db.alarm(&settings, Some(&keys()), &receiver, now)).unwrap();
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(now), "a full batch runs again at once");
        let (_, next) = ready(db.alarm(&settings, Some(&keys()), &receiver, now)).unwrap();
        assert_eq!(next, Some(now + WEBHOOK_INTERVAL));
        // The event recorded before the webhook existed is not sent.
        let ids: Vec<String> = received(&receiver, &secret).concat();
        let expected: Vec<String> = (2..=count + 1).map(|seq| format!("{org}:{seq}")).collect();
        assert_eq!(ids, expected);
        assert_eq!(receiver.requests.borrow().len(), 2);

        // Nothing new: the round sends nothing.
        ready(db.alarm(&settings, Some(&keys()), &receiver, now + WEBHOOK_INTERVAL)).unwrap();
        assert_eq!(receiver.requests.borrow().len(), 2);
    }

    #[test]
    fn a_refused_batch_backs_off_and_is_sent_again_with_the_same_ids() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        let secret = configure(&db, org);
        record(&db, org, &key, T0);
        let receiver = Receiver::default();
        receiver.refuse.set(true);
        let settings = Settings::default();

        let (report, next) = ready(db.alarm(&settings, Some(&keys()), &receiver, T0)).unwrap();
        assert_eq!(report.failures().count(), 1);
        assert_eq!(next, Some(T0 + 1_000));
        let (_, next) = ready(db.alarm(&settings, Some(&keys()), &receiver, T0 + 1_000)).unwrap();
        assert_eq!(next, Some(T0 + 1_000 + 2_000));

        receiver.refuse.set(false);
        record(&db, org, &key, T0 + 2_000);
        let (report, next) =
            ready(db.alarm(&settings, Some(&keys()), &receiver, T0 + 3_000)).unwrap();
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(T0 + 3_000 + WEBHOOK_INTERVAL));
        let first = format!("{org}:1");
        assert_eq!(
            received(&receiver, &secret),
            vec![
                vec![first.clone()],
                vec![first.clone()],
                vec![first, format!("{org}:2")],
            ]
        );
        assert_eq!(
            db.schedule().unwrap().slot(Task::Webhook).unwrap().failures,
            0
        );
    }

    #[test]
    fn a_removed_or_local_webhook_sends_nothing() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        configure(&db, org);
        let mut stored = ready(db.org_webhook(org)).unwrap().unwrap();
        stored.url = "https://10.0.0.1/hook".to_owned();
        assert!(!ready(db.put_org_webhook(org, &stored)).unwrap());
        record(&db, org, &key, T0);
        let receiver = Receiver::default();
        let (report, _) =
            ready(db.alarm(&Settings::default(), Some(&keys()), &receiver, T0)).unwrap();
        assert_eq!(
            report.failures().count(),
            1,
            "a stored local URL is refused"
        );
        assert!(receiver.requests.borrow().is_empty());

        assert!(ready(db.delete_org_webhook(org)).unwrap());
        assert!(!ready(db.delete_org_webhook(org)).unwrap());
        assert_eq!(
            ready(db.sink_position(org_webhook::SINK, &org.to_string())).unwrap(),
            None
        );
        let (report, _) =
            ready(db.alarm(&Settings::default(), Some(&keys()), &receiver, T0 + DAY)).unwrap();
        assert!(report.ran.iter().all(|(task, _)| *task != Task::Webhook));
        assert!(receiver.requests.borrow().is_empty());
    }

    #[test]
    fn a_webhook_wants_an_alarm_only_with_the_keys_to_sign() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        let settings = Settings::default();
        configure(&db, org);
        assert_eq!(db.wanted_alarm(&settings, false, T0).unwrap(), None);
        assert_eq!(db.wanted_alarm(&settings, true, T0).unwrap(), Some(T0));
    }

    #[test]
    fn settings_read_positive_whole_numbers() {
        assert_eq!(
            Settings::from_vars(None, None).unwrap(),
            Settings::default()
        );
        assert_eq!(
            Settings::from_vars(Some("300"), Some(" 30 ")).unwrap(),
            Settings {
                checkpoint_interval: 300_000,
                retention_days: Some(30),
            }
        );
        for bad in ["0", "-1", "1.5", "", "days"] {
            assert!(Settings::from_vars(Some(bad), None).is_err(), "{bad}");
            assert!(Settings::from_vars(None, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_watchdog_wraps_around_after_the_last_page() {
        let page = [Id::random(), Id::random()];
        assert_eq!(next_cursor(&page, 2), Some(page[1]));
        assert_eq!(next_cursor(&page, 3), None);
        assert_eq!(next_cursor(&[], 3), None);
    }
}
