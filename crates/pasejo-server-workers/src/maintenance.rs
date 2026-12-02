// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The alarm work of the organization and account objects, and the
//! watchdog's paging through the directory.
//!
//! Each object keeps its [`Schedule`] in its own database and one alarm set
//! to the schedule's next time. An alarm runs the due tasks through
//! [`run_due`], which never fails, saves the schedule and answers the time
//! the next alarm has to fire. The functions here take the time, the
//! checkpoint key and the webhook as arguments, so the tests drive them
//! with a clock and a transport of their own; the Worker passes
//! `Date.now()`, the key from its secret and a webhook over `fetch`.

use ed25519_dalek::SigningKey;
use pasejo_protocol::{Hash, Id, Millis};
use pasejo_server_core::audit::{
    Sealer, chain_org, checkpoint_chain, prune_chains, retention_cutoff,
};
use pasejo_server_core::log::catch_up;
use pasejo_server_core::maintenance::{
    DAY, MINUTE, Outcome, Policy, Report, Schedule, Task, run_due,
};
use pasejo_server_core::storage::{AccountStorage, AuditStorage, ExpiryCutoffs, LogStorage};
use pasejo_server_core::webhook::{self, Transport};
use zeroize::Zeroizing;

use crate::params;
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

/// How many events of one chain a webhook request carries by default, as
/// in the self-hosted server.
pub const WEBHOOK_BATCH: u64 = 100;

/// Where an organization object delivers its audit events: the request to
/// the webhook, the HMAC key requests are signed with and the most events
/// of one chain per request.
pub struct Webhook<T> {
    pub transport: T,
    pub secret: Zeroizing<Vec<u8>>,
    pub batch: u64,
}

impl<T> Webhook<T> {
    /// The webhook from the Worker's secret and the optional batch size.
    /// The secret is used without surrounding whitespace, as the
    /// self-hosted server reads its secret file.
    ///
    /// # Errors
    ///
    /// Fails when the secret is empty or the batch is not a positive whole
    /// number.
    pub fn from_vars(transport: T, secret: &str, batch: Option<&str>) -> anyhow::Result<Self> {
        let secret = secret.trim();
        if secret.is_empty() {
            anyhow::bail!("the webhook secret is empty");
        }
        let batch = match batch {
            Some(text) => positive("the webhook batch", text)?,
            None => WEBHOOK_BATCH,
        };
        Ok(Self {
            transport,
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            batch,
        })
    }
}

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

/// The tasks of an organization object. Without a checkpoint key the
/// object writes no checkpoints, without a retention period it prunes
/// nothing, and without a webhook it delivers nothing.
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

    async fn checkpoint_due(
        &self,
        settings: &Settings,
        key: &SigningKey,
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
        key: Option<&SigningKey>,
        webhook: Option<&Webhook<T>>,
        now: Millis,
    ) -> anyhow::Result<(Report, Option<Millis>)> {
        let policy = organization_policy(settings, key.is_some(), webhook.is_some());
        let mut schedule = self.schedule()?;
        let report = run_due(&mut schedule, &policy, now, |task| async move {
            match (task, key) {
                (Task::Checkpoint, Some(key)) => self.checkpoint_due(settings, key, now).await,
                (Task::Webhook, _) => match webhook {
                    Some(webhook) => Ok(webhook::deliver(
                        self,
                        &webhook.transport,
                        &webhook.secret,
                        webhook.batch,
                        || now,
                    )
                    .await?
                    .outcome()),
                    None => Ok(Outcome::Done),
                },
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
        save(&self.db, &schedule)?;
        Ok((report, schedule.next()))
    }

    /// The time the alarm has to fire for the schedule as `settings` and
    /// the presence of a key and a webhook would run it, without running
    /// anything.
    pub fn wanted_alarm(
        &self,
        settings: &Settings,
        signs: bool,
        delivers: bool,
        now: Millis,
    ) -> anyhow::Result<Option<Millis>> {
        let mut schedule = self.schedule()?;
        schedule.reconcile(&organization_policy(settings, signs, delivers), now);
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

    /// A webhook receiver that keeps every request and accepts them while
    /// `accept` is set.
    struct Receiver {
        requests: RefCell<Vec<Delivery>>,
        accept: Cell<bool>,
    }

    impl Transport for Receiver {
        async fn post(&self, delivery: Delivery) -> anyhow::Result<bool> {
            self.requests.borrow_mut().push(delivery);
            Ok(self.accept.get())
        }
    }

    const NO_WEBHOOK: Option<&Webhook<Receiver>> = None;

    fn webhook(batch: u64) -> Webhook<Receiver> {
        Webhook {
            transport: Receiver {
                requests: RefCell::new(Vec::new()),
                accept: Cell::new(true),
            },
            secret: Zeroizing::new(b"s3cret".to_vec()),
            batch,
        }
    }

    /// The event ids of every request the receiver got, after checking
    /// each request's signature.
    fn received(webhook: &Webhook<Receiver>) -> Vec<Vec<String>> {
        webhook
            .transport
            .requests
            .borrow()
            .iter()
            .map(|delivery| {
                assert_eq!(
                    delivery.signature,
                    signature(b"s3cret", delivery.timestamp, &delivery.body)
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
        let (report, next) = ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0)).unwrap();
        assert_eq!(report.ran.len(), 1);
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(T0 + 60 * MINUTE));
        assert!(checkpoints(&db, org).is_empty());

        let (_, next) =
            ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0 + 60 * MINUTE)).unwrap();
        assert_eq!(next, Some(T0 + 120 * MINUTE));
        let written = checkpoints(&db, org);
        assert_eq!(written.len(), 1);
        let payload: serde_json::Value = serde_json::from_slice(&written[0].1.payload.0).unwrap();
        let head = ready(db.log_head(org)).unwrap().unwrap();
        assert_eq!(payload["log_head"], serde_json::to_value(head).unwrap());

        record(&db, org, &key, T0 + 61 * MINUTE);
        // Before the alarm is due nothing runs.
        let (report, _) =
            ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0 + 90 * MINUTE)).unwrap();
        assert!(report.ran.is_empty());
        ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0 + 120 * MINUTE)).unwrap();
        assert_eq!(checkpoints(&db, org).len(), 2);

        // No new events, no new checkpoint.
        ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0 + 180 * MINUTE)).unwrap();
        assert_eq!(checkpoints(&db, org).len(), 2);
    }

    #[test]
    fn without_a_key_no_checkpoint_is_written_and_no_alarm_is_wanted() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        record(&db, org, &key, T0);
        let (report, next) = ready(db.alarm(&Settings::default(), None, NO_WEBHOOK, T0)).unwrap();
        assert!(report.ran.is_empty());
        assert_eq!(next, None);
        assert!(checkpoints(&db, org).is_empty());
        assert_eq!(
            db.wanted_alarm(&Settings::default(), false, false, T0)
                .unwrap(),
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
        ready(db.alarm(&settings, Some(&key), NO_WEBHOOK, T0 + 60 * MINUTE)).unwrap();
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
            Some(&key),
            NO_WEBHOOK,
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
        ready(db.alarm(&Settings::default(), Some(&key), NO_WEBHOOK, T0)).unwrap();
        let (report, next) =
            ready(db.alarm(&Settings::default(), Some(&key), NO_WEBHOOK, due)).unwrap();
        assert_eq!(report.failures().count(), 1);
        assert_eq!(next, Some(due + 1_000));
        let (_, next) =
            ready(db.alarm(&Settings::default(), Some(&key), NO_WEBHOOK, due + 1_000)).unwrap();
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
    fn alarms_deliver_signed_batches_and_run_again_while_a_batch_is_full() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        for offset in 0..3 {
            record(&db, org, &key, T0 + offset);
        }
        let webhook = webhook(2);
        let settings = Settings::default();

        let (report, next) = ready(db.alarm(&settings, None, Some(&webhook), T0 + 10)).unwrap();
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(T0 + 10), "a full batch runs again at once");
        let (_, next) = ready(db.alarm(&settings, None, Some(&webhook), T0 + 10)).unwrap();
        assert_eq!(next, Some(T0 + 10 + WEBHOOK_INTERVAL));
        assert_eq!(
            received(&webhook),
            vec![
                vec![format!("{org}:1"), format!("{org}:2")],
                vec![format!("{org}:3")],
            ]
        );
        assert_eq!(
            ready(db.sink_position(webhook::SINK, &org.to_string())).unwrap(),
            Some(3)
        );

        // Nothing new: the round sends nothing.
        ready(db.alarm(&settings, None, Some(&webhook), T0 + 10 + WEBHOOK_INTERVAL)).unwrap();
        assert_eq!(webhook.transport.requests.borrow().len(), 2);
    }

    #[test]
    fn a_refused_batch_backs_off_and_is_sent_again_with_the_same_ids() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, org) = founded(&key);
        record(&db, org, &key, T0);
        let webhook = webhook(WEBHOOK_BATCH);
        webhook.transport.accept.set(false);
        let settings = Settings::default();

        let (report, next) = ready(db.alarm(&settings, None, Some(&webhook), T0)).unwrap();
        assert_eq!(report.failures().count(), 1);
        assert_eq!(next, Some(T0 + 1_000));
        let (_, next) = ready(db.alarm(&settings, None, Some(&webhook), T0 + 1_000)).unwrap();
        assert_eq!(next, Some(T0 + 1_000 + 2_000));
        assert_eq!(
            ready(db.sink_position(webhook::SINK, &org.to_string())).unwrap(),
            None
        );

        webhook.transport.accept.set(true);
        record(&db, org, &key, T0 + 2_000);
        let (report, next) = ready(db.alarm(&settings, None, Some(&webhook), T0 + 3_000)).unwrap();
        assert_eq!(report.failures().count(), 0);
        assert_eq!(next, Some(T0 + 3_000 + WEBHOOK_INTERVAL));
        let first = format!("{org}:1");
        assert_eq!(
            received(&webhook),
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
    fn a_webhook_alone_wants_an_alarm() {
        let key = SigningKey::generate(&mut OsRng);
        let (db, _) = founded(&key);
        let settings = Settings::default();
        assert_eq!(db.wanted_alarm(&settings, false, false, T0).unwrap(), None);
        assert_eq!(
            db.wanted_alarm(&settings, false, true, T0).unwrap(),
            Some(T0)
        );
    }

    #[test]
    fn webhooks_read_their_secret_and_batch() {
        let webhook = Webhook::from_vars((), " s3cret\n", None).unwrap();
        assert_eq!(webhook.secret.as_slice(), b"s3cret");
        assert_eq!(webhook.batch, WEBHOOK_BATCH);
        assert_eq!(
            Webhook::from_vars((), "s3cret", Some("25")).unwrap().batch,
            25
        );
        assert!(Webhook::from_vars((), " ", None).is_err());
        for bad in ["0", "-1", "many"] {
            assert!(
                Webhook::from_vars((), "s3cret", Some(bad)).is_err(),
                "{bad}"
            );
        }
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
