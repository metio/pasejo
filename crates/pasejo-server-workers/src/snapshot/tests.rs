// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::SigningKey;
use pasejo_protocol::api::Commit;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Settings as LogSettings, genesis};
use pasejo_protocol::store::SealedObject;
use pasejo_server_core::maintenance::{MINUTE, Task};
use pasejo_server_core::org_webhook;
use pasejo_server_core::storage::{
    CommitOutcome, CommitPlan, LogStorage, MemberStorage, NewOrg, OrgStorage,
};
use pasejo_server_core::webhook::{Delivery, Transport};
use rand_core::OsRng;

use super::*;
use crate::maintenance::Settings;
use crate::memory::{Memory, ready};
use crate::sql::Database;

const T0: Millis = 1_800_000_000_000;

fn keys() -> ServerKeys {
    ServerKeys::derive(&[9; 32])
}

/// A bucket in memory.
#[derive(Default)]
struct MemoryBucket(RefCell<BTreeMap<String, Vec<u8>>>);

impl Bucket for MemoryBucket {
    async fn put(&self, key: &str, body: Vec<u8>) -> anyhow::Result<()> {
        self.0.borrow_mut().insert(key.to_owned(), body);
        Ok(())
    }

    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        Ok(self.0.borrow().get(key).cloned())
    }

    async fn list(&self, prefix: &str) -> anyhow::Result<Vec<String>> {
        Ok(self
            .0
            .borrow()
            .keys()
            .filter(|key| key.starts_with(prefix))
            .cloned()
            .collect())
    }

    async fn delete(&self, keys: &[String]) -> anyhow::Result<()> {
        let mut map = self.0.borrow_mut();
        for key in keys {
            map.remove(key);
        }
        Ok(())
    }
}

/// A webhook receiver that accepts every delivery.
struct Unused;

impl Transport for Unused {
    async fn post(&self, _: &str, _: Delivery) -> anyhow::Result<bool> {
        Ok(true)
    }
}

/// An organization with a genesis that replays, one store with a commit,
/// an audit event and a webhook.
fn founded(key: &SigningKey) -> (OrganizationDatabase<Memory>, Id, Id) {
    let db = OrganizationDatabase::open(Memory::new()).unwrap();
    let org = Id::random();
    let envelope = genesis(
        org,
        "Acme",
        DeviceRecord {
            id: Id::random(),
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
    let store = Id::random();
    ready(db.create_store(org, store, T0)).unwrap();
    commit(&db, store, 0, T0);
    record(&db, org, key, T0);
    ready(org_webhook::set(
        &db,
        &keys().webhooks,
        org,
        "https://hooks.example.com/pasejo".to_owned(),
        T0,
    ))
    .unwrap();
    (db, org, store)
}

fn commit(db: &OrganizationDatabase<Memory>, store: Id, expected: u64, now: Millis) {
    let byte = u8::try_from(expected + 1).unwrap();
    let commit = Commit {
        index: Envelope {
            payload: Bytes(vec![byte; 4]),
            signatures: Vec::new(),
        },
        lookup: Some(Bytes(vec![byte])),
        objects: vec![SealedObject {
            id: Id::random(),
            version: 1,
            epoch: 1,
            ciphertext: Bytes(vec![byte; 8]),
        }],
    };
    assert_eq!(
        ready(db.commit(CommitPlan {
            store,
            device: Id::random(),
            expected,
            version: expected + 1,
            commit: &commit,
            now,
        }))
        .unwrap(),
        CommitOutcome::Written
    );
}

fn record(db: &OrganizationDatabase<Memory>, org: Id, key: &SigningKey, now: Millis) {
    let sealer = Sealer {
        now,
        log_head: None,
        checkpoint_every: 1_000,
        key,
    };
    ready(db.append_audit(&chain(Some(org)), |head| {
        Ok(sealer
            .seal(head, Event::ok("object.read").org(org), Origin::default())
            .unwrap())
    }))
    .unwrap();
}

fn tables(snapshot: &Snapshot) -> Vec<Table> {
    snapshot.tables.clone()
}

#[test]
fn snapshots_cover_every_table_of_the_organization_object() {
    let db = Database::new(Memory::new());
    crate::schema::apply(&db, crate::schema::ORGANIZATION).unwrap();
    let names: BTreeSet<String> = db
        .query(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
            &[],
        )
        .unwrap()
        .iter()
        .map(|row| row.text("name").unwrap())
        .collect();
    let covered: BTreeSet<String> = TABLES
        .iter()
        .chain(OMITTED)
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(names, covered);
    assert!(TABLES.iter().all(|name| !OMITTED.contains(name)));
}

#[test]
fn an_object_without_an_organization_has_no_snapshot() {
    let db = OrganizationDatabase::open(Memory::new()).unwrap();
    assert_eq!(db.take_snapshot(T0).unwrap(), None);
    let bucket = MemoryBucket::default();
    assert_eq!(
        ready(write_snapshot(&db, &bucket, &keys(), T0)).unwrap(),
        None
    );
    assert!(bucket.0.borrow().is_empty());
}

#[test]
fn a_restore_brings_back_exactly_the_rows_of_the_snapshot() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, store) = founded(&key);
    let before = db.take_snapshot(T0).unwrap().unwrap();
    assert_eq!(before.org, org);
    let count = |name: &str| {
        before
            .tables
            .iter()
            .find(|table| table.name == name)
            .unwrap()
            .rows
            .len()
    };
    assert_eq!(count("objects"), 1);
    assert_eq!(count("audit_events"), 1);
    assert_eq!(count("org_webhooks"), 1);

    // Later work the restore has to undo.
    commit(&db, store, 1, T0 + MINUTE);
    record(&db, org, &key, T0 + MINUTE);
    let later = db.take_snapshot(T0 + MINUTE).unwrap().unwrap();
    assert_ne!(tables(&later), tables(&before));

    let restored = db.restore_snapshot(&before).unwrap();
    assert_eq!(restored.org, org);
    assert_eq!(
        restored.rows,
        before
            .tables
            .iter()
            .map(|table| table.rows.len() as u64)
            .sum::<u64>()
    );
    assert_eq!(
        tables(&db.take_snapshot(T0 + 2 * MINUTE).unwrap().unwrap()),
        tables(&before)
    );
    let head = ready(db.store_head(org, store)).unwrap().unwrap();
    assert_eq!(head.version, 1);
}

#[test]
fn a_snapshot_restores_into_an_empty_object() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, _, _) = founded(&key);
    let snapshot = db.take_snapshot(T0).unwrap().unwrap();
    let empty = OrganizationDatabase::open(Memory::new()).unwrap();
    empty.restore_snapshot(&snapshot).unwrap();
    assert_eq!(
        tables(&empty.take_snapshot(T0).unwrap().unwrap()),
        tables(&snapshot)
    );
}

#[test]
fn a_restore_refuses_snapshots_that_do_not_fit_and_writes_nothing() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, _) = founded(&key);
    let snapshot = db.take_snapshot(T0).unwrap().unwrap();

    // Another organization's snapshot.
    let (other, _, _) = founded(&key);
    let foreign = other.take_snapshot(T0).unwrap().unwrap();
    assert!(db.restore_snapshot(&foreign).is_err());

    // A newer schema.
    let mut newer = snapshot.clone();
    newer.schema += 1;
    assert!(db.restore_snapshot(&newer).is_err());

    // A table outside the snapshot tables, and a column that is no word.
    let mut unknown = snapshot.clone();
    unknown.tables[0].name = "maintenance".to_owned();
    assert!(db.restore_snapshot(&unknown).is_err());
    let mut injected = snapshot.clone();
    let users = injected
        .tables
        .iter_mut()
        .find(|table| table.name == "orgs")
        .unwrap();
    users.columns[0] = "id) VALUES (1); DROP TABLE objects; --".to_owned();
    assert!(db.restore_snapshot(&injected).is_err());

    // A row that breaks a constraint rolls the whole restore back.
    let mut broken = snapshot.clone();
    let objects = broken
        .tables
        .iter_mut()
        .find(|table| table.name == "objects")
        .unwrap();
    let ciphertext = objects
        .columns
        .iter()
        .position(|column| column == "ciphertext")
        .unwrap();
    objects.rows[0][ciphertext] = Cell::Null;
    let current = db.take_snapshot(T0).unwrap().unwrap();
    assert!(db.restore_snapshot(&broken).is_err());
    assert_eq!(
        tables(&db.take_snapshot(T0).unwrap().unwrap()),
        tables(&current)
    );
    assert_eq!(db.held_org().unwrap(), Some(org));
}

#[test]
fn sealed_snapshots_open_only_for_their_organization_day_and_master_key() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, _) = founded(&key);
    let snapshot = db.take_snapshot(T0).unwrap().unwrap();
    let today = day(T0);
    let sealed = seal(&keys().snapshots, &snapshot, &today).unwrap();
    assert_eq!(
        open(&keys().snapshots, org, &today, &sealed).unwrap(),
        snapshot
    );
    assert!(open(&keys().snapshots, org, &day(T0 - DAY), &sealed).is_err());
    assert!(open(&keys().snapshots, Id::random(), &today, &sealed).is_err());
    assert!(
        open(
            &ServerKeys::derive(&[8; 32]).snapshots,
            org,
            &today,
            &sealed
        )
        .is_err()
    );
    let mut changed = sealed.clone();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(open(&keys().snapshots, org, &today, &changed).is_err());
    // The bucket sees ciphertext only: no user's email or webhook URL.
    let text = String::from_utf8_lossy(&sealed);
    assert!(!text.contains("hooks.example.com"));
    assert!(!text.contains("Acme"));
}

#[test]
fn nightly_snapshots_are_kept_for_thirty_days() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, _) = founded(&key);
    let bucket = MemoryBucket::default();
    for night in 0..40 {
        let now = T0 + night * DAY;
        let written = ready(write_snapshot(&db, &bucket, &keys(), now))
            .unwrap()
            .unwrap();
        assert_eq!(written, object_key(org, &day(now)));
    }
    let last = T0 + 39 * DAY;
    let days = ready(snapshot_days(&bucket, org)).unwrap();
    assert_eq!(days.len(), usize::try_from(RETENTION_DAYS).unwrap() + 1);
    assert_eq!(days.first().unwrap(), &day(last - RETENTION_DAYS * DAY));
    assert_eq!(days.last().unwrap(), &day(last));

    // A second run on one day replaces that day's snapshot.
    ready(write_snapshot(&db, &bucket, &keys(), last + MINUTE)).unwrap();
    assert_eq!(ready(snapshot_days(&bucket, org)).unwrap(), days);

    // Another organization's snapshots are left alone, and deleting an
    // organization's snapshots deletes all of them.
    let (other, other_org, _) = founded(&key);
    ready(write_snapshot(&other, &bucket, &keys(), last)).unwrap();
    assert_eq!(ready(delete_snapshots(&bucket, org)).unwrap(), days.len());
    assert!(ready(snapshot_days(&bucket, org)).unwrap().is_empty());
    assert_eq!(
        ready(snapshot_days(&bucket, other_org)).unwrap(),
        vec![day(last)]
    );
}

#[test]
fn a_restore_from_the_bucket_is_recorded_and_checkpointed_in_the_chain() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, store) = founded(&key);
    let bucket = MemoryBucket::default();
    ready(write_snapshot(&db, &bucket, &keys(), T0)).unwrap();
    commit(&db, store, 1, T0 + DAY);

    let (restored, seq) = ready(restore_from_bucket(
        &db,
        &bucket,
        &keys(),
        org,
        &day(T0),
        T0 + DAY + MINUTE,
    ))
    .unwrap();
    assert_eq!(restored.taken, T0);
    assert_eq!(seq, 2);
    assert_eq!(
        ready(db.store_head(org, store)).unwrap().unwrap().version,
        1
    );
    let events = ready(db.audit_events(&chain(Some(org)), 0, 100)).unwrap();
    let last = events.last().unwrap();
    assert_eq!(last.seq, seq);
    assert_eq!(last.action, RESTORE_ACTION);
    assert!(last.detail.as_deref().unwrap().contains(&day(T0)));
    let checkpoints = ready(db.checkpoints(&chain(Some(org)), 0)).unwrap();
    assert_eq!(checkpoints.last().unwrap().0, seq);
    assert!(
        checkpoints
            .last()
            .unwrap()
            .1
            .verify_server(&keys().checkpoint.verifying_key().to_bytes())
            .is_ok()
    );

    // Unknown days and another server's key restore nothing.
    assert!(
        ready(restore_from_bucket(
            &db,
            &bucket,
            &keys(),
            org,
            &day(T0 - DAY),
            T0
        ))
        .is_err()
    );
    assert!(ready(restore_from_bucket(&db, &bucket, &keys(), org, "../x", T0)).is_err());
    assert!(
        ready(restore_from_bucket(
            &db,
            &bucket,
            &ServerKeys::derive(&[8; 32]),
            org,
            &day(T0),
            T0
        ))
        .is_err()
    );
}

#[test]
fn the_alarm_writes_a_snapshot_a_day_when_it_has_a_bucket_and_keys() {
    let key = SigningKey::generate(&mut OsRng);
    let (db, org, _) = founded(&key);
    let bucket = MemoryBucket::default();
    let settings = Settings::default();

    let (report, _) =
        ready(db.alarm_with(&settings, Some(&keys()), &Unused, Some(&bucket), T0)).unwrap();
    assert!(
        report
            .ran
            .iter()
            .any(|(task, result)| *task == Task::Snapshot && result.is_ok())
    );
    assert_eq!(ready(snapshot_days(&bucket, org)).unwrap(), vec![day(T0)]);
    assert_eq!(
        db.schedule().unwrap().slot(Task::Snapshot).unwrap().next,
        T0 + DAY
    );
    assert_eq!(
        db.wanted_alarm_with(&settings, true, true, T0).unwrap(),
        Some(T0 + MINUTE)
    );

    // Without keys, or without a bucket, no snapshot task is scheduled.
    ready(db.alarm_with(&settings, None, &Unused, Some(&bucket), T0 + DAY)).unwrap();
    assert_eq!(db.schedule().unwrap().slot(Task::Snapshot), None);
    ready(db.alarm(&settings, Some(&keys()), &Unused, T0 + DAY)).unwrap();
    assert_eq!(db.schedule().unwrap().slot(Task::Snapshot), None);
    assert_eq!(ready(snapshot_days(&bucket, org)).unwrap(), vec![day(T0)]);
}

#[test]
fn points_in_time_lie_in_the_last_thirty_days() {
    assert!(check_point_in_time(T0, T0).is_ok());
    assert!(check_point_in_time(T0 - POINT_IN_TIME_DAYS * DAY, T0).is_ok());
    assert!(check_point_in_time(T0 - POINT_IN_TIME_DAYS * DAY - 1, T0).is_err());
    assert!(check_point_in_time(T0 + 1, T0).is_err());
    assert!(point_in_time_detail(T0, "b1", "b0").contains("undo bookmark b0"));
}

#[test]
fn days_are_utc_dates() {
    assert_eq!(day(T0), "2027-01-15");
    assert!(is_day("2027-01-15"));
    assert!(!is_day("2027-1-15"));
    assert!(!is_day("../../x/y"));
    assert_eq!(
        object_key(Id([0; 16]), "2027-01-15"),
        format!("orgs/{}/2027-01-15", Id([0; 16]))
    );
}
