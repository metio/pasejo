// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Nightly snapshots of an organization object, and restoring one.
//!
//! A snapshot is every row of the organization object's tables except the
//! object's own bookkeeping (`schema_migrations` and the alarm schedule in
//! `maintenance`), read without yielding so it is one consistent state.
//! It holds what the object holds: secret objects, wrappings and chain
//! links are ciphertexts only devices open, log entries and index versions
//! are signed public envelopes, webhook secrets are sealed under the
//! server's key and SCIM tokens are hashes. Users' names and email
//! addresses and the audit metadata are in the clear inside the object, so
//! the snapshot is sealed before it leaves: AES-256-GCM under a key derived
//! per organization from the Worker's `SNAPSHOT_KEY` secret, with the
//! organization and the day as associated data, so a snapshot opens only
//! as the snapshot of the organization and day its key in the bucket names.
//! The snapshot key is its own secret, so the master key can rotate without
//! orphaning the backups.
//!
//! The organization alarm writes one snapshot per day, at a fixed time of
//! day (`SNAPSHOT_TIME`, 02:00 UTC unless set), under
//! `orgs/<org>/<YYYY-MM-DD>` and deletes that organization's snapshots
//! older than [`RETENTION_DAYS`]. A snapshot is built in memory. A restore
//! replaces every snapshot table of the object in one transaction and records
//! `org.restore` in the organization's audit chain, checkpointed at once, so
//! members learn of the restore from the chain they already verify.

use pasejo_protocol::crypto::{self, Key};
use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::audit::{Event, Origin, Sealer, chain};
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::maintenance::DAY;
use pasejo_server_core::storage::{AuditStorage, StorageError};
use pasejo_server_core::time::rfc3339;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::sql::{AsyncConnection, Connection, Value};
use crate::{DirectoryDatabase, OrganizationDatabase};

/// The secret holding the snapshot key, base64url of 32 bytes.
pub const KEY: &str = "SNAPSHOT_KEY";

/// The variable naming the time of day, `HH:MM` in UTC, snapshots are
/// written at.
pub const TIME: &str = "SNAPSHOT_TIME";

/// The time of day snapshots are written at unless [`TIME`] is set:
/// 02:00 UTC, in milliseconds after midnight.
pub const DEFAULT_TIME_OF_DAY: Millis = 2 * 60 * 60 * 1_000;

/// The format named inside every snapshot.
pub const FORMAT: &str = "pasejo-org-snapshot/v1";

/// How many days an organization's snapshots are kept.
pub const RETENTION_DAYS: u64 = 30;

/// How far back a point-in-time recovery of a Durable Object reaches.
pub const POINT_IN_TIME_DAYS: u64 = 30;

/// The tables of the organization object a snapshot holds, in the order a
/// restore inserts them.
pub const TABLES: &[&str] = &[
    "users",
    "orgs",
    "log_entries",
    "proposals",
    "join_requests",
    "enrollments",
    "stores",
    "index_versions",
    "objects",
    "wrappings",
    "chain_links",
    "audit_events",
    "audit_heads",
    "checkpoints",
    "audit_trees",
    "audit_tree_leaves",
    "sink_positions",
    "reviews",
    "scim_tokens",
    "scim_users",
    "scim_groups",
    "org_webhooks",
    "daily_allowances",
    "plan_records",
];

/// The tables of the organization object a snapshot leaves out.
///
/// The object's migrations, its alarm schedule and its outbox of calls to
/// account objects belong to the object, not to the organization, and a
/// restored object keeps its own. A restored outbox would deliver calls
/// the object already made again.
pub const OMITTED: &[&str] = &["schema_migrations", "maintenance", "account_effects"];

/// The audit action of a restore.
pub const RESTORE_ACTION: &str = "org.restore";

/// One value of a row. Blobs are base64url, so the snapshot stays JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Cell {
    Null,
    Integer(i64),
    Text(String),
    Blob { b64: String },
}

impl From<&Value> for Cell {
    fn from(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Integer(value) => Self::Integer(*value),
            Value::Text(text) => Self::Text(text.clone()),
            Value::Blob(bytes) => Self::Blob { b64: b64(bytes) },
        }
    }
}

impl TryFrom<&Cell> for Value {
    type Error = anyhow::Error;

    fn try_from(cell: &Cell) -> anyhow::Result<Self> {
        Ok(match cell {
            Cell::Null => Self::Null,
            Cell::Integer(value) => Self::Integer(*value),
            Cell::Text(text) => Self::Text(text.clone()),
            Cell::Blob { b64 } => {
                Self::Blob(unb64(b64).map_err(|_| anyhow::anyhow!("malformed blob"))?)
            }
        })
    }
}

/// The rows of one table. A table without rows names no columns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Table {
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Cell>>,
}

/// Every row of one organization object at one moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    pub format: String,
    pub org: Id,
    pub taken: Millis,
    /// The last schema version the object had applied.
    pub schema: u64,
    pub tables: Vec<Table>,
}

/// What a restore wrote, with the organization's name and creation time
/// as the restored object holds them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restored {
    pub org: Id,
    pub name: String,
    pub created: Millis,
    pub taken: Millis,
    pub rows: u64,
}

/// Where the organization alarm writes its nightly snapshot.
#[derive(Debug, Clone, Copy)]
pub struct Snapshots<'a, B> {
    pub bucket: &'a B,
    /// The snapshot key, from [`KEY`].
    pub key: &'a Key,
    /// When in the day, in milliseconds after midnight UTC.
    pub time_of_day: Millis,
}

/// The snapshot key written as base64url text of 32 bytes, with
/// surrounding whitespace.
///
/// # Errors
///
/// Fails when the text does not hold 32 bytes.
pub fn parse_key(text: &str) -> anyhow::Result<Key> {
    let bytes = Zeroizing::new(
        unb64(text.trim()).map_err(|_| anyhow::anyhow!("the snapshot key is not base64url"))?,
    );
    let key = <[u8; 32]>::try_from(bytes.as_slice())
        .map_err(|_| anyhow::anyhow!("the snapshot key must hold 32 bytes"))?;
    Ok(Key(key))
}

/// A time of day written `HH:MM` (UTC), in milliseconds after midnight.
///
/// # Errors
///
/// Fails for anything but two-digit hours below 24 and minutes below 60.
pub fn parse_time_of_day(text: &str) -> anyhow::Result<Millis> {
    let text = text.trim();
    let parsed = text
        .split_once(':')
        .filter(|(hours, minutes)| hours.len() == 2 && minutes.len() == 2)
        .and_then(|(hours, minutes)| {
            Some((hours.parse::<u64>().ok()?, minutes.parse::<u64>().ok()?))
        })
        .filter(|(hours, minutes)| *hours < 24 && *minutes < 60);
    let Some((hours, minutes)) = parsed else {
        anyhow::bail!("the snapshot time must be HH:MM in UTC, not {text:?}");
    };
    Ok((hours * 60 + minutes) * 60 * 1_000)
}

/// The first time after `now` that falls on `time_of_day` (milliseconds
/// after midnight UTC).
#[must_use]
pub const fn next_at(now: Millis, time_of_day: Millis) -> Millis {
    let midnight = now - now % DAY;
    let today = midnight + time_of_day % DAY;
    if today > now { today } else { today + DAY }
}

/// The day of `millis` in UTC, as `YYYY-MM-DD`.
#[must_use]
pub fn day(millis: Millis) -> String {
    rfc3339(millis)[..10].to_owned()
}

/// Whether `text` is a day as [`day`] writes it.
#[must_use]
pub fn is_day(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            4 | 7 => *byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

/// The prefix of every snapshot of `org` in the bucket.
#[must_use]
pub fn prefix(org: Id) -> String {
    format!("orgs/{org}/")
}

/// The bucket key of `org`'s snapshot of `day`.
#[must_use]
pub fn object_key(org: Id, day: &str) -> String {
    format!("{}{day}", prefix(org))
}

/// The key that seals `org`'s snapshots.
fn org_key(snapshots: &Key, org: Id) -> Key {
    crypto::derive(snapshots, org, b"pasejo org snapshot v1")
}

fn associated_data(org: Id, day: &str) -> Vec<u8> {
    crypto::concat(&[FORMAT.as_bytes(), &[0], org.as_bytes(), day.as_bytes()])
}

/// Seals `snapshot` as the snapshot of `day`.
///
/// # Errors
///
/// Fails when the snapshot cannot be encoded.
pub fn seal(snapshots: &Key, snapshot: &Snapshot, day: &str) -> anyhow::Result<Vec<u8>> {
    let plaintext = Zeroizing::new(serde_json::to_vec(snapshot)?);
    Ok(crypto::seal(
        &org_key(snapshots, snapshot.org),
        &plaintext,
        &associated_data(snapshot.org, day),
    )?)
}

/// Opens what [`seal`] wrote for `org` and `day`.
///
/// # Errors
///
/// Fails when the bytes were sealed for another organization or day, under
/// another master key, were changed, or do not hold a snapshot of `org`.
pub fn open(snapshots: &Key, org: Id, day: &str, sealed: &[u8]) -> anyhow::Result<Snapshot> {
    let plaintext = crypto::open(&org_key(snapshots, org), sealed, &associated_data(org, day))
        .map_err(|_| anyhow::anyhow!("the snapshot does not open for {org} on {day}"))?;
    let snapshot: Snapshot = serde_json::from_slice(&plaintext)?;
    anyhow::ensure!(snapshot.format == FORMAT, "unknown snapshot format");
    anyhow::ensure!(
        snapshot.org == org,
        "the snapshot names another organization"
    );
    Ok(snapshot)
}

/// Whether `name` may be spliced into a statement as a column name: the
/// schema's columns are lowercase words.
fn is_column(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
}

impl<C: Connection> OrganizationDatabase<C> {
    /// The organization this object holds, if it holds one.
    pub fn held_org(&self) -> anyhow::Result<Option<Id>> {
        let rows = self.db.query("SELECT id FROM orgs", &[])?;
        anyhow::ensure!(rows.len() <= 1, "the object holds several organizations");
        rows.first().map(|row| row.id("id")).transpose()
    }

    fn schema_version(&self) -> anyhow::Result<u64> {
        self.db
            .one(
                "SELECT COALESCE(MAX(version), 0) AS version FROM schema_migrations",
                &[],
            )?
            .uint("version")
    }

    /// Every row of the object's snapshot tables at `now`; `None` while
    /// the object holds no organization.
    ///
    /// The reads run without yielding, so the snapshot is one state of the
    /// object.
    pub fn take_snapshot(&self, now: Millis) -> anyhow::Result<Option<Snapshot>> {
        let Some(org) = self.held_org()? else {
            return Ok(None);
        };
        let mut tables = Vec::with_capacity(TABLES.len());
        for name in TABLES {
            let rows = self
                .db
                .query(&format!("SELECT * FROM {name} ORDER BY rowid"), &[])?;
            let columns = rows
                .first()
                .map_or_else(Vec::new, |row| row.columns().to_vec());
            tables.push(Table {
                name: (*name).to_owned(),
                columns,
                rows: rows
                    .iter()
                    .map(|row| row.values().iter().map(Cell::from).collect())
                    .collect(),
            });
        }
        Ok(Some(Snapshot {
            format: FORMAT.to_owned(),
            org,
            taken: now,
            schema: self.schema_version()?,
            tables,
        }))
    }

    /// Replaces every snapshot table of the object with the rows of
    /// `snapshot`, in one transaction.
    ///
    /// Refuses a snapshot of another organization than the one the object
    /// holds, one written by a newer schema, or one naming a table outside
    /// [`TABLES`]; a row that does not fit the schema rolls the whole
    /// restore back.
    pub fn restore_snapshot(&self, snapshot: &Snapshot) -> anyhow::Result<Restored> {
        anyhow::ensure!(snapshot.format == FORMAT, "unknown snapshot format");
        if let Some(held) = self.held_org()? {
            anyhow::ensure!(
                held == snapshot.org,
                "the object holds {held}, the snapshot is of {}",
                snapshot.org
            );
        }
        anyhow::ensure!(
            snapshot.schema <= self.schema_version()?,
            "the snapshot was written by schema version {}, newer than the object's",
            snapshot.schema
        );
        for table in &snapshot.tables {
            anyhow::ensure!(
                TABLES.contains(&table.name.as_str()),
                "the snapshot names an unknown table {}",
                table.name
            );
            anyhow::ensure!(
                table.columns.iter().all(|column| is_column(column)),
                "the snapshot names a malformed column in {}",
                table.name
            );
            anyhow::ensure!(
                table
                    .rows
                    .iter()
                    .all(|row| row.len() == table.columns.len()),
                "a row of {} does not match its columns",
                table.name
            );
        }
        let rows = self
            .db
            .transaction(|| {
                for name in TABLES {
                    self.db.run(&format!("DELETE FROM {name}"), &[])?;
                }
                let mut rows = 0u64;
                for name in TABLES {
                    let Some(table) = snapshot.tables.iter().find(|table| table.name == *name)
                    else {
                        continue;
                    };
                    let placeholders = (1..=table.columns.len())
                        .map(|index| format!("${index}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let statement = format!(
                        "INSERT INTO {name} ({}) VALUES ({placeholders})",
                        table.columns.join(", ")
                    );
                    for row in &table.rows {
                        let values = row
                            .iter()
                            .map(Value::try_from)
                            .collect::<anyhow::Result<Vec<_>>>()?;
                        self.db.run(&statement, &values)?;
                        rows += 1;
                    }
                }
                Ok::<_, StorageError>(rows)
            })
            .map_err(|error| anyhow::anyhow!(error))?;
        let listing = self
            .db
            .one("SELECT name, created FROM orgs", &[])
            .map_err(|_| anyhow::anyhow!("the snapshot holds no organization"))?;
        Ok(Restored {
            org: snapshot.org,
            name: listing.text("name")?,
            created: listing.uint("created")?,
            taken: snapshot.taken,
            rows,
        })
    }

    /// Appends `org.restore` with `detail` to the organization's chain and
    /// checkpoints it at once, so clients see the restore in a signed
    /// checkpoint.
    pub async fn record_restore(
        &self,
        keys: &ServerKeys,
        org: Id,
        detail: String,
        now: Millis,
    ) -> anyhow::Result<u64> {
        let sealer = Sealer {
            now,
            log_head: self.log_head(org).await?,
            checkpoint_every: 1,
            key: &keys.checkpoint,
        };
        let event = self
            .append_audit(&chain(Some(org)), |head| {
                sealer
                    .seal(
                        head,
                        Event::ok(RESTORE_ACTION).org(org).detail(detail),
                        Origin::default(),
                    )
                    .map_err(|error| StorageError::from(anyhow::Error::from(error)))
            })
            .await?;
        Ok(event.seq)
    }
}

/// The bucket snapshots are kept in: R2 in the Worker, a map in the tests.
#[allow(async_fn_in_trait)]
pub trait Bucket {
    async fn put(&self, key: &str, body: Vec<u8>) -> anyhow::Result<()>;
    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>>;
    /// Every key under `prefix`, in order.
    async fn list(&self, prefix: &str) -> anyhow::Result<Vec<String>>;
    async fn delete(&self, keys: &[String]) -> anyhow::Result<()>;
}

/// The bucket of a backend without one; every call fails.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoBucket;

impl Bucket for NoBucket {
    async fn put(&self, _: &str, _: Vec<u8>) -> anyhow::Result<()> {
        anyhow::bail!("no snapshot bucket")
    }

    async fn get(&self, _: &str) -> anyhow::Result<Option<Vec<u8>>> {
        anyhow::bail!("no snapshot bucket")
    }

    async fn list(&self, _: &str) -> anyhow::Result<Vec<String>> {
        anyhow::bail!("no snapshot bucket")
    }

    async fn delete(&self, _: &[String]) -> anyhow::Result<()> {
        anyhow::bail!("no snapshot bucket")
    }
}

/// The days of `org`'s snapshots in the bucket, oldest first.
pub async fn snapshot_days<B: Bucket>(bucket: &B, org: Id) -> anyhow::Result<Vec<String>> {
    let prefix = prefix(org);
    Ok(bucket
        .list(&prefix)
        .await?
        .into_iter()
        .filter_map(|key| key.strip_prefix(&prefix).map(str::to_owned))
        .filter(|day| is_day(day))
        .collect())
}

/// Deletes every snapshot of `org`. Answers how many it deleted.
pub async fn delete_snapshots<B: Bucket>(bucket: &B, org: Id) -> anyhow::Result<usize> {
    let keys = bucket.list(&prefix(org)).await?;
    for chunk in keys.chunks(1_000) {
        bucket.delete(chunk).await?;
    }
    Ok(keys.len())
}

/// Writes the object's snapshot of today, sealed under the snapshot key
/// `key`, and deletes its snapshots older than [`RETENTION_DAYS`]. Answers
/// the key written, or `None` while the object holds no organization.
///
/// A second run on the same day replaces that day's snapshot.
pub async fn write_snapshot<C: Connection, B: Bucket>(
    db: &OrganizationDatabase<C>,
    bucket: &B,
    key: &Key,
    now: Millis,
) -> anyhow::Result<Option<String>> {
    let Some(snapshot) = db.take_snapshot(now)? else {
        return Ok(None);
    };
    let today = day(now);
    let written = object_key(snapshot.org, &today);
    bucket.put(&written, seal(key, &snapshot, &today)?).await?;
    let oldest = day(now.saturating_sub(RETENTION_DAYS * DAY));
    let expired: Vec<String> = snapshot_days(bucket, snapshot.org)
        .await?
        .into_iter()
        .filter(|kept| kept.as_str() < oldest.as_str())
        .map(|kept| object_key(snapshot.org, &kept))
        .collect();
    if !expired.is_empty() {
        bucket.delete(&expired).await?;
    }
    Ok(Some(written))
}

/// Restores `org`'s object from its snapshot of `day` and records the
/// restore in the organization's chain.
///
/// The snapshot opens with the snapshot key `key`; the checkpoint key of
/// `keys` signs the checkpoint of the `org.restore` event. Answers what was
/// restored and the event's sequence number.
pub async fn restore_from_bucket<C: Connection, B: Bucket>(
    db: &OrganizationDatabase<C>,
    bucket: &B,
    key: &Key,
    keys: &ServerKeys,
    org: Id,
    day: &str,
    now: Millis,
) -> anyhow::Result<(Restored, u64)> {
    anyhow::ensure!(is_day(day), "not a day: {day:?}");
    let name = object_key(org, day);
    let Some(sealed) = bucket.get(&name).await? else {
        anyhow::bail!("no snapshot {name}");
    };
    let snapshot = open(key, org, day, &sealed)?;
    let restored = db.restore_snapshot(&snapshot)?;
    let seq = db
        .record_restore(
            keys,
            org,
            format!(
                "snapshot {name}, taken {}, {} rows",
                rfc3339(snapshot.taken),
                restored.rows
            ),
            now,
        )
        .await?;
    Ok((restored, seq))
}

/// Checks that a point-in-time recovery to `time` is possible at `now`:
/// not in the future and at most [`POINT_IN_TIME_DAYS`] back.
///
/// # Errors
///
/// Names the bound `time` violates.
pub fn check_point_in_time(time: Millis, now: Millis) -> anyhow::Result<()> {
    anyhow::ensure!(time <= now, "the point in time lies in the future");
    anyhow::ensure!(
        now - time <= POINT_IN_TIME_DAYS * DAY,
        "the point in time lies more than {POINT_IN_TIME_DAYS} days back"
    );
    Ok(())
}

/// Lists a restored organization in the directory, so the front forwards
/// its requests again; a restore into an empty object has no listing yet.
/// Listing a listed organization changes nothing.
pub async fn list_restored<C: AsyncConnection>(
    directory: &DirectoryDatabase<C>,
    restored: &Restored,
) -> anyhow::Result<()> {
    directory
        .put_org(restored.org, &restored.name, restored.created)
        .await?;
    Ok(())
}

/// Whether `text` may be a bookmark of a Durable Object's history: printable
/// ASCII without quotes or backslashes, at most 1024 characters.
#[must_use]
pub fn is_bookmark(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 1_024
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'"' | b'\\' | b'\''))
}

/// The detail of the `org.restore` event of a recovery to a bookmark, such
/// as the undo bookmark of an earlier recovery.
#[must_use]
pub fn bookmark_detail(bookmark: &str, undo: &str) -> String {
    format!("bookmark {bookmark}, undo bookmark {undo}")
}

/// The detail of the `org.restore` event of a point-in-time recovery.
#[must_use]
pub fn point_in_time_detail(time: Millis, bookmark: &str, undo: &str) -> String {
    format!(
        "point in time {}, bookmark {bookmark}, undo bookmark {undo}",
        rfc3339(time)
    )
}

#[cfg(test)]
mod tests;
