// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of one organization object.
//!
//! Every organization has one Durable Object, and its SQLite database
//! holds everything the self-hosted server keys by that organization or by
//! one of its stores. Each trait method runs its statements without
//! yielding, and the methods that check before they write run inside one
//! transaction, so a commit or an append that loses a race answers its
//! conflict exactly as the self-hosted backend's unique keys make it
//! answer.

mod audit;
mod log;
mod members;
pub mod outbox;
mod plans;
mod reviews;
mod scim;
mod webhooks;

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{ChainLink, Wrapping, WrappingUpload};
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::store::SealedObject;
use pasejo_protocol::{Hash, Id, Millis};
use pasejo_server_core::storage::{
    CommitOutcome, CommitPlan, IndexVersion, OrgStorage, StorageError, StorageResult, StoreHead,
    StoreLookup,
};
use pasejo_server_core::stores::HISTORY;

use crate::params;
use crate::schema;
use crate::sql::{Connection, Database, Row};

/// The storage of one organization, over its object's database.
#[derive(Debug, Clone)]
pub struct OrganizationDatabase<C> {
    pub(crate) db: Database<C>,
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Opens the organization's database over `connection`, migrating its
    /// schema first.
    ///
    /// # Errors
    ///
    /// Fails when the schema cannot be applied.
    pub fn open(connection: C) -> anyhow::Result<Self> {
        let db = Database::new(connection);
        schema::apply(&db, schema::ORGANIZATION)?;
        Ok(Self { db })
    }
}

fn wrapping(row: &Row, device: Id) -> anyhow::Result<Wrapping> {
    Ok(Wrapping {
        epoch: row.uint("epoch")?,
        device,
        full: row.flag("full_keys")?,
        ciphertext: Bytes(row.blob("ciphertext")?),
    })
}

fn chain_link(row: &Row, epoch: u64) -> anyhow::Result<ChainLink> {
    Ok(ChainLink {
        epoch,
        prev_names: Bytes(row.blob("prev_names")?),
        prev_data: Bytes(row.blob("prev_data")?),
    })
}

impl<C: Connection> OrganizationDatabase<C> {
    /// The body of [`OrgStorage::commit`], run inside one transaction.
    fn write_commit(&self, plan: CommitPlan<'_>) -> anyhow::Result<CommitOutcome> {
        let CommitPlan {
            store,
            device,
            expected,
            version,
            commit,
            now,
            allowance,
        } = plan;
        let moved = self.db.exists(
            "UPDATE stores SET version = $1, index_hash = $2, lookup = $3 WHERE id = $4 AND version = $5 RETURNING id",
            params![
                version,
                commit.index.hash().0.to_vec(),
                commit.lookup.as_ref().map(|lookup| lookup.0.clone()),
                store,
                expected
            ],
        )?;
        if !moved {
            return Ok(CommitOutcome::VersionMoved);
        }
        if let Some(allowance) = allowance {
            // Only the current day's count matters, so earlier days go.
            self.db.run(
                "DELETE FROM daily_allowances WHERE org = $1 AND day < $2",
                params![allowance.org, allowance.day],
            )?;
            let counted = self.db.exists(
                "INSERT INTO daily_allowances (org, day, used) VALUES ($1, $2, 1) ON CONFLICT (org, day) DO UPDATE SET used = daily_allowances.used + 1 WHERE daily_allowances.used < $3 RETURNING used",
                params![allowance.org, allowance.day, allowance.limit],
            )?;
            if !counted {
                return Ok(CommitOutcome::AllowanceSpent);
            }
        }
        for object in &commit.objects {
            let latest = self
                .db
                .one(
                    "SELECT MAX(version) AS version FROM objects WHERE store = $1 AND id = $2",
                    params![store, object.id],
                )?
                .optional_uint("version")?
                .unwrap_or(0);
            if object.version <= latest {
                return Ok(CommitOutcome::StaleObjectVersion);
            }
            self.db.run(
                "INSERT INTO objects (store, id, version, epoch, ciphertext, created) VALUES ($1, $2, $3, $4, $5, $6)",
                params![
                    store,
                    object.id,
                    object.version,
                    object.epoch,
                    object.ciphertext.0.clone(),
                    now
                ],
            )?;
            self.db.run(
                "DELETE FROM objects WHERE store = $1 AND id = $2 AND version <= $3",
                params![store, object.id, object.version.saturating_sub(HISTORY)],
            )?;
        }
        let inserted = self.db.exists(
            "INSERT INTO index_versions (store, version, envelope, time, author) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING version",
            params![
                store,
                version,
                serde_json::to_string(&commit.index)?,
                now,
                device
            ],
        )?;
        Ok(if inserted {
            CommitOutcome::Written
        } else {
            CommitOutcome::VersionMoved
        })
    }
}

/// An outcome that writes nothing, carried out of a transaction so that
/// the transaction rolls back.
struct Unwritten(CommitOutcome);

enum CommitError {
    Unwritten(Unwritten),
    Storage(StorageError),
}

impl From<StorageError> for CommitError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl<C: Connection> OrgStorage for OrganizationDatabase<C> {
    async fn store_head(&self, org: Id, store: Id) -> StorageResult<Option<StoreHead>> {
        let Some(row) = self.db.optional(
            "SELECT version, index_hash FROM stores WHERE id = $1 AND org = $2",
            params![store, org],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(StoreHead {
            version: row.uint("version")?,
            index_hash: row
                .optional_blob("index_hash")?
                .map(|hash| hash.try_into().map(Hash))
                .transpose()
                .map_err(|_| anyhow::anyhow!("index_hash is not 32 bytes"))?,
        }))
    }

    async fn store_lookup(&self, org: Id, store: Id) -> StorageResult<Option<StoreLookup>> {
        let Some(row) = self.db.optional(
            "SELECT version, lookup FROM stores WHERE id = $1 AND org = $2",
            params![store, org],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(StoreLookup {
            version: row.uint("version")?,
            lookup: row.optional_blob("lookup")?,
        }))
    }

    async fn index(&self, store: Id, version: u64) -> StorageResult<Option<Envelope>> {
        Ok(self
            .db
            .optional(
                "SELECT envelope FROM index_versions WHERE store = $1 AND version = $2",
                params![store, version],
            )?
            .map(|row| row.json("envelope"))
            .transpose()?)
    }

    async fn index_versions(&self, store: Id) -> StorageResult<Vec<IndexVersion>> {
        Ok(self
            .db
            .query(
                "SELECT envelope, time FROM index_versions WHERE store = $1 ORDER BY version",
                params![store],
            )?
            .iter()
            .map(|row| {
                Ok(IndexVersion {
                    envelope: row.json("envelope")?,
                    time: row.uint("time")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn object(&self, store: Id, id: Id, version: u64) -> StorageResult<Option<SealedObject>> {
        Ok(self
            .db
            .optional(
                "SELECT epoch, ciphertext FROM objects WHERE store = $1 AND id = $2 AND version = $3",
                params![store, id, version],
            )?
            .map(|row| {
                Ok::<_, anyhow::Error>(SealedObject {
                    id,
                    version,
                    epoch: row.uint("epoch")?,
                    ciphertext: Bytes(row.blob("ciphertext")?),
                })
            })
            .transpose()?)
    }

    async fn latest_object_version(&self, store: Id, id: Id) -> StorageResult<Option<u64>> {
        Ok(self
            .db
            .one(
                "SELECT MAX(version) AS version FROM objects WHERE store = $1 AND id = $2",
                params![store, id],
            )?
            .optional_uint("version")?)
    }

    async fn latest_objects(&self, store: Id) -> StorageResult<Vec<SealedObject>> {
        Ok(self
            .db
            .query(
                "SELECT o.id, o.version, o.epoch, o.ciphertext FROM objects o WHERE o.store = $1 AND o.version = (SELECT MAX(l.version) FROM objects l WHERE l.store = o.store AND l.id = o.id)",
                params![store],
            )?
            .iter()
            .map(|row| {
                Ok(SealedObject {
                    id: row.id("id")?,
                    version: row.uint("version")?,
                    epoch: row.uint("epoch")?,
                    ciphertext: Bytes(row.blob("ciphertext")?),
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn object_written_after(&self, store: Id, id: Id, time: Millis) -> StorageResult<bool> {
        Ok(self.db.exists(
            "SELECT 1 AS present FROM objects WHERE store = $1 AND id = $2 AND created > $3",
            params![store, id, time],
        )?)
    }

    async fn commit(&self, plan: CommitPlan<'_>) -> StorageResult<CommitOutcome> {
        let written = self.db.transaction(|| {
            match self
                .write_commit(plan)
                .map_err(|error| CommitError::Storage(error.into()))?
            {
                CommitOutcome::Written => Ok(CommitOutcome::Written),
                outcome => Err(CommitError::Unwritten(Unwritten(outcome))),
            }
        });
        match written {
            Ok(outcome) | Err(CommitError::Unwritten(Unwritten(outcome))) => Ok(outcome),
            Err(CommitError::Storage(error)) => Err(error),
        }
    }

    async fn wrappings(&self, store: Id, device: Id) -> StorageResult<Vec<Wrapping>> {
        Ok(self
            .db
            .query(
                "SELECT epoch, full_keys, ciphertext FROM wrappings WHERE store = $1 AND device = $2 ORDER BY epoch",
                params![store, device],
            )?
            .iter()
            .map(|row| wrapping(row, device))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn held_wrapping(
        &self,
        store: Id,
        epoch: u64,
        device: Id,
    ) -> StorageResult<Option<bool>> {
        Ok(self
            .db
            .optional(
                "SELECT full_keys FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
                params![store, epoch, device],
            )?
            .map(|row| row.flag("full_keys"))
            .transpose()?)
    }

    async fn wrapped_devices(&self, store: Id, epoch: u64) -> StorageResult<BTreeMap<Id, bool>> {
        Ok(self
            .db
            .query(
                "SELECT device, full_keys FROM wrappings WHERE store = $1 AND epoch = $2",
                params![store, epoch],
            )?
            .iter()
            .map(|row| Ok((row.id("device")?, row.flag("full_keys")?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_wrappings(
        &self,
        store: Id,
        epoch: u64,
        uploader: Id,
        replace: bool,
        wrappings: &[WrappingUpload],
    ) -> StorageResult<usize> {
        self.db.transaction(|| {
            let mut stored = 0;
            for wrapping in wrappings {
                let exists = self.db.exists(
                    "SELECT 1 AS present FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
                    params![store, epoch, wrapping.device],
                )?;
                if exists {
                    if !replace {
                        continue;
                    }
                    self.db.run(
                        "DELETE FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
                        params![store, epoch, wrapping.device],
                    )?;
                }
                self.db.run(
                    "INSERT INTO wrappings (store, epoch, device, full_keys, ciphertext, uploaded_by) VALUES ($1, $2, $3, $4, $5, $6)",
                    params![
                        store,
                        epoch,
                        wrapping.device,
                        wrapping.full,
                        wrapping.ciphertext.0.clone(),
                        uploader
                    ],
                )?;
                stored += 1;
            }
            Ok(stored)
        })
    }

    async fn all_wrappings(&self, store: Id) -> StorageResult<Vec<Wrapping>> {
        Ok(self
            .db
            .query(
                "SELECT epoch, device, full_keys, ciphertext FROM wrappings WHERE store = $1 ORDER BY epoch, device",
                params![store],
            )?
            .iter()
            .map(|row| wrapping(row, row.id("device")?))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn purge_wrappings(
        &self,
        store: Id,
        wrappings: &[(u64, Id)],
        epochs: &[u64],
    ) -> StorageResult<(u64, u64)> {
        self.db.transaction(|| {
            let mut deleted_wrappings = 0;
            for (epoch, device) in wrappings {
                deleted_wrappings += self
                    .db
                    .query(
                        "DELETE FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3 RETURNING epoch",
                        params![store, *epoch, *device],
                    )?
                    .len() as u64;
            }
            let mut deleted_objects = 0;
            for epoch in epochs {
                deleted_objects += self
                    .db
                    .query(
                        "DELETE FROM objects WHERE store = $1 AND epoch = $2 RETURNING epoch",
                        params![store, *epoch],
                    )?
                    .len() as u64;
            }
            Ok((deleted_wrappings, deleted_objects))
        })
    }

    async fn chain(&self, store: Id) -> StorageResult<Vec<ChainLink>> {
        Ok(self
            .db
            .query(
                "SELECT epoch, prev_names, prev_data FROM chain_links WHERE store = $1 ORDER BY epoch",
                params![store],
            )?
            .iter()
            .map(|row| chain_link(row, row.uint("epoch")?))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn chain_link(&self, store: Id, epoch: u64) -> StorageResult<Option<ChainLink>> {
        Ok(self
            .db
            .optional(
                "SELECT prev_names, prev_data FROM chain_links WHERE store = $1 AND epoch = $2",
                params![store, epoch],
            )?
            .map(|row| chain_link(&row, epoch))
            .transpose()?)
    }

    async fn put_chain_link(&self, store: Id, link: &ChainLink) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO chain_links (store, epoch, prev_names, prev_data) VALUES ($1, $2, $3, $4)",
            params![
                store,
                link.epoch,
                link.prev_names.0.clone(),
                link.prev_data.0.clone()
            ],
        )?)
    }

    async fn objects_read_by(&self, org: Id, user: Id, store: Id) -> StorageResult<BTreeSet<Id>> {
        Ok(self
            .db
            .query(
                "SELECT DISTINCT object FROM audit_events WHERE chain = $1 AND actor_user = $2 AND store = $3 AND action = 'object.read' AND object IS NOT NULL",
                params![org, user, store],
            )?
            .iter()
            .map(|row| row.id("object"))
            .collect::<anyhow::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests;
