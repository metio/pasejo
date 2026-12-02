// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of the storage traits, on SQLite or PostgreSQL.

mod accounts;
mod archive;
mod audit;
mod billing;
mod directory;
mod log;
mod members;
mod passkeys;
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
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::storage::{
    CommitOutcome, CommitPlan, IndexVersion, OrgStorage, StorageResult, StoreHead, StoreLookup,
};
use pasejo_server_core::stores::HISTORY;
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn wrapping(row: &AnyRow, device: Id) -> anyhow::Result<Wrapping> {
    Ok(Wrapping {
        epoch: db::uint(row, "epoch")?,
        device,
        full: db::uint(row, "full_keys")? != 0,
        ciphertext: Bytes(row.try_get("ciphertext")?),
    })
}

fn chain_link(row: &AnyRow, epoch: u64) -> anyhow::Result<ChainLink> {
    Ok(ChainLink {
        epoch,
        prev_names: Bytes(row.try_get("prev_names")?),
        prev_data: Bytes(row.try_get("prev_data")?),
    })
}

impl Db {
    /// The body of [`OrgStorage::commit`], whose errors the caller still
    /// classifies.
    ///
    /// The store row is updated first: on SQLite that takes the write lock
    /// before anything is read, and on PostgreSQL it locks the row, so
    /// concurrent commits to one version serialize and all but one find the
    /// version moved.
    async fn write_commit(&self, plan: CommitPlan<'_>) -> Result<CommitOutcome, sqlx::Error> {
        let CommitPlan {
            store,
            device,
            expected,
            version,
            commit,
            now,
            allowance,
        } = plan;
        let mut transaction = self.begin().await?;
        let moved = sqlx::query(self.sql("UPDATE stores SET version = $1, index_hash = $2, lookup = $3 WHERE id = $4 AND version = $5"))
            .bind(to_i64(version))
            .bind(commit.index.hash().0.to_vec())
            .bind(commit.lookup.as_ref().map(|lookup| lookup.0.clone()))
            .bind(store.to_string())
            .bind(to_i64(expected))
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        if moved == 0 {
            return Ok(CommitOutcome::VersionMoved);
        }
        if let Some(allowance) = allowance {
            // Only the current day's count matters, so earlier days go.
            sqlx::query(self.sql("DELETE FROM daily_allowances WHERE org = $1 AND day < $2"))
                .bind(allowance.org.to_string())
                .bind(to_i64(allowance.day))
                .execute(&mut *transaction)
                .await?;
            let counted = sqlx::query(self.sql("INSERT INTO daily_allowances (org, day, used) VALUES ($1, $2, 1) ON CONFLICT (org, day) DO UPDATE SET used = daily_allowances.used + 1 WHERE daily_allowances.used < $3"))
                .bind(allowance.org.to_string())
                .bind(to_i64(allowance.day))
                .bind(to_i64(allowance.limit))
                .execute(&mut *transaction)
                .await?
                .rows_affected();
            if counted == 0 {
                return Ok(CommitOutcome::AllowanceSpent);
            }
        }
        for object in &commit.objects {
            let latest =
                sqlx::query(self.sql(
                    "SELECT MAX(version) AS version FROM objects WHERE store = $1 AND id = $2",
                ))
                .bind(store.to_string())
                .bind(object.id.to_string())
                .fetch_one(&mut *transaction)
                .await?
                .try_get::<Option<i64>, _>("version")?
                .map_or(0, db::to_u64);
            if object.version <= latest {
                return Ok(CommitOutcome::StaleObjectVersion);
            }
            sqlx::query(self.sql("INSERT INTO objects (store, id, version, epoch, ciphertext, created) VALUES ($1, $2, $3, $4, $5, $6)"))
                .bind(store.to_string())
                .bind(object.id.to_string())
                .bind(to_i64(object.version))
                .bind(to_i64(object.epoch))
                .bind(object.ciphertext.0.clone())
                .bind(to_i64(now))
                .execute(&mut *transaction)
                .await?;
            sqlx::query(
                self.sql("DELETE FROM objects WHERE store = $1 AND id = $2 AND version <= $3"),
            )
            .bind(store.to_string())
            .bind(object.id.to_string())
            .bind(to_i64(object.version.saturating_sub(HISTORY)))
            .execute(&mut *transaction)
            .await?;
        }
        sqlx::query(self.sql("INSERT INTO index_versions (store, version, envelope, time, author) VALUES ($1, $2, $3, $4, $5)"))
            .bind(store.to_string())
            .bind(to_i64(version))
            .bind(serde_json::to_string(&commit.index).unwrap_or_default())
            .bind(to_i64(now))
            .bind(device.to_string())
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(CommitOutcome::Written)
    }
}

impl OrgStorage for Db {
    async fn store_head(&self, org: Id, store: Id) -> StorageResult<Option<StoreHead>> {
        let Some(row) = sqlx::query(
            self.sql("SELECT version, index_hash FROM stores WHERE id = $1 AND org = $2"),
        )
        .bind(store.to_string())
        .bind(org.to_string())
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let hash: Option<Vec<u8>> = row.try_get("index_hash")?;
        Ok(Some(StoreHead {
            version: db::uint(&row, "version")?,
            index_hash: hash
                .map(|hash| hash.try_into().map(Hash))
                .transpose()
                .map_err(|_| anyhow::anyhow!("index_hash is not 32 bytes"))?,
        }))
    }

    async fn store_lookup(&self, org: Id, store: Id) -> StorageResult<Option<StoreLookup>> {
        let Some(row) =
            sqlx::query(self.sql("SELECT version, lookup FROM stores WHERE id = $1 AND org = $2"))
                .bind(store.to_string())
                .bind(org.to_string())
                .fetch_optional(self.pool())
                .await?
        else {
            return Ok(None);
        };
        Ok(Some(StoreLookup {
            version: db::uint(&row, "version")?,
            lookup: row.try_get("lookup")?,
        }))
    }

    async fn index(&self, store: Id, version: u64) -> StorageResult<Option<Envelope>> {
        let Some(row) = sqlx::query(
            self.sql("SELECT envelope FROM index_versions WHERE store = $1 AND version = $2"),
        )
        .bind(store.to_string())
        .bind(to_i64(version))
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let text: String = row.try_get("envelope")?;
        Ok(Some(
            serde_json::from_str(&text).map_err(anyhow::Error::from)?,
        ))
    }

    async fn index_versions(&self, store: Id) -> StorageResult<Vec<IndexVersion>> {
        let rows = sqlx::query(
            self.sql("SELECT envelope, time FROM index_versions WHERE store = $1 ORDER BY version"),
        )
        .bind(store.to_string())
        .fetch_all(self.pool())
        .await?;
        let mut versions = Vec::with_capacity(rows.len());
        for row in rows {
            let text: String = row.try_get("envelope")?;
            versions.push(IndexVersion {
                envelope: serde_json::from_str(&text).map_err(anyhow::Error::from)?,
                time: db::uint(&row, "time")?,
            });
        }
        Ok(versions)
    }

    async fn object(&self, store: Id, id: Id, version: u64) -> StorageResult<Option<SealedObject>> {
        let Some(row) = sqlx::query(self.sql(
            "SELECT epoch, ciphertext FROM objects WHERE store = $1 AND id = $2 AND version = $3",
        ))
        .bind(store.to_string())
        .bind(id.to_string())
        .bind(to_i64(version))
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        Ok(Some(SealedObject {
            id,
            version,
            epoch: db::uint(&row, "epoch")?,
            ciphertext: Bytes(row.try_get("ciphertext")?),
        }))
    }

    async fn latest_object_version(&self, store: Id, id: Id) -> StorageResult<Option<u64>> {
        Ok(sqlx::query(
            self.sql("SELECT MAX(version) AS version FROM objects WHERE store = $1 AND id = $2"),
        )
        .bind(store.to_string())
        .bind(id.to_string())
        .fetch_one(self.pool())
        .await?
        .try_get::<Option<i64>, _>("version")?
        .map(db::to_u64))
    }

    async fn latest_objects(&self, store: Id) -> StorageResult<Vec<SealedObject>> {
        let rows = sqlx::query(self.sql(
            "SELECT o.id, o.version, o.epoch, o.ciphertext FROM objects o WHERE o.store = $1 AND o.version = (SELECT MAX(l.version) FROM objects l WHERE l.store = o.store AND l.id = o.id)",
        ))
        .bind(store.to_string())
        .fetch_all(self.pool())
        .await?;
        let mut objects = Vec::with_capacity(rows.len());
        for row in &rows {
            objects.push(SealedObject {
                id: db::id(row, "id")?,
                version: db::uint(row, "version")?,
                epoch: db::uint(row, "epoch")?,
                ciphertext: Bytes(row.try_get("ciphertext")?),
            });
        }
        Ok(objects)
    }

    async fn object_written_after(&self, store: Id, id: Id, time: Millis) -> StorageResult<bool> {
        Ok(sqlx::query(
            self.sql(
                "SELECT 1 AS present FROM objects WHERE store = $1 AND id = $2 AND created > $3",
            ),
        )
        .bind(store.to_string())
        .bind(id.to_string())
        .bind(to_i64(time))
        .fetch_optional(self.pool())
        .await?
        .is_some())
    }

    async fn commit(&self, plan: CommitPlan<'_>) -> StorageResult<CommitOutcome> {
        match self.write_commit(plan).await {
            // Another commit inserted the same object or index version
            // first.
            Err(error) if is_unique_violation(&error) => Ok(CommitOutcome::VersionMoved),
            result => Ok(result?),
        }
    }

    async fn wrappings(&self, store: Id, device: Id) -> StorageResult<Vec<Wrapping>> {
        let rows = sqlx::query(self.sql("SELECT epoch, full_keys, ciphertext FROM wrappings WHERE store = $1 AND device = $2 ORDER BY epoch"))
            .bind(store.to_string())
            .bind(device.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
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
        Ok(sqlx::query(self.sql(
            "SELECT full_keys FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
        ))
        .bind(store.to_string())
        .bind(to_i64(epoch))
        .bind(device.to_string())
        .fetch_optional(self.pool())
        .await?
        .map(|row| db::uint(&row, "full_keys"))
        .transpose()?
        .map(|full| full != 0))
    }

    async fn wrapped_devices(&self, store: Id, epoch: u64) -> StorageResult<BTreeMap<Id, bool>> {
        let rows = sqlx::query(
            self.sql("SELECT device, full_keys FROM wrappings WHERE store = $1 AND epoch = $2"),
        )
        .bind(store.to_string())
        .bind(to_i64(epoch))
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| Ok((db::id(row, "device")?, db::uint(row, "full_keys")? != 0)))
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
        let mut transaction = self.begin().await?;
        let mut stored = 0;
        for wrapping in wrappings {
            let exists = sqlx::query(self.sql(
                "SELECT 1 AS present FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
            ))
            .bind(store.to_string())
            .bind(to_i64(epoch))
            .bind(wrapping.device.to_string())
            .fetch_optional(&mut *transaction)
            .await?
            .is_some();
            if exists {
                if !replace {
                    continue;
                }
                sqlx::query(
                    self.sql(
                        "DELETE FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3",
                    ),
                )
                .bind(store.to_string())
                .bind(to_i64(epoch))
                .bind(wrapping.device.to_string())
                .execute(&mut *transaction)
                .await?;
            }
            sqlx::query(self.sql("INSERT INTO wrappings (store, epoch, device, full_keys, ciphertext, uploaded_by) VALUES ($1, $2, $3, $4, $5, $6)"))
                .bind(store.to_string())
                .bind(to_i64(epoch))
                .bind(wrapping.device.to_string())
                .bind(i64::from(wrapping.full))
                .bind(wrapping.ciphertext.0.clone())
                .bind(uploader.to_string())
                .execute(&mut *transaction)
                .await?;
            stored += 1;
        }
        transaction.commit().await?;
        Ok(stored)
    }

    async fn all_wrappings(&self, store: Id) -> StorageResult<Vec<Wrapping>> {
        let rows = sqlx::query(self.sql("SELECT epoch, device, full_keys, ciphertext FROM wrappings WHERE store = $1 ORDER BY epoch, device"))
            .bind(store.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(|row| wrapping(row, db::id(row, "device")?))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn purge_wrappings(
        &self,
        store: Id,
        wrappings: &[(u64, Id)],
        epochs: &[u64],
    ) -> StorageResult<(u64, u64)> {
        let mut transaction = self.begin().await?;
        let mut deleted_wrappings = 0;
        for (epoch, device) in wrappings {
            deleted_wrappings += sqlx::query(
                self.sql("DELETE FROM wrappings WHERE store = $1 AND epoch = $2 AND device = $3"),
            )
            .bind(store.to_string())
            .bind(to_i64(*epoch))
            .bind(device.to_string())
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        }
        let mut deleted_objects = 0;
        for epoch in epochs {
            deleted_objects +=
                sqlx::query(self.sql("DELETE FROM objects WHERE store = $1 AND epoch = $2"))
                    .bind(store.to_string())
                    .bind(to_i64(*epoch))
                    .execute(&mut *transaction)
                    .await?
                    .rows_affected();
        }
        transaction.commit().await?;
        Ok((deleted_wrappings, deleted_objects))
    }

    async fn chain(&self, store: Id) -> StorageResult<Vec<ChainLink>> {
        let rows = sqlx::query(self.sql(
            "SELECT epoch, prev_names, prev_data FROM chain_links WHERE store = $1 ORDER BY epoch",
        ))
        .bind(store.to_string())
        .fetch_all(self.pool())
        .await?;
        let mut chain = Vec::with_capacity(rows.len());
        for row in &rows {
            chain.push(chain_link(row, db::uint(row, "epoch")?)?);
        }
        Ok(chain)
    }

    async fn chain_link(&self, store: Id, epoch: u64) -> StorageResult<Option<ChainLink>> {
        Ok(sqlx::query(
            self.sql(
                "SELECT prev_names, prev_data FROM chain_links WHERE store = $1 AND epoch = $2",
            ),
        )
        .bind(store.to_string())
        .bind(to_i64(epoch))
        .fetch_optional(self.pool())
        .await?
        .map(|row| chain_link(&row, epoch))
        .transpose()?)
    }

    async fn put_chain_link(&self, store: Id, link: &ChainLink) -> StorageResult<()> {
        sqlx::query(self.sql(
            "INSERT INTO chain_links (store, epoch, prev_names, prev_data) VALUES ($1, $2, $3, $4)",
        ))
        .bind(store.to_string())
        .bind(to_i64(link.epoch))
        .bind(link.prev_names.0.clone())
        .bind(link.prev_data.0.clone())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn objects_read_by(&self, org: Id, user: Id, store: Id) -> StorageResult<BTreeSet<Id>> {
        let rows = sqlx::query(self.sql("SELECT DISTINCT object FROM audit_events WHERE chain = $1 AND actor_user = $2 AND store = $3 AND action = 'object.read' AND object IS NOT NULL"))
            .bind(org.to_string())
            .bind(user.to_string())
            .bind(store.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(|row| db::id(row, "object"))
            .collect::<anyhow::Result<_>>()?)
    }
}
