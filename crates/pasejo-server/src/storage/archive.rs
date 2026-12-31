// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`ArchiveStorage`].

use pasejo_protocol::Id;
use pasejo_protocol::api::Wrapping;
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::log::Entry;
use pasejo_protocol::store::SealedObject;
use pasejo_server_core::audit;
use pasejo_server_core::export::{OrgArchive, StoreArchive};
use pasejo_server_core::storage::{
    ArchiveStorage, ImportOutcome, ImportPlan, StorageResult, StoredObject, StoredWrapping,
    UserRecord,
};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

type Transaction = sqlx::Transaction<'static, sqlx::Any>;

fn user_record(row: &AnyRow) -> anyhow::Result<UserRecord> {
    Ok(UserRecord {
        id: db::id(row, "id")?,
        issuer: row.try_get("issuer")?,
        subject: row.try_get("subject")?,
        email: row.try_get("email")?,
        name: row.try_get("name")?,
        machine: db::uint(row, "machine")? != 0,
        active: db::uint(row, "active")? != 0,
        created: db::uint(row, "created")?,
    })
}

fn json(value: &impl serde::Serialize) -> anyhow::Result<String> {
    Ok(serde_json::to_string(value)?)
}

impl Db {
    async fn exists(
        &self,
        transaction: &mut Transaction,
        statement: &'static str,
        key: String,
    ) -> StorageResult<bool> {
        Ok(sqlx::query(self.sql(statement))
            .bind(key)
            .fetch_optional(&mut **transaction)
            .await?
            .is_some())
    }

    /// Inserts the archive's users that do not exist yet; answers the first
    /// one whose identifier or identity is taken by another identity.
    async fn import_users(
        &self,
        transaction: &mut Transaction,
        users: &[UserRecord],
    ) -> StorageResult<Option<Id>> {
        for user in users {
            let by_id = sqlx::query(self.sql("SELECT issuer, subject FROM users WHERE id = $1"))
                .bind(user.id.to_string())
                .fetch_optional(&mut **transaction)
                .await?;
            if let Some(row) = by_id {
                let issuer: String = row.try_get("issuer")?;
                let subject: String = row.try_get("subject")?;
                if issuer != user.issuer || subject != user.subject {
                    return Ok(Some(user.id));
                }
                continue;
            }
            let by_identity =
                sqlx::query(self.sql("SELECT id FROM users WHERE issuer = $1 AND subject = $2"))
                    .bind(user.issuer.clone())
                    .bind(user.subject.clone())
                    .fetch_optional(&mut **transaction)
                    .await?;
            if by_identity.is_some() {
                return Ok(Some(user.id));
            }
            sqlx::query(self.sql("INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
                .bind(user.id.to_string())
                .bind(user.issuer.clone())
                .bind(user.subject.clone())
                .bind(user.email.clone())
                .bind(user.name.clone())
                .bind(i64::from(user.machine))
                .bind(i64::from(user.active))
                .bind(to_i64(user.created))
                .execute(&mut **transaction)
                .await?;
        }
        Ok(None)
    }

    async fn write_import(&self, plan: ImportPlan<'_>) -> StorageResult<ImportOutcome> {
        let archive = plan.archive;
        let org = archive.org;
        let chain = audit::chain(Some(org));
        let mut transaction = self.begin().await?;
        if self
            .exists(
                &mut transaction,
                "SELECT 1 AS present FROM orgs WHERE id = $1",
                org.to_string(),
            )
            .await?
            || self
                .exists(
                    &mut transaction,
                    "SELECT 1 AS present FROM audit_heads WHERE chain = $1",
                    chain.clone(),
                )
                .await?
        {
            return Ok(ImportOutcome::OrgExists);
        }
        for store in &archive.stores {
            if self
                .exists(
                    &mut transaction,
                    "SELECT 1 AS present FROM stores WHERE id = $1",
                    store.id.to_string(),
                )
                .await?
            {
                return Ok(ImportOutcome::StoreExists(store.id));
            }
        }
        if let Some(user) = self.import_users(&mut transaction, &archive.users).await? {
            return Ok(ImportOutcome::UserConflict(user));
        }
        let created = archive
            .log
            .first()
            .and_then(|genesis| genesis.open::<Entry>().ok())
            .map_or(archive.exported, |entry| entry.time);
        sqlx::query(self.sql("INSERT INTO orgs (id, name, created) VALUES ($1, $2, $3)"))
            .bind(org.to_string())
            .bind(archive.name.clone())
            .bind(to_i64(created))
            .execute(&mut *transaction)
            .await?;
        for (seq, envelope) in archive.log.iter().enumerate() {
            let time = envelope.open::<Entry>().map_or(created, |entry| entry.time);
            sqlx::query(self.sql(
                "INSERT INTO log_entries (org, seq, envelope, hash, time) VALUES ($1, $2, $3, $4, $5)",
            ))
            .bind(org.to_string())
            .bind(to_i64(seq as u64))
            .bind(json(envelope)?)
            .bind(envelope.hash().0.to_vec())
            .bind(to_i64(time))
            .execute(&mut *transaction)
            .await?;
        }
        for store in &archive.stores {
            self.import_store(&mut transaction, org, store).await?;
        }
        self.import_audit(&mut transaction, &chain, plan).await?;
        self.import_org_records(&mut transaction, archive).await?;
        if let Some(record) = plan.record {
            super::plans::write_plan(self, &mut transaction, org, record).await?;
        }
        transaction.commit().await?;
        Ok(ImportOutcome::Imported)
    }

    /// Writes the archive's reviews and SCIM users and groups.
    async fn import_org_records(
        &self,
        transaction: &mut Transaction,
        archive: &OrgArchive,
    ) -> StorageResult<()> {
        let org = archive.org;
        for review in &archive.reviews {
            sqlx::query(self.sql("INSERT INTO reviews (id, org, store, reviewers, due, created, created_by, items) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
                .bind(review.id.to_string())
                .bind(org.to_string())
                .bind(review.store.to_string())
                .bind(json(&review.reviewers)?)
                .bind(to_i64(review.due))
                .bind(to_i64(review.created))
                .bind(review.created_by.to_string())
                .bind(json(&review.items)?)
                .execute(&mut **transaction)
                .await?;
        }
        for user in &archive.scim_users {
            sqlx::query(self.sql("INSERT INTO scim_users (org, user_id, external_id, user_name, active, deleted, resource, created, modified) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"))
                .bind(org.to_string())
                .bind(user.user.to_string())
                .bind(user.external_id.clone())
                .bind(user.user_name.clone())
                .bind(i64::from(user.active))
                .bind(i64::from(user.deleted))
                .bind(user.resource.to_string())
                .bind(to_i64(user.created))
                .bind(to_i64(user.modified))
                .execute(&mut **transaction)
                .await?;
        }
        for group in &archive.scim_groups {
            sqlx::query(self.sql("INSERT INTO scim_groups (org, id, display_name, external_id, members, deleted, created, modified) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
                .bind(org.to_string())
                .bind(group.id.to_string())
                .bind(group.display_name.clone())
                .bind(group.external_id.clone())
                .bind(json(&group.members)?)
                .bind(i64::from(group.deleted))
                .bind(to_i64(group.created))
                .bind(to_i64(group.modified))
                .execute(&mut **transaction)
                .await?;
        }
        Ok(())
    }

    async fn import_store(
        &self,
        transaction: &mut Transaction,
        org: Id,
        store: &StoreArchive,
    ) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO stores (id, org, version, index_hash, lookup, created) VALUES ($1, $2, $3, $4, $5, $6)"))
            .bind(store.id.to_string())
            .bind(org.to_string())
            .bind(to_i64(store.version))
            .bind(store.index_hash.map(|hash| hash.0.to_vec()))
            .bind(store.lookup.as_ref().map(|lookup| lookup.0.clone()))
            .bind(to_i64(store.created))
            .execute(&mut **transaction)
            .await?;
        for (offset, version) in store.index_versions.iter().enumerate() {
            let author = version
                .envelope
                .signers()
                .next()
                .map_or_else(String::new, |device| device.to_string());
            sqlx::query(self.sql("INSERT INTO index_versions (store, version, envelope, time, author) VALUES ($1, $2, $3, $4, $5)"))
                .bind(store.id.to_string())
                .bind(to_i64(offset as u64 + 1))
                .bind(json(&version.envelope)?)
                .bind(to_i64(version.time))
                .bind(author)
                .execute(&mut **transaction)
                .await?;
        }
        for stored in &store.objects {
            let object = &stored.object;
            sqlx::query(self.sql("INSERT INTO objects (store, id, version, epoch, ciphertext, created) VALUES ($1, $2, $3, $4, $5, $6)"))
                .bind(store.id.to_string())
                .bind(object.id.to_string())
                .bind(to_i64(object.version))
                .bind(to_i64(object.epoch))
                .bind(object.ciphertext.0.clone())
                .bind(to_i64(stored.created))
                .execute(&mut **transaction)
                .await?;
        }
        for stored in &store.wrappings {
            let wrapping = &stored.wrapping;
            sqlx::query(self.sql("INSERT INTO wrappings (store, epoch, device, full_keys, ciphertext, uploaded_by) VALUES ($1, $2, $3, $4, $5, $6)"))
                .bind(store.id.to_string())
                .bind(to_i64(wrapping.epoch))
                .bind(wrapping.device.to_string())
                .bind(i64::from(wrapping.full))
                .bind(wrapping.ciphertext.0.clone())
                .bind(stored.uploaded_by.to_string())
                .execute(&mut **transaction)
                .await?;
        }
        for link in &store.chain {
            sqlx::query(self.sql("INSERT INTO chain_links (store, epoch, prev_names, prev_data) VALUES ($1, $2, $3, $4)"))
                .bind(store.id.to_string())
                .bind(to_i64(link.epoch))
                .bind(link.prev_names.0.clone())
                .bind(link.prev_data.0.clone())
                .execute(&mut **transaction)
                .await?;
        }
        Ok(())
    }

    async fn import_audit(
        &self,
        transaction: &mut Transaction,
        chain: &str,
        plan: ImportPlan<'_>,
    ) -> StorageResult<()> {
        for event in &plan.archive.audit {
            sqlx::query(self.sql("INSERT INTO audit_events (chain, seq, event, time, actor_user, store, object, action) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
                .bind(chain.to_owned())
                .bind(to_i64(event.seq))
                .bind(json(event)?)
                .bind(to_i64(event.time))
                .bind(event.actor_user.map(|user| user.to_string()))
                .bind(event.store.map(|store| store.to_string()))
                .bind(event.object.map(|object| object.to_string()))
                .bind(event.action.clone())
                .execute(&mut **transaction)
                .await?;
        }
        for checkpoint in plan.checkpoints {
            sqlx::query(self.sql("INSERT INTO checkpoints (chain, seq, payload, signature, cosignatures, time) VALUES ($1, $2, $3, $4, $5, $6)"))
                .bind(chain.to_owned())
                .bind(to_i64(checkpoint.seq))
                .bind(checkpoint.payload.clone())
                .bind(checkpoint.signature.clone())
                .bind(json(&checkpoint.cosignatures)?)
                .bind(to_i64(checkpoint.time))
                .execute(&mut **transaction)
                .await?;
        }
        let Some(last) = plan.archive.audit.last() else {
            return Ok(());
        };
        let (checkpoint_seq, checkpoint_time) = plan
            .checkpoints
            .last()
            .map_or((0, last.time), |checkpoint| {
                (checkpoint.seq, checkpoint.time)
            });
        sqlx::query(self.sql("INSERT INTO audit_heads (chain, seq, hash, checkpoint_seq, checkpoint_time) VALUES ($1, $2, $3, $4, $5)"))
            .bind(chain.to_owned())
            .bind(to_i64(last.seq))
            .bind(last.hash.0.to_vec())
            .bind(to_i64(checkpoint_seq))
            .bind(to_i64(checkpoint_time))
            .execute(&mut **transaction)
            .await?;
        Ok(())
    }
}

impl ArchiveStorage for Db {
    async fn object_versions(&self, store: Id) -> StorageResult<Vec<StoredObject>> {
        let rows = sqlx::query(self.sql("SELECT id, version, epoch, ciphertext, created FROM objects WHERE store = $1 ORDER BY id, version"))
            .bind(store.to_string())
            .fetch_all(self.pool())
            .await?;
        let mut objects = Vec::with_capacity(rows.len());
        for row in &rows {
            objects.push(StoredObject {
                object: SealedObject {
                    id: db::id(row, "id")?,
                    version: db::uint(row, "version")?,
                    epoch: db::uint(row, "epoch")?,
                    ciphertext: Bytes(row.try_get("ciphertext")?),
                },
                created: db::uint(row, "created")?,
            });
        }
        Ok(objects)
    }

    async fn store_wrappings(&self, store: Id) -> StorageResult<Vec<StoredWrapping>> {
        let rows = sqlx::query(self.sql("SELECT epoch, device, full_keys, ciphertext, uploaded_by FROM wrappings WHERE store = $1 ORDER BY epoch, device"))
            .bind(store.to_string())
            .fetch_all(self.pool())
            .await?;
        let mut wrappings = Vec::with_capacity(rows.len());
        for row in &rows {
            wrappings.push(StoredWrapping {
                wrapping: Wrapping {
                    epoch: db::uint(row, "epoch")?,
                    device: db::id(row, "device")?,
                    full: db::uint(row, "full_keys")? != 0,
                    ciphertext: Bytes(row.try_get("ciphertext")?),
                },
                uploaded_by: db::id(row, "uploaded_by")?,
            });
        }
        Ok(wrappings)
    }

    async fn user_records(&self, users: &[Id]) -> StorageResult<Vec<UserRecord>> {
        let mut records = Vec::with_capacity(users.len());
        for user in users {
            let row = sqlx::query(self.sql("SELECT id, issuer, subject, email, name, machine, active, created FROM users WHERE id = $1"))
                .bind(user.to_string())
                .fetch_optional(self.pool())
                .await?;
            if let Some(row) = row {
                records.push(user_record(&row)?);
            }
        }
        Ok(records)
    }

    async fn import_org(&self, plan: ImportPlan<'_>) -> StorageResult<ImportOutcome> {
        self.write_import(plan).await
    }
}
