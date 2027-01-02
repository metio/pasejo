// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`LogStorage`].

use pasejo_protocol::api::Proposal;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::storage::{LogStorage, NewEpoch, NewOrg, StorageResult};
use sqlx::{AnyConnection, Row};

use crate::db::{self, Db, to_i64};

fn envelope_text(envelope: &Envelope) -> anyhow::Result<String> {
    Ok(serde_json::to_string(envelope)?)
}

impl Db {
    async fn write_org(&self, org: NewOrg<'_>) -> Result<bool, sqlx::Error> {
        let mut transaction = self.begin().await?;
        let inserted =
            sqlx::query(self.sql("INSERT INTO orgs (id, name, created) VALUES ($1, $2, $3)"))
                .bind(org.org.to_string())
                .bind(org.name.to_owned())
                .bind(to_i64(org.created))
                .execute(&mut *transaction)
                .await;
        match inserted {
            Ok(_) => {}
            Err(error) if is_unique_violation(&error) => return Ok(false),
            Err(error) => return Err(error),
        }
        sqlx::query(self.sql(
            "INSERT INTO log_entries (org, seq, envelope, hash, time) VALUES ($1, 0, $2, $3, $4)",
        ))
        .bind(org.org.to_string())
        .bind(
            serde_json::to_string(org.genesis)
                .map_err(|error| sqlx::Error::Encode(error.into()))?,
        )
        .bind(org.genesis.hash().0.to_vec())
        .bind(to_i64(org.time))
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(true)
    }
}

impl Db {
    /// Stores an entry at `seq` through `connection`, unless another entry
    /// holds it: answers whether it stored the entry. In a transaction, a
    /// `false` leaves only the rollback.
    async fn insert_entry(
        &self,
        connection: &mut AnyConnection,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
    ) -> StorageResult<bool> {
        let result = sqlx::query(self.sql(
            "INSERT INTO log_entries (org, seq, envelope, hash, time) VALUES ($1, $2, $3, $4, $5)",
        ))
        .bind(org.to_string())
        .bind(to_i64(seq))
        .bind(envelope_text(envelope)?)
        .bind(envelope.hash().0.to_vec())
        .bind(to_i64(time))
        .execute(connection)
        .await;
        match result {
            Ok(_) => Ok(true),
            Err(error) if is_unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}

impl LogStorage for Db {
    async fn log_last_seq(&self, org: Id) -> StorageResult<Option<u64>> {
        Ok(
            sqlx::query(self.sql("SELECT MAX(seq) AS seq FROM log_entries WHERE org = $1"))
                .bind(org.to_string())
                .fetch_one(self.pool())
                .await?
                .try_get::<Option<i64>, _>("seq")?
                .map(db::to_u64),
        )
    }

    async fn log_after(&self, org: Id, after: Option<u64>) -> StorageResult<Vec<Envelope>> {
        let rows = sqlx::query(
            self.sql("SELECT envelope FROM log_entries WHERE org = $1 AND seq > $2 ORDER BY seq"),
        )
        .bind(org.to_string())
        .bind(after.map_or(-1, to_i64))
        .fetch_all(self.pool())
        .await?;
        let mut envelopes = Vec::with_capacity(rows.len());
        for row in rows {
            let text: String = row.try_get("envelope")?;
            envelopes.push(serde_json::from_str(&text).map_err(anyhow::Error::from)?);
        }
        Ok(envelopes)
    }

    async fn append_log(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
    ) -> StorageResult<bool> {
        let mut connection = self.pool().acquire().await?;
        self.insert_entry(&mut connection, org, seq, envelope, time)
            .await
    }

    async fn append_epoch(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        epoch: NewEpoch<'_>,
    ) -> StorageResult<bool> {
        let mut transaction = self.begin().await?;
        if !self
            .insert_entry(&mut transaction, org, seq, envelope, time)
            .await?
        {
            return Ok(false);
        }
        if let Some(link) = epoch.chain {
            sqlx::query(self.sql(
                "INSERT INTO chain_links (store, epoch, prev_names, prev_data) VALUES ($1, $2, $3, $4)",
            ))
            .bind(epoch.store.to_string())
            .bind(to_i64(link.epoch))
            .bind(link.prev_names.0.clone())
            .bind(link.prev_data.0.clone())
            .execute(&mut *transaction)
            .await?;
        }
        for wrapping in epoch.wrappings {
            self.insert_wrapping(
                &mut transaction,
                epoch.store,
                epoch.epoch,
                epoch.uploader,
                wrapping,
            )
            .await?;
        }
        transaction.commit().await?;
        Ok(true)
    }

    async fn create_org(&self, org: NewOrg<'_>) -> StorageResult<bool> {
        Ok(self.write_org(org).await?)
    }

    async fn proposals(&self, org: Id) -> StorageResult<Vec<Proposal>> {
        let rows = sqlx::query(
            self.sql("SELECT id, envelope, created FROM proposals WHERE org = $1 ORDER BY created"),
        )
        .bind(org.to_string())
        .fetch_all(self.pool())
        .await?;
        let mut proposals = Vec::with_capacity(rows.len());
        for row in &rows {
            let text: String = row.try_get("envelope")?;
            proposals.push(Proposal {
                id: db::id(row, "id")?,
                entry: serde_json::from_str(&text).map_err(anyhow::Error::from)?,
                created: db::uint(row, "created")?,
            });
        }
        Ok(proposals)
    }

    async fn put_proposal(&self, org: Id, proposal: &Proposal) -> StorageResult<()> {
        sqlx::query(
            self.sql("INSERT INTO proposals (id, org, envelope, created) VALUES ($1, $2, $3, $4)"),
        )
        .bind(proposal.id.to_string())
        .bind(org.to_string())
        .bind(envelope_text(&proposal.entry)?)
        .bind(to_i64(proposal.created))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn update_proposal(&self, id: Id, entry: &Envelope) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE proposals SET envelope = $1 WHERE id = $2"))
            .bind(envelope_text(entry)?)
            .bind(id.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn delete_proposal(&self, id: Id) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM proposals WHERE id = $1"))
            .bind(id.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }
}
