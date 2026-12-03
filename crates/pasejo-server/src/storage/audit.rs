// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`AuditStorage`].

use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint};
use pasejo_protocol::encoding::{Bytes, Fixed, b64};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::tree::{TreeHead, TreeLeaf};
use pasejo_protocol::{Hash, Millis};
use pasejo_server_core::audit::sort_leaves;
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::storage::{
    AuditHead, AuditStorage, NewCheckpoint, SealedEvent, StorageError, StorageResult,
};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

type Transaction = sqlx::Transaction<'static, sqlx::Any>;

fn head(row: &AnyRow) -> anyhow::Result<AuditHead> {
    Ok(AuditHead {
        seq: db::uint(row, "seq")?,
        hash: Hash(db::bytes32(row, "hash")?),
        checkpoint_seq: db::uint(row, "checkpoint_seq")?,
    })
}

fn tree_head(row: &AnyRow) -> anyhow::Result<TreeHead> {
    let signature: Vec<u8> = row.try_get("signature")?;
    Ok(TreeHead {
        payload: Bytes(row.try_get("payload")?),
        signature: Fixed(
            signature
                .try_into()
                .map_err(|_| anyhow::anyhow!("malformed tree head signature"))?,
        ),
    })
}

fn tree_leaf(row: &AnyRow) -> anyhow::Result<TreeLeaf> {
    Ok(TreeLeaf {
        chain: row.try_get("chain")?,
        seq: db::uint(row, "seq")?,
        hash: Hash(db::bytes32(row, "hash")?),
    })
}

impl Db {
    async fn insert_checkpoint(
        &self,
        transaction: &mut Transaction,
        chain: &str,
        checkpoint: NewCheckpoint,
    ) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO checkpoints (chain, seq, payload, signature, cosignatures, time, ml_dsa_signature) VALUES ($1, $2, $3, $4, '[]', $5, $6)"))
            .bind(chain.to_owned())
            .bind(to_i64(checkpoint.seq))
            .bind(checkpoint.payload)
            .bind(checkpoint.signature.to_vec())
            .bind(to_i64(checkpoint.time))
            .bind(checkpoint.ml_dsa_signature.as_deref().map(b64))
            .execute(&mut **transaction)
            .await?;
        sqlx::query(self.sql(
            "UPDATE audit_heads SET checkpoint_seq = $1, checkpoint_time = $2 WHERE chain = $3",
        ))
        .bind(to_i64(checkpoint.seq))
        .bind(to_i64(checkpoint.time))
        .bind(chain.to_owned())
        .execute(&mut **transaction)
        .await?;
        Ok(())
    }
}

impl AuditStorage for Db {
    async fn append_audit<F>(&self, chain: &str, seal: F) -> StorageResult<AuditEvent>
    where
        F: FnOnce(AuditHead) -> StorageResult<SealedEvent>,
    {
        let mut transaction = self.begin().await?;
        let row = sqlx::query(if self.is_sqlite() {
            self.sql("SELECT seq, hash, checkpoint_seq FROM audit_heads WHERE chain = $1")
        } else {
            "SELECT seq, hash, checkpoint_seq FROM audit_heads WHERE chain = $1 FOR UPDATE"
        })
        .bind(chain.to_owned())
        .fetch_optional(&mut *transaction)
        .await?;
        let current = row.as_ref().map(head).transpose()?;
        let SealedEvent { event, checkpoint } = seal(current.unwrap_or_default())?;
        sqlx::query(self.sql("INSERT INTO audit_events (chain, seq, event, time, actor_user, store, object, action) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
            .bind(chain.to_owned())
            .bind(to_i64(event.seq))
            .bind(serde_json::to_string(&event).map_err(anyhow::Error::from)?)
            .bind(to_i64(event.time))
            .bind(event.actor_user.map(|user| user.to_string()))
            .bind(event.store.map(|store| store.to_string()))
            .bind(event.object.map(|object| object.to_string()))
            .bind(event.action.clone())
            .execute(&mut *transaction)
            .await?;
        if current.is_some() {
            sqlx::query(self.sql("UPDATE audit_heads SET seq = $1, hash = $2 WHERE chain = $3"))
                .bind(to_i64(event.seq))
                .bind(event.hash.0.to_vec())
                .bind(chain.to_owned())
                .execute(&mut *transaction)
                .await?;
        } else {
            sqlx::query(self.sql("INSERT INTO audit_heads (chain, seq, hash, checkpoint_seq, checkpoint_time) VALUES ($1, $2, $3, 0, $4)"))
                .bind(chain.to_owned())
                .bind(to_i64(event.seq))
                .bind(event.hash.0.to_vec())
                .bind(to_i64(event.time))
                .execute(&mut *transaction)
                .await?;
        }
        if let Some(checkpoint) = checkpoint {
            self.insert_checkpoint(&mut transaction, chain, checkpoint)
                .await?;
        }
        transaction.commit().await?;
        Ok(event)
    }

    async fn chains_due(&self, cutoff: Millis) -> StorageResult<Vec<String>> {
        let rows = sqlx::query(self.sql(
            "SELECT chain FROM audit_heads WHERE seq > checkpoint_seq AND checkpoint_time <= $1",
        ))
        .bind(to_i64(cutoff))
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| row.try_get("chain"))
            .collect::<Result<_, _>>()?)
    }

    async fn checkpoint_head<F>(&self, chain: &str, checkpoint: F) -> StorageResult<bool>
    where
        F: FnOnce(AuditHead) -> StorageResult<Option<NewCheckpoint>>,
    {
        let mut transaction = self.begin().await?;
        let row = sqlx::query(
            self.sql("SELECT seq, hash, checkpoint_seq FROM audit_heads WHERE chain = $1"),
        )
        .bind(chain.to_owned())
        .fetch_one(&mut *transaction)
        .await?;
        let written = match checkpoint(head(&row)?)? {
            Some(checkpoint) => {
                self.insert_checkpoint(&mut transaction, chain, checkpoint)
                    .await?;
                true
            }
            None => false,
        };
        transaction.commit().await?;
        Ok(written)
    }

    async fn audit_chains(&self) -> StorageResult<Vec<String>> {
        let rows = sqlx::query("SELECT chain FROM audit_heads")
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(|row| row.try_get("chain"))
            .collect::<Result<_, _>>()?)
    }

    async fn audit_events(
        &self,
        chain: &str,
        since: u64,
        limit: u64,
    ) -> StorageResult<Vec<AuditEvent>> {
        let rows = sqlx::query(self.sql(
            "SELECT event FROM audit_events WHERE chain = $1 AND seq > $2 ORDER BY seq LIMIT $3",
        ))
        .bind(chain.to_owned())
        .bind(to_i64(since))
        .bind(to_i64(limit))
        .fetch_all(self.pool())
        .await?;
        let mut events = Vec::with_capacity(rows.len());
        for row in &rows {
            let text: String = row.try_get("event")?;
            events.push(serde_json::from_str(&text).map_err(anyhow::Error::from)?);
        }
        Ok(events)
    }

    async fn checkpoints(&self, chain: &str, since: u64) -> StorageResult<Vec<(u64, Checkpoint)>> {
        let rows = sqlx::query(self.sql("SELECT seq, payload, signature, ml_dsa_signature, cosignatures FROM checkpoints WHERE chain = $1 AND seq > $2 ORDER BY seq"))
            .bind(chain.to_owned())
            .bind(to_i64(since))
            .fetch_all(self.pool())
            .await?;
        let mut checkpoints = Vec::with_capacity(rows.len());
        for row in &rows {
            let signature: Vec<u8> = row.try_get("signature")?;
            let cosignatures: String = row.try_get("cosignatures")?;
            checkpoints.push((
                db::uint(row, "seq")?,
                Checkpoint {
                    payload: Bytes(row.try_get("payload")?),
                    server_signature: Fixed(
                        signature
                            .try_into()
                            .map_err(|_| anyhow::anyhow!("malformed checkpoint signature"))?,
                    ),
                    server_ml_dsa: db::optional_b64(row, "ml_dsa_signature")?,
                    cosignatures: serde_json::from_str(&cosignatures)
                        .map_err(anyhow::Error::from)?,
                },
            ));
        }
        Ok(checkpoints)
    }

    async fn uncosigned_checkpoints(&self, chain: &str) -> StorageResult<Vec<u64>> {
        let rows = sqlx::query(
            self.sql("SELECT seq, cosignatures FROM checkpoints WHERE chain = $1 ORDER BY seq"),
        )
        .bind(chain.to_owned())
        .fetch_all(self.pool())
        .await?;
        let mut uncosigned = Vec::new();
        for row in &rows {
            let text: String = row.try_get("cosignatures")?;
            if text.trim() == "[]" {
                uncosigned.push(db::uint(row, "seq")?);
            }
        }
        Ok(uncosigned)
    }

    async fn update_cosignatures<F>(&self, chain: &str, seq: u64, update: F) -> ApiResult<bool>
    where
        F: FnOnce(&[u8], &mut Vec<Signature>) -> ApiResult<()>,
    {
        let mut transaction = self.begin().await.map_err(StorageError::from)?;
        let Some(row) = sqlx::query(
            self.sql("SELECT payload, cosignatures FROM checkpoints WHERE chain = $1 AND seq = $2"),
        )
        .bind(chain.to_owned())
        .bind(to_i64(seq))
        .fetch_optional(&mut *transaction)
        .await
        .map_err(StorageError::from)?
        else {
            return Ok(false);
        };
        let payload: Vec<u8> = row.try_get("payload").map_err(StorageError::from)?;
        let text: String = row.try_get("cosignatures").map_err(StorageError::from)?;
        let mut cosignatures: Vec<Signature> = serde_json::from_str(&text)
            .map_err(|error| StorageError::from(anyhow::Error::from(error)))?;
        update(&payload, &mut cosignatures)?;
        sqlx::query(
            self.sql("UPDATE checkpoints SET cosignatures = $1 WHERE chain = $2 AND seq = $3"),
        )
        .bind(serde_json::to_string(&cosignatures).map_err(|_| ApiError::internal())?)
        .bind(chain.to_owned())
        .bind(to_i64(seq))
        .execute(&mut *transaction)
        .await
        .map_err(StorageError::from)?;
        transaction.commit().await.map_err(StorageError::from)?;
        Ok(true)
    }

    async fn prune_audit(&self, chain: &str, before: Millis) -> StorageResult<u64> {
        let cut = sqlx::query(
            self.sql("SELECT MAX(seq) AS seq FROM checkpoints WHERE chain = $1 AND time < $2"),
        )
        .bind(chain.to_owned())
        .bind(to_i64(before))
        .fetch_one(self.pool())
        .await?
        .try_get::<Option<i64>, _>("seq")?;
        let Some(cut) = cut else { return Ok(0) };
        let mut transaction = self.begin().await?;
        let removed = sqlx::query(
            self.sql("DELETE FROM audit_events WHERE chain = $1 AND seq <= $2 AND time < $3"),
        )
        .bind(chain.to_owned())
        .bind(cut)
        .bind(to_i64(before))
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        sqlx::query(self.sql("DELETE FROM checkpoints WHERE chain = $1 AND seq < $2"))
            .bind(chain.to_owned())
            .bind(cut)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(removed)
    }

    async fn sign_tree<F>(&self, seal: F) -> StorageResult<bool>
    where
        F: FnOnce(Option<TreeHead>, Vec<TreeLeaf>) -> StorageResult<Option<TreeHead>>,
    {
        let mut transaction = self.begin().await?;
        let latest = sqlx::query(
            "SELECT seq, payload, signature FROM audit_trees ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *transaction)
        .await?
        .as_ref()
        .map(tree_head)
        .transpose()?;
        let rows = sqlx::query("SELECT chain, seq, hash FROM audit_heads")
            .fetch_all(&mut *transaction)
            .await?;
        let mut leaves = rows
            .iter()
            .map(tree_leaf)
            .collect::<anyhow::Result<Vec<_>>>()?;
        sort_leaves(&mut leaves);
        let Some(head) = seal(latest, leaves.clone())? else {
            return Ok(false);
        };
        let payload: pasejo_protocol::tree::TreeHeadPayload =
            serde_json::from_slice(&head.payload.0).map_err(anyhow::Error::from)?;
        sqlx::query(self.sql(
            "INSERT INTO audit_trees (seq, payload, signature, time) VALUES ($1, $2, $3, $4)",
        ))
        .bind(to_i64(payload.seq))
        .bind(head.payload.0.clone())
        .bind(head.signature.0.to_vec())
        .bind(to_i64(payload.time))
        .execute(&mut *transaction)
        .await?;
        sqlx::query(self.sql("DELETE FROM audit_tree_leaves WHERE tree < $1"))
            .bind(to_i64(payload.seq.saturating_sub(1)))
            .execute(&mut *transaction)
            .await?;
        for (position, leaf) in leaves.iter().enumerate() {
            sqlx::query(self.sql(
                "INSERT INTO audit_tree_leaves (tree, position, chain, seq, hash) VALUES ($1, $2, $3, $4, $5)",
            ))
            .bind(to_i64(payload.seq))
            .bind(to_i64(position as u64))
            .bind(leaf.chain.clone())
            .bind(to_i64(leaf.seq))
            .bind(leaf.hash.0.to_vec())
            .execute(&mut *transaction)
            .await?;
        }
        transaction.commit().await?;
        Ok(true)
    }

    async fn latest_tree(&self) -> StorageResult<Option<(TreeHead, Vec<TreeLeaf>)>> {
        let Some(head) = sqlx::query(
            "SELECT seq, payload, signature FROM audit_trees ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        let rows = sqlx::query(self.sql(
            "SELECT chain, seq, hash FROM audit_tree_leaves WHERE tree = $1 ORDER BY position",
        ))
        .bind(head.try_get::<i64, _>("seq")?)
        .fetch_all(self.pool())
        .await?;
        let leaves = rows
            .iter()
            .map(tree_leaf)
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Some((tree_head(&head)?, leaves)))
    }

    async fn tree_heads(&self, since: u64, until: u64, limit: u64) -> StorageResult<Vec<TreeHead>> {
        let rows = sqlx::query(self.sql(
            "SELECT payload, signature FROM audit_trees WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3",
        ))
        .bind(to_i64(since))
        .bind(to_i64(until))
        .bind(to_i64(limit))
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(tree_head)
            .collect::<anyhow::Result<Vec<_>>>()?)
    }

    async fn sink_position(&self, sink: &str, chain: &str) -> StorageResult<Option<u64>> {
        Ok(
            sqlx::query(self.sql("SELECT seq FROM sink_positions WHERE sink = $1 AND chain = $2"))
                .bind(sink.to_owned())
                .bind(chain.to_owned())
                .fetch_optional(self.pool())
                .await?
                .map(|row| db::uint(&row, "seq"))
                .transpose()?,
        )
    }

    async fn set_sink_position(&self, sink: &str, chain: &str, seq: u64) -> StorageResult<()> {
        let updated = sqlx::query(
            self.sql("UPDATE sink_positions SET seq = $1 WHERE sink = $2 AND chain = $3"),
        )
        .bind(to_i64(seq))
        .bind(sink.to_owned())
        .bind(chain.to_owned())
        .execute(self.pool())
        .await?
        .rows_affected();
        if updated == 0 {
            sqlx::query(
                self.sql("INSERT INTO sink_positions (sink, chain, seq) VALUES ($1, $2, $3)"),
            )
            .bind(sink.to_owned())
            .bind(chain.to_owned())
            .bind(to_i64(seq))
            .execute(self.pool())
            .await?;
        }
        Ok(())
    }
}
