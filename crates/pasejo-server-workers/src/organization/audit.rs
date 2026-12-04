// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`AuditStorage`] of an organization object: the organization's audit
//! chain, its checkpoints, the tree heads signed over its chains and the
//! positions of the sinks that export it.

use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint};
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::tree::{TreeHead, TreeHeadPayload, TreeLeaf};
use pasejo_protocol::{Hash, Millis};
use pasejo_server_core::audit::sort_leaves;
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::storage::{
    AuditHead, AuditStorage, NewCheckpoint, SealedEvent, StorageError, StorageResult,
};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::{Connection, Row};

fn head(row: &Row) -> anyhow::Result<AuditHead> {
    Ok(AuditHead {
        seq: row.uint("seq")?,
        hash: Hash(row.bytes32("hash")?),
        checkpoint_seq: row.uint("checkpoint_seq")?,
    })
}

fn tree_head(row: &Row) -> anyhow::Result<TreeHead> {
    Ok(TreeHead {
        payload: Bytes(row.blob("payload")?),
        signature: Fixed(
            row.blob("signature")?
                .try_into()
                .map_err(|_| anyhow::anyhow!("malformed tree head signature"))?,
        ),
    })
}

fn tree_leaf(row: &Row) -> anyhow::Result<TreeLeaf> {
    Ok(TreeLeaf {
        chain: row.text("chain")?,
        seq: row.uint("seq")?,
        hash: Hash(row.bytes32("hash")?),
    })
}

impl<C: Connection> OrganizationDatabase<C> {
    fn latest_tree_head(&self) -> anyhow::Result<Option<(u64, TreeHead)>> {
        self.db
            .optional(
                "SELECT seq, payload, signature FROM audit_trees ORDER BY seq DESC LIMIT 1",
                &[],
            )?
            .map(|row| Ok((row.uint("seq")?, tree_head(&row)?)))
            .transpose()
    }

    fn audit_head(&self, chain: &str) -> anyhow::Result<Option<AuditHead>> {
        self.db
            .optional(
                "SELECT seq, hash, checkpoint_seq FROM audit_heads WHERE chain = $1",
                params![chain],
            )?
            .map(|row| head(&row))
            .transpose()
    }

    fn insert_checkpoint(&self, chain: &str, checkpoint: NewCheckpoint) -> anyhow::Result<()> {
        self.db.run(
            "INSERT INTO checkpoints (chain, seq, payload, signature, cosignatures, time, ml_dsa_signature) VALUES ($1, $2, $3, $4, '[]', $5, $6)",
            params![
                chain,
                checkpoint.seq,
                checkpoint.payload,
                checkpoint.signature.to_vec(),
                checkpoint.time,
                checkpoint.ml_dsa_signature
            ],
        )?;
        self.db.run(
            "UPDATE audit_heads SET checkpoint_seq = $1, checkpoint_time = $2 WHERE chain = $3",
            params![checkpoint.seq, checkpoint.time, chain],
        )
    }
}

impl<C: Connection> AuditStorage for OrganizationDatabase<C> {
    async fn append_audit<F>(&self, chain: &str, seal: F) -> StorageResult<AuditEvent>
    where
        F: FnOnce(AuditHead) -> StorageResult<SealedEvent>,
    {
        self.db.transaction(|| {
            let current = self.audit_head(chain)?;
            let SealedEvent { event, checkpoint } = seal(current.unwrap_or_default())?;
            self.db.run(
                "INSERT INTO audit_events (chain, seq, event, time, actor_user, store, object, action) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
                params![
                    chain,
                    event.seq,
                    serde_json::to_string(&event).map_err(anyhow::Error::from)?,
                    event.time,
                    event.actor_user,
                    event.store,
                    event.object,
                    event.action.as_str()
                ],
            )?;
            if current.is_some() {
                self.db.run(
                    "UPDATE audit_heads SET seq = $1, hash = $2 WHERE chain = $3",
                    params![event.seq, event.hash.0.to_vec(), chain],
                )?;
            } else {
                self.db.run(
                    "INSERT INTO audit_heads (chain, seq, hash, checkpoint_seq, checkpoint_time) VALUES ($1, $2, $3, 0, $4)",
                    params![chain, event.seq, event.hash.0.to_vec(), event.time],
                )?;
            }
            if let Some(checkpoint) = checkpoint {
                self.insert_checkpoint(chain, checkpoint)?;
            }
            Ok(event)
        })
    }

    async fn chains_due(&self, cutoff: Millis) -> StorageResult<Vec<String>> {
        Ok(self
            .db
            .query(
                "SELECT chain FROM audit_heads WHERE seq > checkpoint_seq AND checkpoint_time <= $1",
                params![cutoff],
            )?
            .iter()
            .map(|row| row.text("chain"))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn checkpoint_head<F>(&self, chain: &str, checkpoint: F) -> StorageResult<bool>
    where
        F: FnOnce(AuditHead) -> StorageResult<Option<NewCheckpoint>>,
    {
        self.db.transaction(|| {
            let current = self
                .audit_head(chain)?
                .ok_or_else(|| anyhow::anyhow!("no audit head for {chain}"))?;
            match checkpoint(current)? {
                Some(checkpoint) => {
                    self.insert_checkpoint(chain, checkpoint)?;
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }

    async fn audit_chains(&self) -> StorageResult<Vec<String>> {
        Ok(self
            .db
            .query("SELECT chain FROM audit_heads", &[])?
            .iter()
            .map(|row| row.text("chain"))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn audit_events(
        &self,
        chain: &str,
        since: u64,
        limit: u64,
    ) -> StorageResult<Vec<AuditEvent>> {
        Ok(self
            .db
            .query(
                "SELECT event FROM audit_events WHERE chain = $1 AND seq > $2 ORDER BY seq LIMIT $3",
                params![chain, since, limit],
            )?
            .iter()
            .map(|row| row.json("event"))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn checkpoints(&self, chain: &str, since: u64) -> StorageResult<Vec<(u64, Checkpoint)>> {
        Ok(self
            .db
            .query(
                "SELECT seq, payload, signature, ml_dsa_signature, cosignatures FROM checkpoints WHERE chain = $1 AND seq > $2 ORDER BY seq",
                params![chain, since],
            )?
            .iter()
            .map(|row| {
                Ok((
                    row.uint("seq")?,
                    Checkpoint {
                        payload: Bytes(row.blob("payload")?),
                        server_signature: Fixed(
                            row.blob("signature")?
                                .try_into()
                                .map_err(|_| anyhow::anyhow!("malformed checkpoint signature"))?,
                        ),
                        server_ml_dsa: row.optional_blob("ml_dsa_signature")?.map(Bytes),
                        cosignatures: row.json("cosignatures")?,
                    },
                ))
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn uncosigned_checkpoints(&self, chain: &str) -> StorageResult<Vec<u64>> {
        let mut uncosigned = Vec::new();
        for row in self.db.query(
            "SELECT seq, cosignatures FROM checkpoints WHERE chain = $1 ORDER BY seq",
            params![chain],
        )? {
            if row.text("cosignatures")?.trim() == "[]" {
                uncosigned.push(row.uint("seq")?);
            }
        }
        Ok(uncosigned)
    }

    async fn update_cosignatures<F>(&self, chain: &str, seq: u64, update: F) -> ApiResult<bool>
    where
        F: FnOnce(&[u8], &mut Vec<Signature>) -> ApiResult<()>,
    {
        let storage = |error: anyhow::Error| ApiError::from(StorageError::from(error));
        self.db.transaction(|| {
            let Some(row) = self
                .db
                .optional(
                    "SELECT payload, cosignatures FROM checkpoints WHERE chain = $1 AND seq = $2",
                    params![chain, seq],
                )
                .map_err(storage)?
            else {
                return Ok(false);
            };
            let payload = row.blob("payload").map_err(storage)?;
            let mut cosignatures: Vec<Signature> = row.json("cosignatures").map_err(storage)?;
            update(&payload, &mut cosignatures)?;
            self.db
                .run(
                    "UPDATE checkpoints SET cosignatures = $1 WHERE chain = $2 AND seq = $3",
                    params![
                        serde_json::to_string(&cosignatures).map_err(|_| ApiError::internal())?,
                        chain,
                        seq
                    ],
                )
                .map_err(storage)?;
            Ok(true)
        })
    }

    async fn prune_audit(&self, chain: &str, before: Millis) -> StorageResult<u64> {
        self.db.transaction(|| {
            let Some(cut) = self
                .db
                .one(
                    "SELECT MAX(seq) AS seq FROM checkpoints WHERE chain = $1 AND time < $2",
                    params![chain, before],
                )?
                .optional_uint("seq")?
            else {
                return Ok(0);
            };
            let removed = self.db.query(
                "DELETE FROM audit_events WHERE chain = $1 AND seq <= $2 AND time < $3 RETURNING seq",
                params![chain, cut, before],
            )?;
            self.db.run(
                "DELETE FROM checkpoints WHERE chain = $1 AND seq < $2",
                params![chain, cut],
            )?;
            Ok(u64::try_from(removed.len()).unwrap_or(u64::MAX))
        })
    }

    async fn sign_tree<F>(&self, seal: F) -> StorageResult<bool>
    where
        F: FnOnce(Option<TreeHead>, Vec<TreeLeaf>) -> StorageResult<Option<TreeHead>>,
    {
        self.db.transaction(|| {
            let latest = self.latest_tree_head()?.map(|(_, head)| head);
            let mut leaves = self
                .db
                .query("SELECT chain, seq, hash FROM audit_heads", &[])?
                .iter()
                .map(tree_leaf)
                .collect::<anyhow::Result<Vec<_>>>()?;
            sort_leaves(&mut leaves);
            let Some(head) = seal(latest, leaves.clone())? else {
                return Ok(false);
            };
            let payload: TreeHeadPayload =
                serde_json::from_slice(&head.payload.0).map_err(anyhow::Error::from)?;
            self.db.run(
                "INSERT INTO audit_trees (seq, payload, signature, time) VALUES ($1, $2, $3, $4)",
                params![
                    payload.seq,
                    head.payload.0.clone(),
                    head.signature.0.to_vec(),
                    payload.time
                ],
            )?;
            self.db.run(
                "DELETE FROM audit_tree_leaves WHERE tree < $1",
                params![payload.seq.saturating_sub(1)],
            )?;
            for (position, leaf) in leaves.iter().enumerate() {
                self.db.run(
                    "INSERT INTO audit_tree_leaves (tree, position, chain, seq, hash) VALUES ($1, $2, $3, $4, $5)",
                    params![
                        payload.seq,
                        position as u64,
                        leaf.chain.as_str(),
                        leaf.seq,
                        leaf.hash.0.to_vec()
                    ],
                )?;
            }
            Ok(true)
        })
    }

    async fn latest_tree(&self) -> StorageResult<Option<(TreeHead, Vec<TreeLeaf>)>> {
        let Some((seq, head)) = self.latest_tree_head()? else {
            return Ok(None);
        };
        let leaves = self
            .db
            .query(
                "SELECT chain, seq, hash FROM audit_tree_leaves WHERE tree = $1 ORDER BY position",
                params![seq],
            )?
            .iter()
            .map(tree_leaf)
            .collect::<anyhow::Result<Vec<_>>>()?;
        Ok(Some((head, leaves)))
    }

    async fn tree_heads(&self, since: u64, until: u64, limit: u64) -> StorageResult<Vec<TreeHead>> {
        Ok(self
            .db
            .query(
                "SELECT payload, signature FROM audit_trees WHERE seq > $1 AND seq <= $2 ORDER BY seq LIMIT $3",
                params![since, until, limit],
            )?
            .iter()
            .map(tree_head)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn sink_position(&self, sink: &str, chain: &str) -> StorageResult<Option<u64>> {
        Ok(self
            .db
            .optional(
                "SELECT seq FROM sink_positions WHERE sink = $1 AND chain = $2",
                params![sink, chain],
            )?
            .map(|row| row.uint("seq"))
            .transpose()?)
    }

    async fn set_sink_position(&self, sink: &str, chain: &str, seq: u64) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO sink_positions (sink, chain, seq) VALUES ($1, $2, $3) ON CONFLICT (sink, chain) DO UPDATE SET seq = excluded.seq",
            params![sink, chain, seq],
        )?)
    }
}
