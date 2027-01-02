// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`LogStorage`] of an organization object.

use pasejo_protocol::api::Proposal;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{LogStorage, NewEpoch, NewOrg, StorageResult};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::Connection;

fn envelope_text(envelope: &Envelope) -> anyhow::Result<String> {
    Ok(serde_json::to_string(envelope)?)
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Stores an entry at `seq`, unless another entry holds it: answers
    /// whether it stored the entry.
    pub(super) fn insert_entry(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
    ) -> StorageResult<bool> {
        Ok(self.db.exists(
            "INSERT INTO log_entries (org, seq, envelope, hash, time) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING RETURNING seq",
            params![
                org,
                seq,
                envelope_text(envelope)?,
                envelope.hash().0.to_vec(),
                time
            ],
        )?)
    }

    /// Creates the organization and stores its genesis, unless the
    /// organization exists: answers whether it created it. Runs inside the
    /// caller's transaction.
    pub(super) fn insert_org(&self, org: &NewOrg<'_>) -> StorageResult<bool> {
        let created = self.db.exists(
            "INSERT INTO orgs (id, name, created) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING RETURNING id",
            params![org.org, org.name, org.created],
        )?;
        if created {
            self.db.run(
                "INSERT INTO log_entries (org, seq, envelope, hash, time) VALUES ($1, 0, $2, $3, $4)",
                params![
                    org.org,
                    envelope_text(org.genesis)?,
                    org.genesis.hash().0.to_vec(),
                    org.time
                ],
            )?;
        }
        Ok(created)
    }
}

impl<C: Connection> LogStorage for OrganizationDatabase<C> {
    async fn log_last_seq(&self, org: Id) -> StorageResult<Option<u64>> {
        Ok(self
            .db
            .one(
                "SELECT MAX(seq) AS seq FROM log_entries WHERE org = $1",
                params![org],
            )?
            .optional_uint("seq")?)
    }

    async fn log_after(&self, org: Id, after: Option<u64>) -> StorageResult<Vec<Envelope>> {
        Ok(self
            .db
            .query(
                "SELECT envelope FROM log_entries WHERE org = $1 AND seq > $2 ORDER BY seq",
                params![
                    org,
                    after.map_or(-1, |after| i64::try_from(after).unwrap_or(i64::MAX))
                ],
            )?
            .iter()
            .map(|row| row.json("envelope"))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn append_log(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
    ) -> StorageResult<bool> {
        self.insert_entry(org, seq, envelope, time)
    }

    async fn append_epoch(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        epoch: NewEpoch<'_>,
    ) -> StorageResult<bool> {
        self.db.transaction(|| {
            if !self.insert_entry(org, seq, envelope, time)? {
                return Ok(false);
            }
            if let Some(link) = epoch.chain {
                self.db.run(
                    "INSERT INTO chain_links (store, epoch, prev_names, prev_data) VALUES ($1, $2, $3, $4)",
                    params![
                        epoch.store,
                        link.epoch,
                        link.prev_names.0.clone(),
                        link.prev_data.0.clone()
                    ],
                )?;
            }
            for wrapping in epoch.wrappings {
                self.insert_wrapping(epoch.store, epoch.epoch, epoch.uploader, wrapping)?;
            }
            Ok(true)
        })
    }

    async fn create_org(&self, org: NewOrg<'_>) -> StorageResult<bool> {
        self.db.transaction(|| self.insert_org(&org))
    }

    async fn proposals(&self, org: Id) -> StorageResult<Vec<Proposal>> {
        Ok(self
            .db
            .query(
                "SELECT id, envelope, created FROM proposals WHERE org = $1 ORDER BY created",
                params![org],
            )?
            .iter()
            .map(|row| {
                Ok(Proposal {
                    id: row.id("id")?,
                    entry: row.json("envelope")?,
                    created: row.uint("created")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_proposal(&self, org: Id, proposal: &Proposal) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO proposals (id, org, envelope, created) VALUES ($1, $2, $3, $4)",
            params![
                proposal.id,
                org,
                envelope_text(&proposal.entry)?,
                proposal.created
            ],
        )?)
    }

    async fn update_proposal(&self, id: Id, entry: &Envelope) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE proposals SET envelope = $1 WHERE id = $2",
            params![envelope_text(entry)?, id],
        )?)
    }

    async fn delete_proposal(&self, id: Id) -> StorageResult<()> {
        Ok(self
            .db
            .run("DELETE FROM proposals WHERE id = $1", params![id])?)
    }
}
