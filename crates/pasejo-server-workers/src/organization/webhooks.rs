// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`WebhookStorage`] of the organization object.

use pasejo_protocol::Id;
use pasejo_server_core::org_webhook::SINK;
use pasejo_server_core::storage::{StorageResult, StoredWebhook, WebhookStorage};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::{Connection, Row};

fn webhook(row: &Row) -> anyhow::Result<StoredWebhook> {
    Ok(StoredWebhook {
        url: row.text("url")?,
        sealed_secret: row.blob("sealed_secret")?,
        created: row.uint("created")?,
        rotated: row.uint("rotated")?,
    })
}

impl<C: Connection> WebhookStorage for OrganizationDatabase<C> {
    async fn org_webhook(&self, org: Id) -> StorageResult<Option<StoredWebhook>> {
        Ok(self
            .db
            .optional(
                "SELECT url, sealed_secret, created, rotated FROM org_webhooks WHERE org = $1",
                params![org],
            )?
            .map(|row| webhook(&row))
            .transpose()?)
    }

    async fn org_webhooks(&self) -> StorageResult<Vec<(Id, StoredWebhook)>> {
        Ok(self
            .db
            .query(
                "SELECT org, url, sealed_secret, created, rotated FROM org_webhooks ORDER BY org",
                &[],
            )?
            .iter()
            .map(|row| Ok((row.id("org")?, webhook(row)?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_org_webhook(&self, org: Id, webhook: &StoredWebhook) -> StorageResult<bool> {
        let chain = org.to_string();
        Ok(self.db.transaction(|| {
            let exists = self
                .db
                .exists("SELECT 1 FROM org_webhooks WHERE org = $1", params![org])?;
            self.db.run(
                "INSERT INTO org_webhooks (org, url, sealed_secret, created, rotated) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org) DO UPDATE SET url = excluded.url, sealed_secret = excluded.sealed_secret, created = excluded.created, rotated = excluded.rotated",
                params![
                    org,
                    webhook.url.as_str(),
                    webhook.sealed_secret.as_slice(),
                    webhook.created,
                    webhook.rotated
                ],
            )?;
            if !exists {
                self.db.run(
                    "DELETE FROM sink_positions WHERE sink = $1 AND chain = $2",
                    params![SINK, chain.as_str()],
                )?;
                self.db.run(
                    "INSERT INTO sink_positions (sink, chain, seq) SELECT $1, chain, seq FROM audit_heads WHERE chain = $2",
                    params![SINK, chain.as_str()],
                )?;
            }
            Ok::<_, anyhow::Error>(!exists)
        })?)
    }

    async fn delete_org_webhook(&self, org: Id) -> StorageResult<bool> {
        let chain = org.to_string();
        Ok(self.db.transaction(|| {
            let exists = self
                .db
                .exists("SELECT 1 FROM org_webhooks WHERE org = $1", params![org])?;
            self.db
                .run("DELETE FROM org_webhooks WHERE org = $1", params![org])?;
            self.db.run(
                "DELETE FROM sink_positions WHERE sink = $1 AND chain = $2",
                params![SINK, chain.as_str()],
            )?;
            Ok::<_, anyhow::Error>(exists)
        })?)
    }
}
