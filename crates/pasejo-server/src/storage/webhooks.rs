// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`WebhookStorage`].

use pasejo_protocol::Id;
use pasejo_server_core::org_webhook::SINK;
use pasejo_server_core::storage::{StorageResult, StoredWebhook, WebhookStorage};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn webhook(row: &AnyRow) -> anyhow::Result<StoredWebhook> {
    Ok(StoredWebhook {
        url: row.try_get("url")?,
        sealed_secret: row.try_get("sealed_secret")?,
        created: db::uint(row, "created")?,
        rotated: db::uint(row, "rotated")?,
    })
}

impl WebhookStorage for Db {
    async fn org_webhook(&self, org: Id) -> StorageResult<Option<StoredWebhook>> {
        Ok(sqlx::query(
            self.sql(
                "SELECT url, sealed_secret, created, rotated FROM org_webhooks WHERE org = $1",
            ),
        )
        .bind(org.to_string())
        .fetch_optional(self.pool())
        .await?
        .map(|row| webhook(&row))
        .transpose()?)
    }

    async fn org_webhooks(&self) -> StorageResult<Vec<(Id, StoredWebhook)>> {
        let rows = sqlx::query(
            "SELECT org, url, sealed_secret, created, rotated FROM org_webhooks ORDER BY org",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| Ok((db::id(row, "org")?, webhook(row)?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_org_webhook(&self, org: Id, webhook: &StoredWebhook) -> StorageResult<bool> {
        let chain = org.to_string();
        let mut transaction = self.begin().await?;
        let updated = sqlx::query(self.sql(
            "UPDATE org_webhooks SET url = $1, sealed_secret = $2, created = $3, rotated = $4 WHERE org = $5",
        ))
        .bind(webhook.url.clone())
        .bind(webhook.sealed_secret.clone())
        .bind(to_i64(webhook.created))
        .bind(to_i64(webhook.rotated))
        .bind(chain.clone())
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if updated > 0 {
            transaction.commit().await?;
            return Ok(false);
        }
        sqlx::query(self.sql(
            "INSERT INTO org_webhooks (org, url, sealed_secret, created, rotated) VALUES ($1, $2, $3, $4, $5)",
        ))
        .bind(chain.clone())
        .bind(webhook.url.clone())
        .bind(webhook.sealed_secret.clone())
        .bind(to_i64(webhook.created))
        .bind(to_i64(webhook.rotated))
        .execute(&mut *transaction)
        .await?;
        sqlx::query(self.sql("DELETE FROM sink_positions WHERE sink = $1 AND chain = $2"))
            .bind(SINK.to_owned())
            .bind(chain.clone())
            .execute(&mut *transaction)
            .await?;
        sqlx::query(self.sql(
            "INSERT INTO sink_positions (sink, chain, seq) SELECT $1, chain, seq FROM audit_heads WHERE chain = $2",
        ))
        .bind(SINK.to_owned())
        .bind(chain)
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(true)
    }

    async fn delete_org_webhook(&self, org: Id) -> StorageResult<bool> {
        let chain = org.to_string();
        let mut transaction = self.begin().await?;
        let deleted = sqlx::query(self.sql("DELETE FROM org_webhooks WHERE org = $1"))
            .bind(chain.clone())
            .execute(&mut *transaction)
            .await?
            .rows_affected();
        sqlx::query(self.sql("DELETE FROM sink_positions WHERE sink = $1 AND chain = $2"))
            .bind(SINK.to_owned())
            .bind(chain)
            .execute(&mut *transaction)
            .await?;
        transaction.commit().await?;
        Ok(deleted > 0)
    }
}
