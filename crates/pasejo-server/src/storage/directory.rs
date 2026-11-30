// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`Directory`].

use std::collections::BTreeSet;

use pasejo_protocol::api::OrgSummary;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{Directory, StorageResult};
use sqlx::Row;

use crate::db::{self, Db};

const EMERGENCY_UNTIL: &str = "emergency_until";

impl Directory for Db {
    async fn orgs(&self) -> StorageResult<Vec<OrgSummary>> {
        let rows = sqlx::query("SELECT id, name FROM orgs ORDER BY created")
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(|row| -> anyhow::Result<_> {
                Ok(OrgSummary {
                    id: db::id(row, "id")?,
                    name: row.try_get("name")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn org_exists(&self, org: Id) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("SELECT 1 AS present FROM orgs WHERE id = $1"))
                .bind(org.to_string())
                .fetch_optional(self.pool())
                .await?
                .is_some(),
        )
    }

    async fn orgs_enrolling(&self, user: Id) -> StorageResult<BTreeSet<Id>> {
        let rows = sqlx::query(self.sql("SELECT org FROM enrollments WHERE user_id = $1"))
            .bind(user.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(|row| db::id(row, "org"))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn emergency_until(&self) -> StorageResult<Option<Millis>> {
        let row = sqlx::query(self.sql("SELECT value FROM settings WHERE name = $1"))
            .bind(EMERGENCY_UNTIL)
            .fetch_optional(self.pool())
            .await?;
        Ok(row
            .map(|row| row.try_get::<String, _>("value"))
            .transpose()?
            .and_then(|value| value.parse::<Millis>().ok()))
    }

    async fn set_emergency_until(&self, until: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM settings WHERE name = $1"))
            .bind(EMERGENCY_UNTIL)
            .execute(self.pool())
            .await?;
        sqlx::query(self.sql("INSERT INTO settings (name, value) VALUES ($1, $2)"))
            .bind(EMERGENCY_UNTIL)
            .bind(until.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }
}
