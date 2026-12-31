// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`Directory`].

use std::collections::BTreeSet;

use pasejo_protocol::api::OrgSummary;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{Directory, FoundingGrant, StorageResult};
use sqlx::Row;

use crate::db::{self, Db, to_i64};

const EMERGENCY_UNTIL: &str = "emergency_until";

impl Db {
    /// The organizations `user` asked to join and is not yet decided on:
    /// those a device of theirs is enrolling in, and those a redeemed
    /// invitation asked for before any device did.
    pub async fn orgs_enrolling(&self, user: Id) -> StorageResult<BTreeSet<Id>> {
        let rows = sqlx::query(self.sql(
            "SELECT org FROM enrollments WHERE user_id = $1 UNION SELECT org FROM join_requests WHERE user_id = $1",
        ))
        .bind(user.to_string())
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| db::id(row, "org"))
            .collect::<anyhow::Result<_>>()?)
    }
}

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

    async fn founding_granted(&self, account: Id) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("SELECT 1 AS present FROM founding_grants WHERE user_id = $1"))
                .bind(account.to_string())
                .fetch_optional(self.pool())
                .await?
                .is_some(),
        )
    }

    async fn grant_founding(&self, account: Id, now: Millis) -> StorageResult<bool> {
        let inserted = sqlx::query(self.sql(
            "INSERT INTO founding_grants (user_id, granted) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING",
        ))
        .bind(account.to_string())
        .bind(to_i64(now))
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(inserted > 0)
    }

    async fn revoke_founding(&self, account: Id) -> StorageResult<bool> {
        let removed = sqlx::query(self.sql("DELETE FROM founding_grants WHERE user_id = $1"))
            .bind(account.to_string())
            .execute(self.pool())
            .await?
            .rows_affected();
        Ok(removed > 0)
    }

    async fn founding_grants(&self) -> StorageResult<Vec<FoundingGrant>> {
        let rows =
            sqlx::query("SELECT user_id, granted FROM founding_grants ORDER BY granted, user_id")
                .fetch_all(self.pool())
                .await?;
        Ok(rows
            .iter()
            .map(|row| -> anyhow::Result<_> {
                Ok(FoundingGrant {
                    account: db::id(row, "user_id")?,
                    granted: db::uint(row, "granted")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }
}
