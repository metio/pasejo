// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`MachineStorage`]: rows of `users` whose issuer
//! names the organization.

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::storage::{MachineStorage, StorageResult};
use pasejo_server_core::users::machine_issuer;

use super::accounts::summary;
use crate::db::{Db, to_i64};

impl MachineStorage for Db {
    async fn machine_by_name(&self, org: Id, name: &str) -> StorageResult<Option<UserSummary>> {
        let row = sqlx::query(self.sql(
            "SELECT id, name, email, machine, active FROM users WHERE issuer = $1 AND subject = $2",
        ))
        .bind(machine_issuer(org))
        .bind(name.to_owned())
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| summary(&row)).transpose()?)
    }

    async fn machines(&self, org: Id) -> StorageResult<Vec<UserSummary>> {
        let rows = sqlx::query(self.sql(
            "SELECT id, name, email, machine, active FROM users WHERE issuer = $1 ORDER BY created, subject",
        ))
        .bind(machine_issuer(org))
        .fetch_all(self.pool())
        .await?;
        Ok(rows.iter().map(summary).collect::<anyhow::Result<_>>()?)
    }

    async fn insert_machine(
        &self,
        org: Id,
        id: Id,
        name: &str,
        created: Millis,
    ) -> StorageResult<bool> {
        let inserted = sqlx::query(self.sql("INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, '', $3, 1, 1, $4)"))
            .bind(id.to_string())
            .bind(machine_issuer(org))
            .bind(name.to_owned())
            .bind(to_i64(created))
            .execute(self.pool())
            .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(error) if is_unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }
}
