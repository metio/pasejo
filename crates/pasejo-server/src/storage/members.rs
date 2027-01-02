// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`MemberStorage`].

use std::collections::BTreeMap;

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::storage::{AccountStorage, MemberStorage, StorageResult, StoredEnrollment};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn enrollment(row: &AnyRow) -> anyhow::Result<StoredEnrollment> {
    let kind: String = row.try_get("kind")?;
    Ok(StoredEnrollment {
        record: DeviceRecord {
            id: db::id(row, "device")?,
            user: db::id(row, "user_id")?,
            kind: if kind == "hpke" {
                DeviceKind::Hpke
            } else {
                DeviceKind::Age
            },
            recipient: row.try_get("recipient")?,
            signing_key: db::public_key(row, "signing_key")?,
            label: row.try_get("label")?,
            protection: row
                .try_get::<Option<String>, _>("protection")?
                .and_then(|text| serde_json::from_value(serde_json::Value::String(text)).ok()),
            attestation: row
                .try_get::<Option<String>, _>("attestation")?
                .and_then(|text| serde_json::from_str(&text).ok()),
        },
        requested: db::uint(row, "requested")?,
        user_name: row.try_get("name")?,
        user_email: row.try_get("email")?,
        user_machine: db::uint(row, "machine")? != 0,
        user_active: db::uint(row, "active")? != 0,
    })
}

impl MemberStorage for Db {
    async fn enrollments(&self, org: Id) -> StorageResult<Vec<StoredEnrollment>> {
        let rows = sqlx::query(self.sql("SELECT e.device, e.user_id, e.kind, e.recipient, e.signing_key, e.label, e.requested, e.protection, e.attestation, u.name, u.email, u.machine, u.active FROM enrollments e JOIN users u ON u.id = e.user_id WHERE e.org = $1 ORDER BY e.requested"))
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows.iter().map(enrollment).collect::<anyhow::Result<_>>()?)
    }

    async fn has_enrollment(&self, org: Id, user: Id) -> StorageResult<bool> {
        Ok(sqlx::query(
            self.sql("SELECT 1 AS present FROM enrollments WHERE org = $1 AND user_id = $2"),
        )
        .bind(org.to_string())
        .bind(user.to_string())
        .fetch_optional(self.pool())
        .await?
        .is_some())
    }

    async fn put_enrollment(
        &self,
        org: Id,
        record: &DeviceRecord,
        requested: Millis,
    ) -> StorageResult<bool> {
        let attestation = record
            .attestation
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(anyhow::Error::from)?;
        let inserted = sqlx::query(self.sql("INSERT INTO enrollments (org, device, user_id, kind, recipient, signing_key, label, requested, protection, attestation) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"))
            .bind(org.to_string())
            .bind(record.id.to_string())
            .bind(record.user.to_string())
            .bind(record.kind.label())
            .bind(record.recipient.clone())
            .bind(record.signing_key.bytes().to_vec())
            .bind(record.label.clone())
            .bind(to_i64(requested))
            .bind(record.protection.map(|protection| protection.as_str().to_owned()))
            .bind(attestation)
            .execute(self.pool())
            .await;
        match inserted {
            Ok(_) => Ok(true),
            Err(error) if is_unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn delete_enrollment(&self, org: Id, device: Id) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM enrollments WHERE org = $1 AND device = $2"))
            .bind(org.to_string())
            .bind(device.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn join_requests(&self, org: Id) -> StorageResult<BTreeMap<Id, Millis>> {
        let rows =
            sqlx::query(self.sql("SELECT user_id, created FROM join_requests WHERE org = $1"))
                .bind(org.to_string())
                .fetch_all(self.pool())
                .await?;
        Ok(rows
            .iter()
            .map(|row| Ok((db::id(row, "user_id")?, db::uint(row, "created")?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_join_request(&self, org: Id, user: Id, created: Millis) -> StorageResult<()> {
        sqlx::query(
            self.sql("INSERT INTO join_requests (org, user_id, created) VALUES ($1, $2, $3)"),
        )
        .bind(org.to_string())
        .bind(user.to_string())
        .bind(to_i64(created))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn delete_join_request(&self, org: Id, user: Id) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM join_requests WHERE org = $1 AND user_id = $2"))
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn create_store(&self, org: Id, store: Id, created: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO stores (id, org, version, index_hash, lookup, created) VALUES ($1, $2, 0, NULL, NULL, $3)"))
            .bind(store.to_string())
            .bind(org.to_string())
            .bind(to_i64(created))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn machine_user(&self, user: Id) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("SELECT 1 AS present FROM users WHERE id = $1 AND machine <> 0"))
                .bind(user.to_string())
                .fetch_optional(self.pool())
                .await?
                .is_some(),
        )
    }

    async fn member_summary(&self, user: Id) -> StorageResult<Option<UserSummary>> {
        self.user_summary(user).await
    }
}
