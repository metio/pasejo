// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`MemberStorage`] of an organization object, and the copies of the
//! users who act in the organization.

use std::collections::BTreeMap;

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{MemberStorage, NewUser, StorageResult, StoredEnrollment};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::{Connection, Row};

fn enrollment(row: &Row) -> anyhow::Result<StoredEnrollment> {
    Ok(StoredEnrollment {
        record: DeviceRecord {
            id: row.id("device")?,
            user: row.id("user_id")?,
            kind: if row.text("kind")? == "hpke" {
                DeviceKind::Hpke
            } else {
                DeviceKind::Age
            },
            recipient: row.text("recipient")?,
            signing_key: Fixed(row.bytes32("signing_key")?),
            ml_dsa_key: row.optional_blob("ml_dsa_key")?.map(Bytes),
            label: row.text("label")?,
            protection: row
                .optional_text("protection")?
                .and_then(|text| serde_json::from_value(serde_json::Value::String(text)).ok()),
            attestation: row
                .optional_text("attestation")?
                .and_then(|text| serde_json::from_str(&text).ok()),
        },
        requested: row.uint("requested")?,
        user_name: row.text("name")?,
        user_email: row.text("email")?,
        user_active: row.flag("active")?,
    })
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Stores or replaces this object's copy of a user who acts in the
    /// organization. The user's account object holds the user; the
    /// organization reads its copy where the self-hosted server joins the
    /// users table, as for the names and states of enrollments and SCIM's
    /// lookup by email. The front Worker refreshes the copy with each
    /// request it forwards for the user.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn remember_user(&self, user: NewUser<'_>, active: bool) -> anyhow::Result<()> {
        self.db.run(
            "INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT (id) DO UPDATE SET issuer = excluded.issuer, subject = excluded.subject, email = excluded.email, name = excluded.name, machine = excluded.machine, active = excluded.active",
            params![
                user.id,
                user.issuer,
                user.subject,
                user.email,
                user.name,
                user.machine,
                active,
                user.created
            ],
        )
    }
}

impl<C: Connection> MemberStorage for OrganizationDatabase<C> {
    async fn enrollments(&self, org: Id) -> StorageResult<Vec<StoredEnrollment>> {
        Ok(self
            .db
            .query(
                "SELECT e.device, e.user_id, e.kind, e.recipient, e.signing_key, e.label, e.requested, e.protection, e.attestation, e.ml_dsa_key, u.name, u.email, u.active FROM enrollments e JOIN users u ON u.id = e.user_id WHERE e.org = $1 ORDER BY e.requested",
                params![org],
            )?
            .iter()
            .map(enrollment)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn has_enrollment(&self, org: Id, user: Id) -> StorageResult<bool> {
        Ok(self.db.exists(
            "SELECT 1 AS present FROM enrollments WHERE org = $1 AND user_id = $2",
            params![org, user],
        )?)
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
        Ok(self.db.exists(
            "INSERT INTO enrollments (org, device, user_id, kind, recipient, signing_key, label, requested, protection, attestation, ml_dsa_key) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING RETURNING device",
            params![
                org,
                record.id,
                record.user,
                record.kind.label(),
                record.recipient.as_str(),
                record.signing_key.0.to_vec(),
                record.label.as_str(),
                requested,
                record.protection.map(|protection| protection.as_str().to_owned()),
                attestation,
                record.ml_dsa_key.as_ref().map(|key| key.0.clone())
            ],
        )?)
    }

    async fn delete_enrollment(&self, org: Id, device: Id) -> StorageResult<()> {
        Ok(self.db.run(
            "DELETE FROM enrollments WHERE org = $1 AND device = $2",
            params![org, device],
        )?)
    }

    async fn join_requests(&self, org: Id) -> StorageResult<BTreeMap<Id, Millis>> {
        Ok(self
            .db
            .query(
                "SELECT user_id, created FROM join_requests WHERE org = $1",
                params![org],
            )?
            .iter()
            .map(|row| Ok((row.id("user_id")?, row.uint("created")?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_join_request(&self, org: Id, user: Id, created: Millis) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO join_requests (org, user_id, created) VALUES ($1, $2, $3)",
            params![org, user, created],
        )?)
    }

    async fn delete_join_request(&self, org: Id, user: Id) -> StorageResult<()> {
        Ok(self.db.run(
            "DELETE FROM join_requests WHERE org = $1 AND user_id = $2",
            params![org, user],
        )?)
    }

    async fn create_store(&self, org: Id, store: Id, created: Millis) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO stores (id, org, version, index_hash, lookup, created) VALUES ($1, $2, 0, NULL, NULL, $3)",
            params![store, org, created],
        )?)
    }

    async fn machine_user(&self, user: Id) -> StorageResult<bool> {
        Ok(self.db.exists(
            "SELECT 1 AS present FROM users WHERE id = $1 AND machine = 1",
            params![user],
        )?)
    }

    async fn member_summary(&self, user: Id) -> StorageResult<Option<UserSummary>> {
        Ok(self
            .db
            .optional(
                "SELECT name, email, machine, active FROM users WHERE id = $1",
                params![user],
            )?
            .map(|row| {
                Ok::<_, anyhow::Error>(UserSummary {
                    id: user,
                    name: row.text("name")?,
                    email: row.text("email")?,
                    machine: row.flag("machine")?,
                    active: row.flag("active")?,
                })
            })
            .transpose()?)
    }
}
