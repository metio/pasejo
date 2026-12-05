// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of one device grant object.
//!
//! A device grant lives in its own Durable Object, named by its user code,
//! from the device's request until its alarm deletes it after expiry. No
//! account exists for it yet, and the person approving it reaches the same
//! object through the code they type. The device polls with a device code
//! that starts with the user code ([`device_code`]), so the front can route
//! a poll without a lookup.

use pasejo_protocol::Id;
use pasejo_protocol::Millis;
use pasejo_protocol::encoding::{b64, random};
use pasejo_server_core::api::grants::GrantStorage;
use pasejo_server_core::flows::{DeviceGrant, GrantStatus};
use pasejo_server_core::storage::{NewDeviceGrant, PendingGrant, StorageResult};

use crate::params;
use crate::schema;
use crate::sql::{Connection, Database};

/// The separator between the user code and the secret of a device code.
const SEPARATOR: char = '.';

/// A device code for the grant under `user_code`: the user code, then 32
/// random bytes.
#[must_use]
pub fn device_code(user_code: &str) -> String {
    format!("{user_code}{SEPARATOR}{}", b64(&random::<32>()))
}

/// The user code a device code names, which names its grant object.
#[must_use]
pub fn code_user_code(device_code: &str) -> Option<&str> {
    device_code
        .split_once(SEPARATOR)
        .map(|(user_code, _)| user_code)
        .filter(|user_code| !user_code.is_empty())
}

/// The storage of one device grant object.
#[derive(Debug, Clone)]
pub struct GrantDatabase<C> {
    db: Database<C>,
}

impl<C: Connection> GrantDatabase<C> {
    /// Opens the grant's database over `connection`, migrating its schema
    /// first.
    ///
    /// # Errors
    ///
    /// Fails when the schema cannot be applied.
    pub fn open(connection: C) -> anyhow::Result<Self> {
        let db = Database::new(connection);
        schema::apply(&db, schema::GRANT)?;
        Ok(Self { db })
    }

    /// When the grant this object holds expires, if it holds one.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn expires(&self) -> anyhow::Result<Option<Millis>> {
        self.db
            .optional("SELECT MAX(expires) AS expires FROM device_grants", &[])?
            .map_or(Ok(None), |row| row.optional_uint("expires"))
    }
}

impl<C: Connection> GrantStorage for GrantDatabase<C> {
    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool> {
        Grants(&self.db).user_code_taken(user_code).await
    }

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()> {
        Grants(&self.db).insert_device_grant(grant).await
    }

    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>> {
        Grants(&self.db).device_grant(code_hash).await
    }

    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()> {
        Grants(&self.db).record_grant_poll(code_hash, time).await
    }

    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool> {
        Grants(&self.db).consume_device_grant(code_hash).await
    }

    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>> {
        Grants(&self.db).pending_grant(user_code, now).await
    }

    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool> {
        Grants(&self.db)
            .decide_device_grant(user_code, user, approved, now)
            .await
    }
}

/// The statements over a `device_grants` table, which account and grant
/// objects both hold.
pub(crate) struct Grants<'a, C>(pub(crate) &'a Database<C>);

#[allow(clippy::unused_async)]
impl<C: Connection> Grants<'_, C> {
    pub(crate) async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool> {
        Ok(self.0.exists(
            "SELECT 1 AS taken FROM device_grants WHERE user_code = $1",
            params![user_code],
        )?)
    }

    pub(crate) async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()> {
        Ok(self.0.run(
            "INSERT INTO device_grants (code_hash, user_code, signing_key, label, created, expires, user_id, status, last_poll) VALUES ($1, $2, $3, $4, $5, $6, NULL, 'pending', 0)",
            params![
                grant.code_hash,
                grant.user_code,
                grant.signing_key.bytes(),
                grant.label,
                grant.created,
                grant.expires
            ],
        )?)
    }

    pub(crate) async fn device_grant(
        &self,
        code_hash: &[u8],
    ) -> StorageResult<Option<DeviceGrant>> {
        let Some(row) = self.0.optional(
            "SELECT signing_key, expires, user_id, status, last_poll FROM device_grants WHERE code_hash = $1",
            params![code_hash],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(DeviceGrant {
            signing_key: row.signing_key("signing_key")?,
            expires: row.uint("expires")?,
            user: row.optional_id("user_id")?,
            status: GrantStatus::parse(&row.text("status")?),
            last_poll: row.uint("last_poll")?,
        }))
    }

    pub(crate) async fn record_grant_poll(
        &self,
        code_hash: &[u8],
        time: Millis,
    ) -> StorageResult<()> {
        Ok(self.0.run(
            "UPDATE device_grants SET last_poll = $1 WHERE code_hash = $2",
            params![time, code_hash],
        )?)
    }

    pub(crate) async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool> {
        Ok(self.0.exists(
            "UPDATE device_grants SET status = 'consumed' WHERE code_hash = $1 AND status = 'approved' RETURNING code_hash",
            params![code_hash],
        )?)
    }

    pub(crate) async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>> {
        Ok(self
            .0
            .optional(
                "SELECT label, signing_key FROM device_grants WHERE user_code = $1 AND status = 'pending' AND expires > $2",
                params![user_code, now],
            )?
            .map(|row| -> anyhow::Result<_> {
                Ok(PendingGrant {
                    label: row.text("label")?,
                    signing_key: row.signing_key("signing_key")?,
                })
            })
            .transpose()?)
    }

    pub(crate) async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool> {
        let status = if approved {
            GrantStatus::Approved
        } else {
            GrantStatus::Denied
        };
        Ok(self.0.exists(
            "UPDATE device_grants SET status = $1, user_id = $2 WHERE user_code = $3 AND status = 'pending' AND expires > $4 RETURNING code_hash",
            params![status.label(), user, user_code, now],
        )?)
    }
}
