// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device grants (RFC 8628): opening one for a device and redeeming it once
//! a person approved it.
//!
//! The self-hosted server keeps its grants among the accounts, and the
//! hosted Worker in one short-lived object per user code; both reach them
//! through [`GrantStorage`].

use pasejo_protocol::api::{DeviceAuthorization, DeviceAuthorizationRequest, ErrorCode};
use pasejo_protocol::encoding::{Fixed, sha256};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};
use crate::flows::{DeviceGrant, GRANT_LIFETIME, POLL_INTERVAL, Poll, poll, used};
use crate::storage::{AccountStorage, NewDeviceGrant, PendingGrant, StorageResult};

/// The longest label a device may give itself.
pub const MAX_LABEL_LEN: usize = 200;

/// Where device grants are kept.
#[allow(async_fn_in_trait)]
pub trait GrantStorage {
    /// Whether a device grant holds `user_code`.
    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool>;

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()>;

    /// The device grant with the SHA-256 `code_hash` of its device code.
    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>>;

    /// Records a poll of a device grant at `time`.
    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()>;

    /// Marks an approved device grant consumed; answers `false` when it was
    /// not approved.
    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool>;

    /// The pending device grant with `user_code` that is live at `now`.
    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>>;

    /// Approves or denies the pending grant with `user_code` for `user`;
    /// answers whether it was pending and live at `now`.
    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool>;
}

impl<S: AccountStorage> GrantStorage for S {
    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool> {
        AccountStorage::user_code_taken(self, user_code).await
    }

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()> {
        AccountStorage::insert_device_grant(self, grant).await
    }

    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>> {
        AccountStorage::device_grant(self, code_hash).await
    }

    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()> {
        AccountStorage::record_grant_poll(self, code_hash, time).await
    }

    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool> {
        AccountStorage::consume_device_grant(self, code_hash).await
    }

    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>> {
        AccountStorage::pending_grant(self, user_code, now).await
    }

    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool> {
        AccountStorage::decide_device_grant(self, user_code, user, approved, now).await
    }
}

/// The signing key and trimmed label of a device authorization request.
///
/// # Errors
///
/// Fails with `bad_request` for a body that does not parse, a key that is
/// no Ed25519 point, or an empty, overlong or control-character label.
pub fn device_request(body: &[u8]) -> ApiResult<(Fixed<32>, String)> {
    let request: DeviceAuthorizationRequest = serde_json::from_slice(body)?;
    ed25519_dalek::VerifyingKey::from_bytes(&request.signing_key.0)
        .map_err(|_| ApiError::bad_request("invalid signing key"))?;
    let label = request.label.trim();
    if label.is_empty() || label.len() > MAX_LABEL_LEN || label.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid label"));
    }
    Ok((request.signing_key, label.to_owned()))
}

/// Opens a pending grant under `user_code` for the device holding
/// `signing_key`, polled with `device_code`.
///
/// # Errors
///
/// Fails with `conflict` when a grant already holds `user_code`, so the
/// caller draws another, and with `internal` when the storage fails.
pub async fn open_grant<S: GrantStorage>(
    storage: &S,
    user_code: &str,
    device_code: &str,
    signing_key: &Fixed<32>,
    label: &str,
    now: Millis,
) -> ApiResult<()> {
    if storage.user_code_taken(user_code).await? {
        return Err(ApiError::new(ErrorCode::Conflict, "the user code is taken"));
    }
    storage
        .insert_device_grant(NewDeviceGrant {
            code_hash: &sha256(device_code.as_bytes()),
            user_code,
            signing_key: &signing_key.0,
            label,
            created: now,
            expires: now + GRANT_LIFETIME,
        })
        .await?;
    Ok(())
}

/// The answer to a device authorization request whose grant was opened.
#[must_use]
pub fn authorization(
    device_code: String,
    user_code: String,
    verification_uri: String,
) -> DeviceAuthorization {
    DeviceAuthorization {
        device_code,
        verification_uri_complete: format!("{verification_uri}?user_code={user_code}"),
        verification_uri,
        user_code,
        expires_in: GRANT_LIFETIME / 1_000,
        interval: POLL_INTERVAL / 1_000,
    }
}

/// Redeems the grant polled with `device_code` by the device holding
/// `signing_key`, answering the user who approved it. A grant yields its
/// user once.
///
/// # Errors
///
/// Fails with `expired_token` for an unknown, expired or used code,
/// `authorization_pending` or `slow_down` while the grant waits,
/// `access_denied` once it was denied, and `invalid_proof` for another key.
pub async fn redeem<S: GrantStorage>(
    storage: &S,
    device_code: &str,
    signing_key: &[u8; 32],
    now: Millis,
) -> ApiResult<Id> {
    let hash = sha256(device_code.as_bytes());
    let grant = storage
        .device_grant(&hash)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::ExpiredToken, "unknown device code"))?;
    match poll(&grant, signing_key, now)? {
        Poll::Pending { slow_down } => {
            storage.record_grant_poll(&hash, now).await?;
            Err(Poll::pending_error(slow_down))
        }
        Poll::Approved(user) => {
            if storage.consume_device_grant(&hash).await? {
                Ok(user)
            } else {
                Err(used())
            }
        }
    }
}
