// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of organization webhooks.

use pasejo_protocol::{Id, Millis};

use super::StorageResult;

/// The webhook an organization's admins configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredWebhook {
    pub url: String,
    /// The signing secret, sealed with the server's webhook key
    /// (`crate::org_webhook::seal_secret`).
    pub sealed_secret: Vec<u8>,
    pub created: Millis,
    /// When the secret was last generated.
    pub rotated: Millis,
}

/// The storage of each organization's webhook.
#[allow(async_fn_in_trait)]
pub trait WebhookStorage {
    /// The webhook of `org`.
    async fn org_webhook(&self, org: Id) -> StorageResult<Option<StoredWebhook>>;

    /// The organizations with a webhook, with their webhooks.
    async fn org_webhooks(&self) -> StorageResult<Vec<(Id, StoredWebhook)>>;

    /// Stores the webhook of `org` and answers whether it is new. A new
    /// webhook's position on the organization's chain starts at the
    /// chain's head, so it receives the events recorded after it was
    /// configured; replacing a webhook keeps the position.
    async fn put_org_webhook(&self, org: Id, webhook: &StoredWebhook) -> StorageResult<bool>;

    /// Deletes the webhook of `org` and its position; answers whether one
    /// existed.
    async fn delete_org_webhook(&self, org: Id) -> StorageResult<bool>;
}
