// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of subscriptions bought from a payment provider.

use pasejo_protocol::Id;

use super::StorageResult;
use crate::billing::{EventStamp, Subscription};
use crate::plans::PlanRecord;

/// The storage of subscriptions and the plan records they set.
#[allow(async_fn_in_trait)]
pub trait BillingStorage {
    /// The subscription `id` of `provider`.
    async fn subscription(&self, provider: &str, id: &str) -> StorageResult<Option<Subscription>>;

    /// The subscriptions `account` bought, of every provider.
    async fn subscriptions_of(&self, account: Id) -> StorageResult<Vec<Subscription>>;

    /// The subscriptions attached to `org`, of every provider, oldest
    /// stamp first.
    async fn subscriptions_for(&self, org: Id) -> StorageResult<Vec<Subscription>>;

    /// Stores `subscription` in place of the stored one whose stamp is
    /// `replaces` (`None`: none is stored) and, when given, `plan` as the
    /// plan record of the subscription's organization, atomically.
    ///
    /// Answers `false` and writes nothing when the stored subscription's
    /// stamp is not `replaces`, because another notification about the same
    /// subscription was stored in between, and when the stored subscription
    /// pays for an organization `subscription` does not name: a founding
    /// claims a subscription without changing its stamp
    /// ([`BillingStorage::claim_subscription`]), so only
    /// [`BillingStorage::release_subscription`] takes a subscription away
    /// from its organization.
    async fn put_subscription(
        &self,
        subscription: &Subscription,
        replaces: Option<&EventStamp>,
        plan: Option<&PlanRecord>,
    ) -> StorageResult<bool>;

    /// Attaches the stored subscription `unclaimed` to `org`, in one
    /// conditional write that succeeds only while the stored subscription
    /// still pays for no organization and carries `unclaimed`'s stamp.
    ///
    /// Answers `false` and writes nothing when another founding claimed the
    /// subscription, or a notification changed it, since `unclaimed` was
    /// read.
    async fn claim_subscription(&self, unclaimed: &Subscription, org: Id) -> StorageResult<bool>;

    /// Detaches the stored subscription `claimed` from the organization it
    /// pays for, while it still carries `claimed`'s stamp and organization.
    ///
    /// Answers `false` and writes nothing when the stored subscription
    /// changed since `claimed` was read.
    async fn release_subscription(&self, claimed: &Subscription) -> StorageResult<bool>;
}
