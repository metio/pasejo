// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of plans and invitations, and the deletion of an
//! organization whose plan lapsed long ago.

use pasejo_protocol::{Id, Millis};

use super::StorageResult;
use crate::invitations::Invitation;
use crate::plans::PlanRecord;

/// The storage of organizations' plan records and invitations.
#[allow(async_fn_in_trait)]
pub trait PlanStorage {
    /// The plan record of `org`; `None` means unlimited.
    async fn plan(&self, org: Id) -> StorageResult<Option<PlanRecord>>;

    /// Creates or replaces the plan record of `org`.
    async fn put_plan(&self, org: Id, record: &PlanRecord) -> StorageResult<()>;

    /// Every plan record, by organization.
    async fn plans(&self) -> StorageResult<Vec<(Id, PlanRecord)>>;

    /// The bytes of every stored object version of `org`'s stores.
    async fn storage_bytes(&self, org: Id) -> StorageResult<u64>;

    /// Stores a new invitation under the SHA-256 hash of its token.
    async fn insert_invitation(
        &self,
        invitation: &Invitation,
        token_hash: &[u8; 32],
    ) -> StorageResult<()>;

    /// The invitations of `org`, newest first.
    async fn invitations(&self, org: Id) -> StorageResult<Vec<Invitation>>;

    /// The invitation whose token has the SHA-256 hash `token_hash`.
    async fn invitation_by_token(&self, token_hash: &[u8; 32])
    -> StorageResult<Option<Invitation>>;

    /// Revokes an invitation of `org` that is neither used nor revoked;
    /// answers whether one was.
    async fn revoke_invitation(&self, org: Id, id: Id) -> StorageResult<bool>;

    /// Marks the invitation with `token_hash` used by `user` when it is
    /// open at `now`, and records `user`'s request to join its
    /// organization, atomically. Answers whether it was open, writing
    /// nothing otherwise.
    async fn redeem_invitation(
        &self,
        token_hash: &[u8; 32],
        user: Id,
        now: Millis,
    ) -> StorageResult<bool>;

    /// Deletes invitations that expired before `before`.
    async fn prune_invitations(&self, before: Millis) -> StorageResult<()>;

    /// Deletes everything `org` holds: its log, stores, objects,
    /// wrappings, enrollments, join requests, proposals, reviews, SCIM
    /// state, audit chain, invitations, plan record and daily allowances,
    /// atomically.
    async fn delete_org(&self, org: Id) -> StorageResult<()>;
}
