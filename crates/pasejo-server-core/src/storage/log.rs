// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of an organization's membership log and its proposals.

use pasejo_protocol::api::{ChainLink, Proposal, WrappingUpload};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::{Id, Millis};

use super::StorageResult;

/// The organization a genesis entry creates.
#[derive(Debug, Clone, Copy)]
pub struct NewOrg<'a> {
    pub org: Id,
    pub name: &'a str,
    /// When the server accepted the genesis.
    pub created: Millis,
    pub genesis: &'a Envelope,
    /// The time the genesis names.
    pub time: Millis,
}

/// What is stored with the entry that starts an epoch.
#[derive(Debug, Clone, Copy)]
pub struct NewEpoch<'a> {
    pub store: Id,
    pub epoch: u64,
    /// The device that made the wrappings.
    pub uploader: Id,
    /// The link into the epoch; `None` for a store's first epoch.
    pub chain: Option<&'a ChainLink>,
    pub wrappings: &'a [WrappingUpload],
}

/// The storage of one organization's membership log.
#[allow(async_fn_in_trait)]
pub trait LogStorage {
    /// The sequence number of the last stored entry, or `None` for an
    /// organization without a log.
    async fn log_last_seq(&self, org: Id) -> StorageResult<Option<u64>>;

    /// The stored entries after `after`, oldest first; every entry when
    /// `after` is `None`.
    async fn log_after(&self, org: Id, after: Option<u64>) -> StorageResult<Vec<Envelope>>;

    /// Stores an accepted entry at `seq`. Answers `false` and stores
    /// nothing when another entry holds `seq` already.
    async fn append_log(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
    ) -> StorageResult<bool>;

    /// Stores an accepted `store.epoch` entry at `seq` with the chain link
    /// and the wrappings of its epoch atomically. Answers `false` and stores
    /// none of it when another entry holds `seq` already.
    async fn append_epoch(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        epoch: NewEpoch<'_>,
    ) -> StorageResult<bool>;

    /// Creates the organization and stores its genesis entry atomically.
    /// Answers `false` and stores nothing when the organization exists.
    async fn create_org(&self, org: NewOrg<'_>) -> StorageResult<bool>;

    /// The entries proposed for a second admin's signature, oldest first.
    async fn proposals(&self, org: Id) -> StorageResult<Vec<Proposal>>;

    async fn put_proposal(&self, org: Id, proposal: &Proposal) -> StorageResult<()>;

    /// Replaces the envelope of a proposal, which carries one more
    /// signature.
    async fn update_proposal(&self, id: Id, entry: &Envelope) -> StorageResult<()>;

    async fn delete_proposal(&self, id: Id) -> StorageResult<()>;
}
