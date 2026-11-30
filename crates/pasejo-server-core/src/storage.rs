// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage the server's rules run against.
//!
//! Each method is one atomic unit, so a backend can make each call one
//! transaction. The methods are `async fn` without a `Send` bound on their
//! futures: a backend over JavaScript values cannot offer one, and a
//! backend whose futures are `Send` keeps that property for callers that
//! name the backend's concrete type.

use std::collections::BTreeSet;

use pasejo_protocol::api::{ChainLink, Commit, Wrapping, WrappingUpload};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::store::SealedObject;
use pasejo_protocol::{Hash, Id, Millis};

use crate::error::ApiError;

/// A failure of the storage backend. Callers answer it with `internal`.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct StorageError(#[from] anyhow::Error);

pub type StorageResult<T> = Result<T, StorageError>;

impl From<StorageError> for ApiError {
    fn from(error: StorageError) -> Self {
        tracing::error!(error = %format!("{:#}", error.0), "storage error");
        Self::internal()
    }
}

#[cfg(feature = "sqlx")]
impl From<sqlx::Error> for StorageError {
    fn from(error: sqlx::Error) -> Self {
        Self(error.into())
    }
}

/// A store's current version and the hash of its current index, which a
/// commit must name as its predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreHead {
    pub version: u64,
    pub index_hash: Option<Hash>,
}

/// A store's current version and lookup object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreLookup {
    pub version: u64,
    pub lookup: Option<Vec<u8>>,
}

/// An index version as it was committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexVersion {
    pub envelope: Envelope,
    pub time: Millis,
}

/// A checked commit, ready to be written.
#[derive(Debug, Clone, Copy)]
pub struct CommitPlan<'a> {
    pub store: Id,
    /// The device that signed the index.
    pub device: Id,
    /// The version the commit was checked against.
    pub expected: u64,
    /// The version the commit creates.
    pub version: u64,
    pub commit: &'a Commit,
    pub now: Millis,
}

/// How a commit ended. Only `Written` changed anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitOutcome {
    Written,
    /// Another commit moved the store past the expected version first.
    VersionMoved,
    /// An uploaded object does not exceed the version stored for its
    /// identifier.
    StaleObjectVersion,
}

/// The storage of one organization's stores.
#[allow(async_fn_in_trait)]
pub trait OrgStorage {
    /// The head of `store` in `org`, or `None` for an unknown store.
    async fn store_head(&self, org: Id, store: Id) -> StorageResult<Option<StoreHead>>;

    /// The version and lookup object of `store` in `org`, or `None` for an
    /// unknown store.
    async fn store_lookup(&self, org: Id, store: Id) -> StorageResult<Option<StoreLookup>>;

    /// The index envelope of `store` at `version`.
    async fn index(&self, store: Id, version: u64) -> StorageResult<Option<Envelope>>;

    /// Every index version of `store`, oldest first.
    async fn index_versions(&self, store: Id) -> StorageResult<Vec<IndexVersion>>;

    /// One version of one object.
    async fn object(&self, store: Id, id: Id, version: u64) -> StorageResult<Option<SealedObject>>;

    /// The highest stored version of an object.
    async fn latest_object_version(&self, store: Id, id: Id) -> StorageResult<Option<u64>>;

    /// The highest stored version of every object of `store`.
    async fn latest_objects(&self, store: Id) -> StorageResult<Vec<SealedObject>>;

    /// Whether some version of an object was written after `time`.
    async fn object_written_after(&self, store: Id, id: Id, time: Millis) -> StorageResult<bool>;

    /// Writes a commit atomically: moves the store from `plan.expected` to
    /// `plan.version`, stores the objects, prunes versions beyond
    /// [`crate::stores::HISTORY`] and records the index version. Writes
    /// nothing unless it answers `Written`.
    async fn commit(&self, plan: CommitPlan<'_>) -> StorageResult<CommitOutcome>;

    /// The wrappings of `store` for `device`, oldest epoch first.
    async fn wrappings(&self, store: Id, device: Id) -> StorageResult<Vec<Wrapping>>;

    /// Whether `device` holds a wrapping of `store`'s keys of `epoch`, and
    /// whether that wrapping carries the data key.
    async fn held_wrapping(&self, store: Id, epoch: u64, device: Id)
    -> StorageResult<Option<bool>>;

    /// Stores wrappings of one epoch atomically, replacing a device's
    /// existing wrapping only when `replace` is set. Answers how many were
    /// stored.
    async fn put_wrappings(
        &self,
        store: Id,
        epoch: u64,
        uploader: Id,
        replace: bool,
        wrappings: &[WrappingUpload],
    ) -> StorageResult<usize>;

    /// The epoch chain links of `store`, oldest first.
    async fn chain(&self, store: Id) -> StorageResult<Vec<ChainLink>>;

    /// The chain link of `store` into `epoch`.
    async fn chain_link(&self, store: Id, epoch: u64) -> StorageResult<Option<ChainLink>>;

    /// Stores the chain link of `store` into `link.epoch`.
    async fn put_chain_link(&self, store: Id, link: &ChainLink) -> StorageResult<()>;

    /// The objects of `store` that `user` fetched, by the organization's
    /// audit events.
    async fn objects_read_by(&self, org: Id, user: Id, store: Id) -> StorageResult<BTreeSet<Id>>;
}
