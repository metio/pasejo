// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage an organization's export reads beyond the other traits, and
//! the atomic write that imports an archive.

pub use pasejo_protocol::archive::{StoredObject, StoredWrapping, UserRecord};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::{Id, Millis};

use super::StorageResult;
use crate::export::OrgArchive;
use crate::plans::PlanRecord;

/// A checkpoint of an imported chain, signed again by the importing
/// server. The payload and the co-signatures stay as exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedCheckpoint {
    pub seq: u64,
    pub payload: Vec<u8>,
    /// The importing server's composite signature over `payload`.
    pub signature: Vec<u8>,
    pub cosignatures: Vec<Signature>,
    pub time: Millis,
}

/// A verified archive ready to be written.
#[derive(Debug, Clone, Copy)]
pub struct ImportPlan<'a> {
    pub archive: &'a OrgArchive,
    /// The archive's checkpoints, oldest first, signed with this server's
    /// checkpoint key.
    pub checkpoints: &'a [ImportedCheckpoint],
    /// The plan record the organization starts with; without one it is
    /// unlimited.
    pub record: Option<&'a PlanRecord>,
}

/// How an import ended. Only `Imported` wrote anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportOutcome {
    Imported,
    /// The organization, or an audit chain under its identifier, exists.
    OrgExists,
    /// A store of the archive exists.
    StoreExists(Id),
    /// A user of the archive exists with another identity, or the
    /// identity belongs to another user.
    UserConflict(Id),
}

/// What an export reads and an import writes beyond the other traits.
#[allow(async_fn_in_trait)]
pub trait ArchiveStorage {
    /// Every kept version of every object of `store`, by identifier and
    /// version.
    async fn object_versions(&self, store: Id) -> StorageResult<Vec<StoredObject>>;

    /// Every wrapping of `store`, by epoch and device.
    async fn store_wrappings(&self, store: Id) -> StorageResult<Vec<StoredWrapping>>;

    /// The records of those `users` that exist.
    async fn user_records(&self, users: &[Id]) -> StorageResult<Vec<UserRecord>>;

    /// Writes an organization and everything of it atomically. Writes
    /// nothing unless it answers `Imported`. Users that exist with the same
    /// identity are kept as they are.
    async fn import_org(&self, plan: ImportPlan<'_>) -> StorageResult<ImportOutcome>;
}
