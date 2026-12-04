// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage an organization's export reads beyond the other traits, and
//! the atomic write that imports an archive.

use pasejo_protocol::api::Wrapping;
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::store::SealedObject;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use super::StorageResult;
use crate::export::OrgArchive;

/// One kept version of an object and when the server stored it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredObject {
    pub object: SealedObject,
    pub created: Millis,
}

/// One wrapping and the device that uploaded it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredWrapping {
    pub wrapping: Wrapping,
    pub uploaded_by: Id,
}

/// A user record with the identity it signs in as. Sessions, passkeys and
/// recovery codes are not part of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: Id,
    pub issuer: String,
    pub subject: String,
    pub email: String,
    pub name: String,
    pub machine: bool,
    pub active: bool,
    pub created: Millis,
}

/// A checkpoint of an imported chain, signed again by the importing
/// server. The payload and the co-signatures stay as exported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedCheckpoint {
    pub seq: u64,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
    /// The ML-DSA-65 half of the signature when the importing server's
    /// checkpoint key is hybrid.
    pub ml_dsa_signature: Option<Vec<u8>>,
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
