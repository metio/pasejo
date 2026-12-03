// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of the hash-chained audit trail, its checkpoints, the audit
//! tree over its chains and the positions of the sinks that export it.

use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::tree::{TreeHead, TreeLeaf};
use pasejo_protocol::{Hash, Millis};

use super::StorageResult;
use crate::error::ApiResult;

/// The head of an audit chain: its last event and its last checkpoint. A
/// chain without events has sequence number 0, the zero hash and no
/// checkpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: Hash,
    pub checkpoint_seq: u64,
}

/// A checkpoint ready to be stored, without co-signatures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewCheckpoint {
    pub seq: u64,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
    /// The ML-DSA-65 half of a hybrid server signature.
    pub ml_dsa_signature: Option<Vec<u8>>,
    pub time: Millis,
}

/// An event sealed onto the head of its chain, and the checkpoint it
/// makes due.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEvent {
    pub event: AuditEvent,
    pub checkpoint: Option<NewCheckpoint>,
}

/// The storage of the audit chains (one per organization, one per account
/// and the operator's) and of the audit tree over their heads.
#[allow(async_fn_in_trait)]
pub trait AuditStorage {
    /// Appends one event atomically: reads the chain's head, hands it to
    /// `seal`, and stores the sealed event, the new head and the
    /// checkpoint `seal` made due. Writes nothing when `seal` fails.
    async fn append_audit<F>(&self, chain: &str, seal: F) -> StorageResult<AuditEvent>
    where
        F: FnOnce(AuditHead) -> StorageResult<SealedEvent>;

    /// The chains with events after their last checkpoint and no
    /// checkpoint after `cutoff`.
    async fn chains_due(&self, cutoff: Millis) -> StorageResult<Vec<String>>;

    /// Stores the checkpoint `checkpoint` makes of the chain's head,
    /// atomically with reading the head. Answers whether it wrote one.
    async fn checkpoint_head<F>(&self, chain: &str, checkpoint: F) -> StorageResult<bool>
    where
        F: FnOnce(AuditHead) -> StorageResult<Option<NewCheckpoint>>;

    /// Every chain with events.
    async fn audit_chains(&self) -> StorageResult<Vec<String>>;

    /// Events of `chain` after `since`, oldest first, at most `limit`.
    async fn audit_events(
        &self,
        chain: &str,
        since: u64,
        limit: u64,
    ) -> StorageResult<Vec<AuditEvent>>;

    /// Checkpoints of `chain` after `since`, oldest first, with their
    /// sequence numbers.
    async fn checkpoints(&self, chain: &str, since: u64) -> StorageResult<Vec<(u64, Checkpoint)>>;

    /// The sequence numbers of the checkpoints of `chain` that carry no
    /// co-signature, oldest first.
    async fn uncosigned_checkpoints(&self, chain: &str) -> StorageResult<Vec<u64>>;

    /// Changes the co-signatures of one checkpoint atomically: `update`
    /// gets the payload and the stored co-signatures. Answers `false` for
    /// an unknown checkpoint, and writes nothing when `update` fails.
    async fn update_cosignatures<F>(&self, chain: &str, seq: u64, update: F) -> ApiResult<bool>
    where
        F: FnOnce(&[u8], &mut Vec<Signature>) -> ApiResult<()>;

    /// Removes the events of `chain` older than `before` up to the last
    /// checkpoint written before `before`, and the checkpoints before that
    /// one. Answers how many events it removed.
    async fn prune_audit(&self, chain: &str, before: Millis) -> StorageResult<u64>;

    /// Signs the next tree head atomically: reads the latest tree head and
    /// the head of every chain as a leaf, sorted with
    /// [`crate::audit::sort_leaves`], hands both to `seal`, and stores the
    /// tree head it answers together with its leaves, which replace the
    /// previous tree's. Answers whether it stored one; writes nothing when
    /// `seal` answers `None` or fails.
    async fn sign_tree<F>(&self, seal: F) -> StorageResult<bool>
    where
        F: FnOnce(Option<TreeHead>, Vec<TreeLeaf>) -> StorageResult<Option<TreeHead>>;

    /// The latest tree head and its leaves in tree order, `None` before
    /// the first.
    async fn latest_tree(&self) -> StorageResult<Option<(TreeHead, Vec<TreeLeaf>)>>;

    /// Tree heads numbered after `since` up to `until`, oldest first, at
    /// most `limit`.
    async fn tree_heads(&self, since: u64, until: u64, limit: u64) -> StorageResult<Vec<TreeHead>>;

    /// The last sequence number of `chain` that `sink` delivered.
    async fn sink_position(&self, sink: &str, chain: &str) -> StorageResult<Option<u64>>;

    async fn set_sink_position(&self, sink: &str, chain: &str, seq: u64) -> StorageResult<()>;
}
