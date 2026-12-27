// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Verifying one audit chain without I/O: the caller fetches, a
//! [`ChainVerifier`] checks.
//!
//! The caller feeds what the server answers in a fixed order: every
//! checkpoint, the chain's place in the latest audit tree head, the tree
//! heads since the pinned one, and the events page by page. The verifier
//! keeps the checkpoint payloads and a running hash, never the events, so a
//! long chain takes no more memory than a short one. The tree comes before
//! the events because the chain's leaf then names an event the server
//! already has when it answers the first page.

use std::collections::BTreeMap;

use crate::api::{AuditAnchor, CheckpointEntry};
use crate::checkpoint::{AuditEvent, CheckpointPayload, verify_chain};
use crate::encoding::{Hash, Id};
use crate::envelope::PublicKey;
use crate::log::OrgLog;
use crate::tree::{HeadChain, InclusionProof, TreeHead, TreeLeaf, TreePin, check_leaf};

/// The audit chain a verification covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chain {
    /// An organization's chain.
    Org(Id),
    /// The chain of a user's account, for what it did outside
    /// organizations.
    Account(Id),
    /// The operator's chain, for what belongs to no organization and no
    /// account. No device co-signs its checkpoints.
    Server,
}

impl Chain {
    /// The chain's name in the audit tree.
    #[must_use]
    pub fn name(&self) -> String {
        match self {
            Self::Org(org) => org.to_string(),
            Self::Account(user) => format!("account:{user}"),
            Self::Server => "server".into(),
        }
    }

    /// Checks that the checkpoint the server lists at `seq` is about this
    /// chain and position. With an organization's `log`, the membership log
    /// head the checkpoint names must be part of it.
    ///
    /// # Errors
    ///
    /// Fails for another chain or position and for an unknown log head.
    pub fn check_payload(
        &self,
        seq: u64,
        payload: &CheckpointPayload,
        log: Option<&OrgLog>,
    ) -> Result<(), Failure> {
        let same_chain = match self {
            Self::Org(org) => payload.org == Some(*org),
            Self::Account(_) => {
                payload.org.is_none() && payload.chain.as_deref() == Some(self.name().as_str())
            }
            Self::Server => {
                payload.org.is_none() && payload.chain.is_none() && payload.log_head.is_none()
            }
        };
        if !same_chain || payload.seq != seq {
            return Err(Failure::new(
                FailureKind::Checkpoint,
                format!("checkpoint {seq} names another chain or position"),
            ));
        }
        if let (Self::Org(_), Some(log)) = (self, log)
            && payload
                .log_head
                .is_none_or(|head| log.seq_of(&head).is_none())
        {
            return Err(Failure::new(
                FailureKind::Checkpoint,
                format!("checkpoint {seq} names a membership log head this client never saw"),
            ));
        }
        Ok(())
    }
}

/// Which check a verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureKind {
    /// A checkpoint is not the server's, is about something else, or
    /// contradicts the events.
    Checkpoint,
    /// A co-signature of a checkpoint is not by a device of the
    /// organization.
    Cosignature,
    /// Events are missing, altered or out of order.
    Chain,
    /// The audit tree contradicts the chain or what was pinned of it.
    Tree,
}

/// Why a verification failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct Failure {
    pub kind: FailureKind,
    /// An English diagnostic.
    pub message: String,
}

impl Failure {
    fn new(kind: FailureKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    fn of(kind: FailureKind) -> impl Fn(crate::Error) -> Self {
        move |error| Self::new(kind, error.to_string())
    }
}

/// What a verification covered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Events whose chain was recomputed.
    pub events: usize,
    /// Checkpoints whose server signature and hash matched.
    pub checkpoints: usize,
    /// Co-signatures by organization devices that verified, over every
    /// checkpoint the server returned.
    pub cosignatures: usize,
    /// The last verified event's sequence number and hash, to start from
    /// next time.
    pub last: Option<(u64, Hash)>,
    /// The sequence number of the latest audit tree head, `None` while the
    /// server has signed none.
    pub tree: Option<u64>,
    /// The chain's leaf in that tree head, `None` while the chain is
    /// younger than it.
    pub leaf: Option<TreeLeaf>,
    /// The tree head and leaf to hold the server to next time.
    pub pin: Option<TreePin>,
}

/// The tree heads a verification needs besides the latest one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heads {
    /// None: the latest tree head is enough.
    Latest,
    /// The ones after `since` up to and including `until`, oldest first,
    /// for [`ChainVerifier::heads`].
    Since { since: u64, until: u64 },
}

/// The step a [`ChainVerifier`] waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Checkpoints,
    Anchor,
    Heads,
    Events,
}

/// Verifies one audit chain from what a caller fetched.
///
/// Call [`checkpoints`](Self::checkpoints) and [`anchor`](Self::anchor)
/// once each, [`heads`](Self::heads) for every page `anchor` asks for,
/// [`tree_done`](Self::tree_done), [`events`](Self::events) for every page
/// from [`cursor`](Self::cursor) on, and [`finish`](Self::finish). A step
/// out of order fails, because skipping one would skip its checks, and
/// after a failure every further step repeats it.
///
/// Verification starts after `trusted` (a sequence number and hash from an
/// earlier run), or at the first event, or at the checkpoint just before
/// the first event the server still keeps after pruning.
#[derive(Debug)]
pub struct ChainVerifier {
    chain: Chain,
    server_key: PublicKey,
    trusted: Option<(u64, Hash)>,
    pinned_tree: Option<u64>,
    step: Step,
    failed: Option<Failure>,
    checkpoints: BTreeMap<u64, CheckpointPayload>,
    cosignatures: usize,
    heads: HeadChain,
    proof: Option<InclusionProof>,
    tree: Option<u64>,
    leaf: Option<TreeLeaf>,
    pin: Option<TreePin>,
    /// The hash of the event the leaf names, once it was verified.
    leaf_hash: Option<Hash>,
    first: Option<u64>,
    last: Option<(u64, Hash)>,
    events: usize,
    matched: usize,
}

impl ChainVerifier {
    /// A verification of `chain` against `server_key`, the checkpoint key
    /// pinned when the client joined, continuing the `trusted` point and
    /// the `pin` of an earlier run.
    #[must_use]
    pub fn new(
        chain: Chain,
        server_key: PublicKey,
        trusted: Option<(u64, Hash)>,
        pin: Option<TreePin>,
    ) -> Self {
        Self {
            chain,
            trusted,
            pinned_tree: pin.as_ref().map(|pin| pin.tree),
            step: Step::Checkpoints,
            failed: None,
            checkpoints: BTreeMap::new(),
            cosignatures: 0,
            heads: HeadChain::new(server_key.clone(), pin),
            server_key,
            proof: None,
            tree: None,
            leaf: None,
            pin: None,
            leaf_hash: None,
            first: None,
            last: trusted,
            events: 0,
            matched: 0,
        }
    }

    fn step<T>(
        &mut self,
        step: Step,
        check: impl FnOnce(&mut Self) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        if let Some(failure) = &self.failed {
            return Err(failure.clone());
        }
        let result = if self.step == step {
            check(self)
        } else {
            let kind = match step {
                Step::Checkpoints => FailureKind::Checkpoint,
                Step::Anchor | Step::Heads => FailureKind::Tree,
                Step::Events => FailureKind::Chain,
            };
            Err(Failure::new(kind, "the audit checks ran out of order"))
        };
        if let Err(failure) = &result {
            self.failed = Some(failure.clone());
        }
        result
    }

    /// Checks every checkpoint of the chain. With an organization's `log`,
    /// each must name a log head the log holds, and every co-signature must
    /// verify under the key of a device the log names.
    ///
    /// # Errors
    ///
    /// Fails when a signature, the chain, the position or the log head does
    /// not match.
    pub fn checkpoints(
        &mut self,
        entries: &[CheckpointEntry],
        log: Option<&OrgLog>,
    ) -> Result<(), Failure> {
        self.step(Step::Checkpoints, |this| {
            for entry in entries {
                let payload = entry
                    .checkpoint
                    .verify_server(&this.server_key)
                    .map_err(|_| {
                        Failure::new(
                            FailureKind::Checkpoint,
                            format!("checkpoint {} is not signed by the server", entry.seq),
                        )
                    })?;
                this.chain.check_payload(entry.seq, &payload, log)?;
                if let (Chain::Org(_), Some(log)) = (this.chain, log) {
                    this.cosignatures += check_cosignatures(entry, log)?;
                }
                if this.chain == Chain::Server && !entry.checkpoint.cosignatures.is_empty() {
                    return Err(unknown_cosigner(entry.seq));
                }
                this.checkpoints.insert(entry.seq, payload);
            }
            this.step = Step::Anchor;
            Ok(())
        })
    }

    /// Takes the latest tree head and the chain's proof, and answers which
    /// tree heads to fetch before [`tree_done`](Self::tree_done).
    ///
    /// # Errors
    ///
    /// Fails when the tree head is not signed by the server or contradicts
    /// the pinned one.
    pub fn anchor(&mut self, anchor: AuditAnchor) -> Result<Heads, Failure> {
        self.step(Step::Anchor, |this| {
            this.proof = anchor.proof;
            this.step = Step::Heads;
            let Some(latest) = anchor.head else {
                return Ok(Heads::Latest);
            };
            if let Some(since) = this.pinned_tree {
                let until = latest
                    .verify(&this.server_key)
                    .map_err(|_| {
                        Failure::new(
                            FailureKind::Tree,
                            "an audit tree head is not signed by the server",
                        )
                    })?
                    .seq;
                if until > since {
                    return Ok(Heads::Since { since, until });
                }
            }
            this.heads
                .push(&latest)
                .map_err(Failure::of(FailureKind::Tree))?;
            Ok(Heads::Latest)
        })
    }

    /// Checks a page of the tree heads [`anchor`](Self::anchor) asked for.
    ///
    /// # Errors
    ///
    /// Fails when a tree head is not signed by the server or does not
    /// continue the one before it.
    pub fn heads(&mut self, page: &[TreeHead]) -> Result<(), Failure> {
        self.step(Step::Heads, |this| {
            page.iter()
                .try_for_each(|head| this.heads.push(head))
                .map_err(Failure::of(FailureKind::Tree))
        })
    }

    /// Checks the chain's place in the last tree head and its progress
    /// since the pinned one.
    ///
    /// # Errors
    ///
    /// Fails when the server withholds tree heads, when the proof does not
    /// hold, and when the chain left the tree or moved back.
    pub fn tree_done(&mut self) -> Result<(), Failure> {
        self.step(Step::Heads, |this| {
            let anchor = this
                .heads
                .clone()
                .finish(&this.chain.name(), this.proof.as_ref())
                .map_err(Failure::of(FailureKind::Tree))?;
            this.tree = anchor.tree.map(|tree| tree.seq);
            this.leaf = anchor.leaf;
            this.pin = anchor.pin;
            this.leaf_hash = match (this.trusted, &this.leaf) {
                (Some((seq, hash)), Some(leaf)) if leaf.seq == seq => Some(hash),
                _ => None,
            };
            this.step = Step::Events;
            Ok(())
        })
    }

    /// The sequence number after which the next page of events starts.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.last.map_or(0, |(seq, _)| seq)
    }

    /// Checks the next page of events, which follows
    /// [`cursor`](Self::cursor).
    ///
    /// # Errors
    ///
    /// Fails when events are missing, altered or out of order, and when a
    /// checkpoint contradicts one.
    pub fn events(&mut self, page: &[AuditEvent]) -> Result<(), Failure> {
        self.step(Step::Events, |this| {
            let Some(first) = page.first() else {
                return Ok(());
            };
            let start = this.start_of(first.seq)?;
            let hash =
                verify_chain(start, first.seq, page).map_err(Failure::of(FailureKind::Chain))?;
            for event in page {
                if let Some(payload) = this.checkpoints.get(&event.seq) {
                    if payload.hash != event.hash {
                        return Err(Failure::new(
                            FailureKind::Checkpoint,
                            format!("checkpoint {} contradicts the events", event.seq),
                        ));
                    }
                    this.matched += 1;
                }
                if this.leaf.as_ref().is_some_and(|leaf| leaf.seq == event.seq) {
                    this.leaf_hash = Some(event.hash);
                }
            }
            this.first.get_or_insert(first.seq);
            this.last = page.last().map(|event| (event.seq, hash));
            this.events += page.len();
            Ok(())
        })
    }

    /// The hash the event `seq`, the first of a page, must follow.
    fn start_of(&self, seq: u64) -> Result<Hash, Failure> {
        if let Some((last, hash)) = self.last {
            return if last.checked_add(1) == Some(seq) {
                Ok(hash)
            } else if self.first.is_some() {
                Err(Failure::new(FailureKind::Chain, "audit sequence has a gap"))
            } else {
                Err(Failure::new(
                    FailureKind::Chain,
                    "events after the trusted point are missing",
                ))
            };
        }
        if seq == 1 {
            return Ok(Hash::default());
        }
        seq.checked_sub(1)
            .and_then(|before| self.checkpoints.get(&before))
            .map(|payload| payload.hash)
            .ok_or_else(|| {
                Failure::new(
                    FailureKind::Chain,
                    "no checkpoint vouches for the first kept event",
                )
            })
    }

    /// Checks the chain's leaf in the audit tree against the events, once
    /// every page was fed.
    ///
    /// # Errors
    ///
    /// Fails when the server withholds events the tree includes or the tree
    /// contradicts one.
    pub fn finish(mut self) -> Result<Verified, Failure> {
        self.step(Step::Events, |this| {
            if let Some(leaf) = &this.leaf {
                let from = this.trusted.map(|(seq, _)| seq).or(this.first);
                check_leaf(
                    leaf,
                    from.unwrap_or_default(),
                    this.last.unwrap_or_default(),
                    |_| this.leaf_hash,
                )
                .map_err(Failure::of(FailureKind::Tree))?;
            }
            Ok(())
        })?;
        Ok(Verified {
            events: self.events,
            checkpoints: if self.events == 0 {
                self.checkpoints.len()
            } else {
                self.matched
            },
            cosignatures: self.cosignatures,
            last: self.last,
            tree: self.tree,
            leaf: self.leaf,
            pin: self.pin,
        })
    }
}

fn unknown_cosigner(seq: u64) -> Failure {
    Failure::new(
        FailureKind::Cosignature,
        format!("checkpoint {seq} carries a co-signature by an unknown device"),
    )
}

/// Checks every co-signature of `entry` against the signing key the log
/// records for its device, revoked devices included: a device co-signs
/// while it is active, and its later revocation does not undo that.
fn check_cosignatures(entry: &CheckpointEntry, log: &OrgLog) -> Result<usize, Failure> {
    for cosignature in &entry.checkpoint.cosignatures {
        let device = log
            .state()
            .devices
            .get(&cosignature.device)
            .ok_or_else(|| unknown_cosigner(entry.seq))?;
        entry
            .checkpoint
            .verify_cosignature(cosignature.device, &device.record.signing_key)
            .map_err(|_| {
                Failure::new(
                    FailureKind::Cosignature,
                    format!("a co-signature of checkpoint {} does not verify", entry.seq),
                )
            })?;
    }
    Ok(entry.checkpoint.cosignatures.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::Checkpoint;
    use crate::composite::CompositeKey;
    use crate::encoding::Bytes;
    use crate::envelope::{Context, Signature, Signer, sign};
    use crate::rules::fixtures::Org;
    use crate::tree::{TreeHeadPayload, prove, root};

    /// A server's side of one organization's chain: its events, the
    /// checkpoints and tree heads it signed, and the key it signs with.
    struct World {
        org: Org,
        chain: Chain,
        key: CompositeKey,
        events: Vec<AuditEvent>,
        checkpoints: Vec<CheckpointEntry>,
        leaves: Vec<TreeLeaf>,
        heads: Vec<TreeHead>,
    }

    fn append(events: &mut Vec<AuditEvent>, count: u64) {
        for _ in 0..count {
            let seq = events.last().map_or(0, |event| event.seq) + 1;
            let mut event = AuditEvent {
                seq,
                time: 1000 + seq,
                org: None,
                actor_user: None,
                actor_device: None,
                session_kind: None,
                ip: None,
                user_agent: None,
                action: "object.read".into(),
                store: None,
                object: None,
                version: None,
                outcome: "ok".into(),
                detail: None,
                prev_hash: events.last().map_or_else(Hash::default, |event| event.hash),
                hash: Hash::default(),
            };
            event.hash = event.compute_hash();
            events.push(event);
        }
    }

    impl World {
        /// Ten events, checkpoints at 4 and 8, and one tree head at 9.
        fn new() -> Self {
            let org = Org::new();
            let chain = Chain::Org(org.log.state().org);
            let mut world = Self::of(org, chain);
            world.checkpoint(4);
            world.checkpoint(8);
            world.tree(9);
            world
        }

        fn of(org: Org, chain: Chain) -> Self {
            let mut events = Vec::new();
            append(&mut events, 10);
            Self {
                org,
                chain,
                key: CompositeKey::generate(),
                events,
                checkpoints: Vec::new(),
                leaves: Vec::new(),
                heads: Vec::new(),
            }
        }

        fn hash(&self, seq: u64) -> Hash {
            self.events[usize::try_from(seq).unwrap() - 1].hash
        }

        fn payload(&self, seq: u64) -> CheckpointPayload {
            let (org, chain, log_head) = match self.chain {
                Chain::Org(org) => (Some(org), None, Some(self.org.log.genesis_hash())),
                Chain::Account(_) => (None, Some(self.chain.name()), None),
                Chain::Server => (None, None, None),
            };
            CheckpointPayload {
                chain,
                org,
                seq,
                hash: self.hash(seq),
                log_head,
                time: 1,
            }
        }

        fn checkpoint(&mut self, seq: u64) {
            let payload = self.payload(seq);
            self.push_checkpoint(seq, &payload);
        }

        fn push_checkpoint(&mut self, seq: u64, payload: &CheckpointPayload) {
            let checkpoint = Checkpoint::sign(payload, &self.key).unwrap();
            self.checkpoints.push(CheckpointEntry { seq, checkpoint });
        }

        /// Signs a tree head whose leaf of this chain is the event `seq`,
        /// beside another chain's.
        fn tree(&mut self, seq: u64) {
            let hash = self.hash(seq);
            self.tree_of(Some((seq, hash)));
        }

        fn tree_of(&mut self, leaf: Option<(u64, Hash)>) {
            self.leaves = vec![TreeLeaf {
                chain: "zzz".into(),
                seq: 3,
                hash: Hash::of(b"other"),
            }];
            if let Some((seq, hash)) = leaf {
                self.leaves.insert(
                    0,
                    TreeLeaf {
                        chain: self.chain.name(),
                        seq,
                        hash,
                    },
                );
            }
            let payload = serde_json::to_vec(&TreeHeadPayload {
                seq: self.heads.len() as u64 + 1,
                time: 1,
                size: self.leaves.len() as u64,
                root: root(&self.leaves),
                prev: self
                    .heads
                    .last()
                    .map_or_else(Hash::default, TreeHead::digest),
            })
            .unwrap();
            self.heads.push(TreeHead {
                signature: Bytes(sign(Context::TreeHead, &payload, &self.key).unwrap()),
                payload: Bytes(payload),
            });
        }

        fn anchor(&self) -> AuditAnchor {
            let name = self.chain.name();
            let index = self.leaves.iter().position(|leaf| leaf.chain == name);
            AuditAnchor {
                head: self.heads.last().cloned(),
                proof: index.and_then(|index| prove(&self.leaves, index)),
            }
        }

        fn verifier(&self, trusted: Option<(u64, Hash)>, pin: Option<TreePin>) -> ChainVerifier {
            ChainVerifier::new(self.chain, Signer::public_key(&self.key), trusted, pin)
        }

        /// Verifies as a client does, with pages of `size` events and
        /// tree heads.
        fn verify_paged(
            &self,
            trusted: Option<(u64, Hash)>,
            pin: Option<TreePin>,
            size: usize,
        ) -> Result<Verified, Failure> {
            let mut verifier = self.verifier(trusted, pin);
            verifier.checkpoints(&self.checkpoints, Some(&self.org.log))?;
            if let Heads::Since { since, until } = verifier.anchor(self.anchor())? {
                assert_eq!(until, self.heads.len() as u64);
                for page in self.heads[usize::try_from(since).unwrap()..].chunks(size) {
                    verifier.heads(page)?;
                }
            }
            verifier.tree_done()?;
            let since = verifier.cursor();
            let events: Vec<_> = self
                .events
                .iter()
                .filter(|event| event.seq > since)
                .cloned()
                .collect();
            for page in events.chunks(size) {
                verifier.events(page)?;
                assert_eq!(verifier.cursor(), page.last().unwrap().seq);
            }
            verifier.finish()
        }

        fn verify(&self) -> Result<Verified, Failure> {
            self.verify_paged(None, None, 1000)
        }

        fn cosign(&mut self, index: usize, device: Id, key: &CompositeKey) {
            let checkpoint = &mut self.checkpoints[index].checkpoint;
            let signature =
                Signature::make(Context::Checkpoint, &checkpoint.payload.0, device, key).unwrap();
            checkpoint.cosignatures.push(signature);
        }
    }

    #[track_caller]
    fn refused<T: std::fmt::Debug>(result: Result<T, Failure>, kind: FailureKind, message: &str) {
        let failure = result.unwrap_err();
        assert_eq!(
            (failure.kind, failure.to_string().as_str()),
            (kind, message)
        );
    }

    #[test]
    fn an_intact_chain_verifies_alike_in_pages_of_any_size() {
        let mut world = World::new();
        let (device, key) = (world.org.device, world.org.key.clone());
        world.cosign(1, device, &key);
        let whole = world.verify().unwrap();
        assert_eq!(
            (whole.events, whole.checkpoints, whole.cosignatures),
            (10, 2, 1)
        );
        assert_eq!(whole.last, Some((10, world.hash(10))));
        assert_eq!(whole.tree, Some(1));
        assert_eq!(whole.leaf.as_ref().unwrap().seq, 9);
        assert_eq!(whole.pin.as_ref().unwrap().leaf, Some((9, world.hash(9))));
        for size in 1..=11 {
            assert_eq!(world.verify_paged(None, None, size).unwrap(), whole);
        }
    }

    #[test]
    fn a_trusted_point_and_pin_continue_and_allow_nothing_new() {
        let mut world = World::new();
        let first = world.verify().unwrap();
        let again = world
            .verify_paged(first.last, first.pin.clone(), 1000)
            .unwrap();
        assert_eq!((again.events, again.checkpoints), (0, 2));
        assert_eq!(again.last, first.last);
        assert_eq!(again.pin, first.pin);

        append(&mut world.events, 5);
        world.checkpoint(12);
        for seq in [10, 11, 14] {
            world.tree(seq);
        }
        let whole = world
            .verify_paged(first.last, first.pin.clone(), 1000)
            .unwrap();
        assert_eq!((whole.events, whole.checkpoints), (5, 1));
        assert_eq!(whole.tree, Some(4));
        assert_eq!(whole.pin.as_ref().unwrap().leaf, Some((14, world.hash(14))));
        for size in 1..=5 {
            assert_eq!(
                world
                    .verify_paged(first.last, first.pin.clone(), size)
                    .unwrap(),
                whole
            );
        }
        // A leaf at the trusted point itself is checked against its hash.
        let trusted = Some((14, Hash::of(b"other")));
        world.events.truncate(14);
        refused(
            world.verify_paged(trusted, None, 1000),
            FailureKind::Tree,
            "the audit tree contradicts the chain's events",
        );
    }

    #[test]
    fn an_empty_chain_verifies_until_the_tree_names_an_event() {
        let mut world = World::new();
        world.checkpoints.clear();
        world.events.clear();
        world.heads.clear();
        world.leaves.clear();
        let verified = world.verify().unwrap();
        assert_eq!(
            (verified.events, verified.last, verified.pin),
            (0, None, None)
        );
        world.tree_of(Some((1, Hash::of(b"first"))));
        refused(
            world.verify(),
            FailureKind::Tree,
            "the server withholds events the audit tree includes",
        );
    }

    #[test]
    fn a_pruned_chain_starts_at_the_checkpoint_before_it() {
        let mut world = World::new();
        world.events.drain(..4);
        assert_eq!(world.verify().unwrap().events, 6);
        world.events.drain(..1);
        refused(
            world.verify(),
            FailureKind::Chain,
            "no checkpoint vouches for the first kept event",
        );
        world.events[0].seq = 0;
        refused(
            world.verify(),
            FailureKind::Chain,
            "no checkpoint vouches for the first kept event",
        );
        // A leaf naming a pruned event is not checked.
        let mut world = World::new();
        world.tree(2);
        world.events.drain(..4);
        world.verify().unwrap();
    }

    #[test]
    fn missing_altered_and_reordered_events_fail() {
        let trusted = |world: &World| Some((3, world.hash(3)));
        let mut world = World::new();
        let point = trusted(&world);
        world.events.remove(3);
        refused(
            world.verify_paged(point, None, 1000),
            FailureKind::Chain,
            "events after the trusted point are missing",
        );
        for size in [1, 1000] {
            refused(
                world.verify_paged(None, None, size),
                FailureKind::Chain,
                "audit sequence has a gap",
            );
        }

        let mut world = World::new();
        world.events.swap(5, 6);
        refused(
            world.verify(),
            FailureKind::Chain,
            "audit sequence has a gap",
        );

        let mut world = World::new();
        world.events[5].outcome = "denied".into();
        refused(
            world.verify(),
            FailureKind::Chain,
            "audit event was altered",
        );

        let mut world = World::new();
        world.events[5].outcome = "denied".into();
        world.events[5].hash = world.events[5].compute_hash();
        for size in [1, 1000] {
            refused(
                world.verify_paged(None, None, size),
                FailureKind::Chain,
                "audit chain is broken",
            );
        }
    }

    #[test]
    fn checkpoints_must_be_the_servers_and_about_this_chain() {
        let mut world = World::new();
        let payload = world.payload(4);
        world.checkpoints[0].checkpoint =
            Checkpoint::sign(&payload, &CompositeKey::generate()).unwrap();
        refused(
            world.verify(),
            FailureKind::Checkpoint,
            "checkpoint 4 is not signed by the server",
        );

        let another = "checkpoint 4 names another chain or position";
        let edits: [fn(&mut CheckpointPayload); 3] = [
            |payload| payload.org = Some(Id::random()),
            |payload| payload.org = None,
            |payload| payload.seq = 5,
        ];
        for edit in edits {
            let mut world = World::new();
            let mut payload = world.payload(4);
            edit(&mut payload);
            world.checkpoints.clear();
            world.push_checkpoint(4, &payload);
            refused(world.verify(), FailureKind::Checkpoint, another);
        }

        for log_head in [None, Some(Hash::of(b"unknown"))] {
            let mut world = World::new();
            let mut payload = world.payload(4);
            payload.log_head = log_head;
            world.checkpoints.clear();
            world.push_checkpoint(4, &payload);
            refused(
                world.verify(),
                FailureKind::Checkpoint,
                "checkpoint 4 names a membership log head this client never saw",
            );
            // Without a log there is nothing to compare the head with.
            let mut verifier = world.verifier(None, None);
            verifier.checkpoints(&world.checkpoints, None).unwrap();
        }

        let mut world = World::new();
        let mut payload = world.payload(6);
        payload.hash = Hash::of(b"other");
        world.push_checkpoint(6, &payload);
        refused(
            world.verify(),
            FailureKind::Checkpoint,
            "checkpoint 6 contradicts the events",
        );
    }

    #[test]
    fn an_account_chain_verifies_and_refuses_an_organizations_checkpoint() {
        let chain = Chain::Account(Id::random());
        let mut world = World::of(Org::new(), chain);
        world.checkpoint(5);
        world.tree(10);
        let verified = world.verify().unwrap();
        assert_eq!((verified.events, verified.checkpoints), (10, 1));
        assert_eq!(verified.leaf.unwrap().chain, chain.name());

        let another = "checkpoint 7 names another chain or position";
        let edits: [fn(&mut CheckpointPayload); 3] = [
            |payload| payload.org = Some(Id::random()),
            |payload| payload.chain = None,
            |payload| payload.chain = Some(Chain::Account(Id::random()).name()),
        ];
        for edit in edits {
            let mut payload = world.payload(7);
            edit(&mut payload);
            world.checkpoints.truncate(1);
            world.push_checkpoint(7, &payload);
            refused(world.verify(), FailureKind::Checkpoint, another);
        }
    }

    #[test]
    fn the_operator_chain_verifies_and_refuses_other_chains_checkpoints_and_cosignatures() {
        let mut world = World::of(Org::new(), Chain::Server);
        world.checkpoint(5);
        world.tree(10);
        let verified = world.verify().unwrap();
        assert_eq!((verified.events, verified.checkpoints), (10, 1));
        assert_eq!(verified.leaf.unwrap().chain, "server");

        let edits: [fn(&mut CheckpointPayload); 4] = [
            |payload| payload.org = Some(Id::random()),
            |payload| payload.chain = Some("server".into()),
            |payload| payload.log_head = Some(Hash::default()),
            |payload| payload.seq += 1,
        ];
        for edit in edits {
            let mut payload = world.payload(7);
            edit(&mut payload);
            world.checkpoints.truncate(1);
            world.push_checkpoint(7, &payload);
            refused(
                world.verify(),
                FailureKind::Checkpoint,
                "checkpoint 7 names another chain or position",
            );
        }

        world.checkpoints.truncate(1);
        let device = world.org.device;
        world.cosign(0, device, &CompositeKey::generate());
        refused(
            world.verify(),
            FailureKind::Cosignature,
            "checkpoint 5 carries a co-signature by an unknown device",
        );
    }

    #[test]
    fn cosignatures_must_be_by_devices_of_the_organization() {
        let mut world = World::new();
        world.cosign(0, Id::random(), &CompositeKey::generate());
        refused(
            world.verify(),
            FailureKind::Cosignature,
            "checkpoint 4 carries a co-signature by an unknown device",
        );
        let mut world = World::new();
        let device = world.org.device;
        world.cosign(1, device, &CompositeKey::generate());
        refused(
            world.verify(),
            FailureKind::Cosignature,
            "a co-signature of checkpoint 8 does not verify",
        );
    }

    #[test]
    fn the_leaf_must_match_the_events() {
        let mut world = World::new();
        world.events.truncate(8);
        refused(
            world.verify(),
            FailureKind::Tree,
            "the server withholds events the audit tree includes",
        );
        let mut world = World::new();
        world.tree_of(Some((6, Hash::of(b"other"))));
        for size in [1, 1000] {
            refused(
                world.verify_paged(None, None, size),
                FailureKind::Tree,
                "the audit tree contradicts the chain's events",
            );
        }
    }

    #[test]
    fn the_tree_must_continue_the_pin() {
        let mut world = World::new();
        let pin = world.verify().unwrap().pin;
        let check = |world: &World| world.verify_paged(None, pin.clone(), 1000);

        world.tree(7);
        refused(
            check(&world),
            FailureKind::Tree,
            "the audit tree rolled the chain back behind the pinned head",
        );
        world.tree_of(None);
        refused(
            check(&world),
            FailureKind::Tree,
            "the audit tree head omits the chain",
        );

        // The server forgets every tree head.
        world.heads.clear();
        world.leaves.clear();
        refused(
            check(&world),
            FailureKind::Tree,
            "the server withholds the audit tree heads",
        );
        // It starts over with another first one, and continues that.
        world.tree(10);
        refused(
            check(&world),
            FailureKind::Tree,
            "the audit tree head contradicts the pinned one",
        );
        world.tree(10);
        for size in [1, 1000] {
            refused(
                world.verify_paged(None, pin.clone(), size),
                FailureKind::Tree,
                "the audit tree heads do not continue the pinned one",
            );
        }
        // The heads it was asked for never arrive.
        let mut verifier = world.verifier(None, pin.clone());
        verifier.checkpoints(&[], None).unwrap();
        assert_eq!(
            verifier.anchor(world.anchor()).unwrap(),
            Heads::Since { since: 1, until: 2 }
        );
        refused(
            verifier.tree_done(),
            FailureKind::Tree,
            "the server withholds the audit tree heads",
        );
    }

    #[test]
    fn tree_heads_must_be_signed_by_the_server() {
        let mut world = World::new();
        let pin = world.verify().unwrap().pin;
        world.tree(10);
        let unsigned = "an audit tree head is not signed by the server";
        world.heads[1].signature = world.heads[0].signature.clone();
        for pin in [None, pin] {
            refused(
                world.verify_paged(None, pin, 1000),
                FailureKind::Tree,
                unsigned,
            );
        }
    }

    #[test]
    fn a_skipped_step_fails_and_a_failure_stays() {
        let world = World::new();
        let out_of_order = "the audit checks ran out of order";
        let mut verifier = world.verifier(None, None);
        refused(
            verifier.anchor(world.anchor()),
            FailureKind::Tree,
            out_of_order,
        );
        refused(
            verifier.checkpoints(&world.checkpoints, None),
            FailureKind::Tree,
            out_of_order,
        );

        let mut verifier = world.verifier(None, None);
        verifier.checkpoints(&world.checkpoints, None).unwrap();
        verifier.anchor(world.anchor()).unwrap();
        refused(
            verifier.events(&world.events),
            FailureKind::Chain,
            out_of_order,
        );
        refused(verifier.finish(), FailureKind::Chain, out_of_order);
    }
}
