// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the hash-chained audit trail and the audit tree over it.
//!
//! Every organization has a chain of its own, and so does every account for
//! the events outside any organization that a person or machine caused,
//! such as sign-ins. Events naming neither go to the operator's chain,
//! `server`. At intervals the server signs a tree head over the heads of
//! all chains (see [`pasejo_protocol::tree`]), so a tenant verifies its own
//! chain and its place in the tree without seeing anybody else's events.

use std::str::FromStr;

use pasejo_protocol::checkpoint::{AuditEvent, CheckpointPayload};
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::envelope::{
    Context, PublicKeys, Signature, Signer, try_sign, verify_signature,
};
use pasejo_protocol::tree::{InclusionProof, TreeHead, TreeHeadPayload, TreeLeaf, prove, root};
use pasejo_protocol::{Hash, Id, Millis};

use crate::error::ApiResult;
use crate::storage::{
    AuditHead, AuditStorage, NewCheckpoint, SealedEvent, StorageError, StorageResult,
};

/// The operator's chain: events that name neither an organization nor an
/// account, such as refused anonymous requests and break-glass sessions.
pub const SERVER_CHAIN: &str = "server";

/// The prefix of an account's chain name, followed by the user identifier.
pub const ACCOUNT_PREFIX: &str = "account:";

/// The chain an organization's events belong to; the operator's for none.
#[must_use]
pub fn chain(org: Option<Id>) -> String {
    org.map_or_else(|| SERVER_CHAIN.to_owned(), |org| org.to_string())
}

/// The chain of an account's events outside organizations.
#[must_use]
pub fn account_chain(user: Id) -> String {
    format!("{ACCOUNT_PREFIX}{user}")
}

/// The chain an event goes to: its organization's, else the account of the
/// user who caused it, else the operator's.
#[must_use]
pub fn route(org: Option<Id>, user: Option<Id>) -> String {
    match (org, user) {
        (Some(org), _) => org.to_string(),
        (None, Some(user)) => account_chain(user),
        (None, None) => SERVER_CHAIN.to_owned(),
    }
}

/// The organization whose chain `chain` is; `None` for account chains and
/// the operator's.
#[must_use]
pub fn chain_org(chain: &str) -> Option<Id> {
    Id::from_str(chain).ok()
}

/// An event before the chain assigns its sequence number and hashes.
#[derive(Debug, Clone, Default)]
pub struct Event {
    pub org: Option<Id>,
    pub action: String,
    pub store: Option<Id>,
    pub object: Option<Id>,
    pub version: Option<u64>,
    pub outcome: &'static str,
    pub detail: Option<String>,
    /// The actor when no request carries one, such as SCIM changes.
    pub user: Option<Id>,
}

impl Event {
    pub fn ok(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: "ok",
            ..Self::default()
        }
    }

    pub fn denied(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: "denied",
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn org(mut self, org: Id) -> Self {
        self.org = Some(org);
        self
    }

    #[must_use]
    pub const fn store(mut self, store: Id) -> Self {
        self.store = Some(store);
        self
    }

    #[must_use]
    pub const fn object(mut self, object: Id, version: u64) -> Self {
        self.object = Some(object);
        self.version = Some(version);
        self
    }

    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub const fn user(mut self, user: Id) -> Self {
        self.user = Some(user);
        self
    }

    /// The chain this event goes to when `origin` caused it.
    #[must_use]
    pub fn chain(&self, origin: &Origin) -> String {
        route(self.org, self.user.or(origin.user))
    }
}

/// Who caused an event and from where: the request's actor and client.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub user: Option<Id>,
    pub device: Option<Id>,
    pub session_kind: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// What sealing an event needs besides the event: the time, the head of
/// the organization's membership log, and the checkpoint key and interval.
pub struct Sealer<'a, S: Signer + ?Sized> {
    pub now: Millis,
    pub log_head: Option<Hash>,
    /// A checkpoint is due once this many events follow the last one.
    pub checkpoint_every: u64,
    pub key: &'a S,
}

impl<S: Signer + ?Sized> Sealer<'_, S> {
    /// Chains `event` onto `head` and adds the checkpoint it makes due.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn seal(
        &self,
        head: AuditHead,
        event: Event,
        origin: Origin,
    ) -> Result<SealedEvent, pasejo_protocol::Error> {
        let seq = head.seq + 1;
        let chain = event.chain(&origin);
        let mut sealed = AuditEvent {
            seq,
            time: self.now,
            org: event.org,
            actor_user: event.user.or(origin.user),
            actor_device: origin.device,
            session_kind: origin.session_kind,
            ip: origin.ip,
            user_agent: origin.user_agent,
            action: event.action,
            store: event.store,
            object: event.object,
            version: event.version,
            outcome: event.outcome.to_owned(),
            detail: event.detail,
            prev_hash: head.hash,
            hash: Hash::default(),
        };
        sealed.hash = sealed.compute_hash();
        let checkpoint = if seq - head.checkpoint_seq >= self.checkpoint_every {
            Some(self.checkpoint(&chain, seq, sealed.hash)?)
        } else {
            None
        };
        Ok(SealedEvent {
            event: sealed,
            checkpoint,
        })
    }

    /// The signed checkpoint of `chain` at `seq` with `hash`.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn checkpoint(
        &self,
        chain: &str,
        seq: u64,
        hash: Hash,
    ) -> Result<NewCheckpoint, pasejo_protocol::Error> {
        let payload = serde_json::to_vec(&CheckpointPayload {
            chain: chain.starts_with(ACCOUNT_PREFIX).then(|| chain.to_owned()),
            org: chain_org(chain),
            seq,
            hash,
            log_head: self.log_head,
            time: self.now,
        })?;
        let signature = try_sign(Context::Checkpoint, &payload, self.key)?;
        Ok(NewCheckpoint {
            seq,
            payload,
            signature: signature.ed25519,
            ml_dsa_signature: signature.ml_dsa,
            time: self.now,
        })
    }

    /// The checkpoint of a chain's head when events follow its last
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn checkpoint_head(
        &self,
        chain: &str,
        head: AuditHead,
    ) -> Result<Option<NewCheckpoint>, pasejo_protocol::Error> {
        if head.seq > head.checkpoint_seq {
            self.checkpoint(chain, head.seq, head.hash).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// What signing a tree head needs: the time, the interval between tree
/// heads and the checkpoint key.
pub struct TreeSealer<'a, S: Signer + ?Sized> {
    pub now: Millis,
    /// A tree head is due once the latest is this old and a chain moved.
    pub interval: Millis,
    pub key: &'a S,
}

impl<S: Signer + ?Sized> TreeSealer<'_, S> {
    /// The tree head over `leaves` following `previous`, the latest stored
    /// one. None is due while there is no chain, while the latest tree head
    /// is younger than the interval, or when no chain moved since; the
    /// first one is due at once.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign or `previous` does not
    /// parse.
    pub fn seal(
        &self,
        previous: Option<&TreeHead>,
        leaves: &[TreeLeaf],
    ) -> Result<Option<TreeHead>, pasejo_protocol::Error> {
        if leaves.is_empty() {
            return Ok(None);
        }
        let top = root(leaves);
        let (seq, prev) = match previous {
            Some(head) => {
                let payload: TreeHeadPayload = serde_json::from_slice(&head.payload.0)?;
                let unchanged = payload.root == top && payload.size == leaves.len() as u64;
                if unchanged || self.now.saturating_sub(payload.time) < self.interval {
                    return Ok(None);
                }
                (payload.seq + 1, head.digest())
            }
            None => (1, Hash::default()),
        };
        let payload = serde_json::to_vec(&TreeHeadPayload {
            seq,
            time: self.now,
            size: leaves.len() as u64,
            root: top,
            prev,
        })?;
        // A tree head carries a classic signature by the Ed25519 half of the
        // checkpoint key; clients verify it against that half alone.
        let signature = self
            .key
            .sign_message(&Context::TreeHead.message(&payload))?;
        Ok(Some(TreeHead {
            payload: Bytes(payload),
            signature: Fixed(signature),
        }))
    }
}

/// Puts the heads of the chains in tree order: by name, as bytes.
pub fn sort_leaves(leaves: &mut [TreeLeaf]) {
    leaves.sort_by(|a, b| a.chain.as_bytes().cmp(b.chain.as_bytes()));
}

/// The inclusion proof of `chain`'s leaf among `leaves`, which are in tree
/// order; `None` when the tree holds no leaf of it.
#[must_use]
pub fn proof_for(leaves: &[TreeLeaf], chain: &str) -> Option<InclusionProof> {
    let index = leaves
        .binary_search_by(|leaf| leaf.chain.as_bytes().cmp(chain.as_bytes()))
        .ok()?;
    prove(leaves, index)
}

/// Adds `signature` to a checkpoint's co-signatures after verifying it over
/// `payload` with the device's keys, replacing an earlier one of the same
/// device.
///
/// # Errors
///
/// Fails with `bad_request` when the signature does not verify.
pub fn add_cosignature(
    payload: &[u8],
    cosignatures: &mut Vec<Signature>,
    signature: Signature,
    keys: &PublicKeys,
) -> ApiResult<()> {
    verify_signature(Context::Checkpoint, payload, keys, &signature)?;
    cosignatures.retain(|existing| existing.device != signature.device);
    cosignatures.push(signature);
    Ok(())
}

/// Whether an event raises an alert at the sinks: a successful sign-in that
/// needs neither the identity provider nor a passkey (break-glass or a paper
/// device).
#[must_use]
pub fn is_alert(event: &AuditEvent) -> bool {
    event.outcome == "ok" && matches!(event.action.as_str(), "break-glass.login" | "auth.paper")
}

/// Checkpoints `chain` when events follow its last checkpoint, reading the
/// head and storing the checkpoint atomically. Answers whether it wrote
/// one.
///
/// # Errors
///
/// Fails when the storage does or the checkpoint key cannot sign.
pub async fn checkpoint_chain<A, S>(
    storage: &A,
    chain: &str,
    sealer: &Sealer<'_, S>,
) -> StorageResult<bool>
where
    A: AuditStorage,
    S: Signer + ?Sized,
{
    storage
        .checkpoint_head(chain, |head| {
            sealer
                .checkpoint_head(chain, head)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await
}

/// The time before which audit events are pruned when they are kept for
/// `days` days.
#[must_use]
pub const fn retention_cutoff(now: Millis, days: u64) -> Millis {
    now.saturating_sub(days.saturating_mul(86_400_000))
}

/// Prunes every chain of `storage` to `before`, keeping each chain
/// verifiable from the last checkpoint before the cut. Answers how many
/// events it removed.
///
/// # Errors
///
/// Fails when the storage does.
pub async fn prune_chains<A: AuditStorage>(storage: &A, before: Millis) -> StorageResult<u64> {
    let mut removed = 0;
    for chain in storage.audit_chains().await? {
        removed += storage.prune_audit(&chain, before).await?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use pasejo_protocol::checkpoint::{Checkpoint, verify_chain};
    use pasejo_protocol::encoding::{Bytes, Fixed};
    use pasejo_protocol::envelope::sign;
    use rand_core::OsRng;

    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    fn sealer(key: &SigningKey, every: u64) -> Sealer<'_, SigningKey> {
        Sealer {
            now: NOW,
            log_head: Some(Hash([7; 32])),
            checkpoint_every: every,
            key,
        }
    }

    #[test]
    fn events_go_to_their_organization_then_their_account_then_the_operator() {
        let org = Id([1; 16]);
        let user = Id([2; 16]);
        let origin = Origin {
            user: Some(user),
            ..Origin::default()
        };
        assert_eq!(Event::ok("a").org(org).chain(&origin), org.to_string());
        assert_eq!(Event::ok("a").chain(&origin), account_chain(user));
        assert_eq!(
            Event::ok("a").user(Id([3; 16])).chain(&Origin::default()),
            account_chain(Id([3; 16]))
        );
        assert_eq!(Event::ok("a").chain(&Origin::default()), SERVER_CHAIN);
        assert_eq!(chain_org(&account_chain(user)), None);
    }

    #[test]
    fn account_checkpoints_name_their_chain() {
        let key = SigningKey::generate(&mut OsRng);
        let user = Id::random();
        let origin = Origin {
            user: Some(user),
            ..Origin::default()
        };
        let sealed = sealer(&key, 1)
            .seal(AuditHead::default(), Event::ok("auth.session"), origin)
            .unwrap();
        let checkpoint = sealed.checkpoint.unwrap();
        let payload: CheckpointPayload = serde_json::from_slice(&checkpoint.payload).unwrap();
        assert_eq!(payload.chain, Some(account_chain(user)));
        assert_eq!(payload.org, None);
        let operator = sealer(&key, 1)
            .checkpoint(SERVER_CHAIN, 1, Hash::default())
            .unwrap();
        let text = String::from_utf8(operator.payload).unwrap();
        assert!(!text.contains("chain"), "{text}");
    }

    fn leaves(names: &[&str]) -> Vec<TreeLeaf> {
        let mut leaves: Vec<TreeLeaf> = names
            .iter()
            .map(|name| TreeLeaf {
                chain: (*name).to_owned(),
                seq: 1,
                hash: Hash::of(name.as_bytes()),
            })
            .collect();
        sort_leaves(&mut leaves);
        leaves
    }

    #[test]
    fn tree_heads_are_due_after_the_interval_when_a_chain_moved() {
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().to_bytes();
        let tree = leaves(&["server", "account:b", "0f"]);
        let at = |now| TreeSealer {
            now,
            interval: 1_000,
            key: &key,
        };
        assert!(at(NOW).seal(None, &[]).unwrap().is_none());
        let first = at(NOW).seal(None, &tree).unwrap().unwrap();
        let payload = first.verify(&public).unwrap();
        assert_eq!((payload.seq, payload.size), (1, 3));
        assert_eq!(payload.prev, Hash::default());
        assert_eq!(payload.root, root(&tree));
        // Nothing moved.
        assert!(at(NOW + 5_000).seal(Some(&first), &tree).unwrap().is_none());
        let mut moved = tree.clone();
        moved[0].seq = 2;
        // Too early.
        assert!(at(NOW + 999).seal(Some(&first), &moved).unwrap().is_none());
        let second = at(NOW + 1_000).seal(Some(&first), &moved).unwrap().unwrap();
        let payload = second.verify(&public).unwrap();
        assert_eq!(payload.seq, 2);
        assert_eq!(payload.prev, first.digest());
        // A new chain moves the tree too.
        let grown = leaves(&["server", "account:b", "0f", "account:a"]);
        assert!(
            at(NOW + 2_000)
                .seal(Some(&second), &grown)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn proofs_are_found_by_chain_name() {
        let tree = leaves(&["server", "account:b", "0f", "account:a"]);
        let proof = proof_for(&tree, "account:b").unwrap();
        assert_eq!(proof.leaf.chain, "account:b");
        pasejo_protocol::tree::verify_inclusion(&proof, 4, &root(&tree)).unwrap();
        assert!(proof_for(&tree, "account:c").is_none());
    }

    #[test]
    fn chains_are_named_after_organizations() {
        let org = Id([1; 16]);
        assert_eq!(chain(Some(org)), org.to_string());
        assert_eq!(chain(None), SERVER_CHAIN);
        assert_eq!(chain_org(&chain(Some(org))), Some(org));
        assert_eq!(chain_org(SERVER_CHAIN), None);
    }

    #[test]
    fn sealed_events_extend_the_chain() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let user = Id::random();
        let origin = Origin {
            user: Some(user),
            ip: Some("192.0.2.1".into()),
            ..Origin::default()
        };
        let first = sealer
            .seal(AuditHead::default(), Event::ok("a"), origin.clone())
            .unwrap();
        assert!(first.checkpoint.is_none());
        let head = AuditHead {
            seq: first.event.seq,
            hash: first.event.hash,
            checkpoint_seq: 0,
        };
        let second = sealer
            .seal(head, Event::denied("b").user(Id::random()), origin)
            .unwrap();
        assert_eq!(first.event.actor_user, Some(user));
        assert_ne!(second.event.actor_user, Some(user));
        assert_eq!(second.event.outcome, "denied");
        let events = [first.event, second.event];
        assert_eq!(
            verify_chain(Hash::default(), 1, &events).unwrap(),
            events[1].hash
        );
    }

    #[test]
    fn a_checkpoint_is_due_after_the_configured_number_of_events() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 2);
        let org = Id::random();
        let head = AuditHead {
            seq: 1,
            hash: Hash([3; 32]),
            checkpoint_seq: 0,
        };
        let sealed = sealer
            .seal(head, Event::ok("a").org(org), Origin::default())
            .unwrap();
        let checkpoint = sealed.checkpoint.unwrap();
        assert_eq!(checkpoint.seq, 2);
        let payload = Checkpoint {
            server_ml_dsa: None,
            payload: Bytes(checkpoint.payload),
            server_signature: Fixed(checkpoint.signature),
            cosignatures: Vec::new(),
        }
        .verify_server(&key.verifying_key().to_bytes())
        .unwrap();
        assert_eq!(payload.org, Some(org));
        assert_eq!(payload.hash, sealed.event.hash);
        assert_eq!(payload.log_head, Some(Hash([7; 32])));
        let head = AuditHead {
            seq: 2,
            hash: sealed.event.hash,
            checkpoint_seq: 2,
        };
        assert!(
            sealer
                .seal(head, Event::ok("b"), Origin::default())
                .unwrap()
                .checkpoint
                .is_none()
        );
    }

    #[test]
    fn a_head_gets_a_checkpoint_only_when_events_follow_the_last_one() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let head = AuditHead {
            seq: 4,
            hash: Hash([1; 32]),
            checkpoint_seq: 4,
        };
        assert!(
            sealer
                .checkpoint_head(SERVER_CHAIN, head)
                .unwrap()
                .is_none()
        );
        let head = AuditHead {
            checkpoint_seq: 3,
            ..head
        };
        assert_eq!(
            sealer
                .checkpoint_head(SERVER_CHAIN, head)
                .unwrap()
                .unwrap()
                .seq,
            4
        );
    }

    #[test]
    fn cosignatures_verify_and_replace_the_devices_earlier_one() {
        let key = SigningKey::generate(&mut OsRng);
        let public = PublicKeys::classic(key.verifying_key().to_bytes());
        let device = Id::random();
        let payload = b"payload";
        let signature = Signature {
            ml_dsa: None,
            device,
            signature: Fixed(sign(Context::Checkpoint, payload, &key)),
        };
        let mut cosignatures = vec![Signature {
            ml_dsa: None,
            device,
            signature: Fixed([0; 64]),
        }];
        add_cosignature(payload, &mut cosignatures, signature.clone(), &public).unwrap();
        assert_eq!(cosignatures, vec![signature.clone()]);
        assert!(add_cosignature(b"other", &mut cosignatures, signature, &public).is_err());
    }

    #[test]
    fn only_successful_break_glass_sign_ins_alert() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let event = |event| {
            sealer
                .seal(AuditHead::default(), event, Origin::default())
                .unwrap()
                .event
        };
        assert!(is_alert(&event(Event::ok("break-glass.login"))));
        assert!(!is_alert(&event(Event::denied("break-glass.login"))));
        assert!(!is_alert(&event(Event::ok("log.append"))));
    }
}
