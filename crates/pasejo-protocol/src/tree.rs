// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The audit tree: a Merkle tree over the heads of every audit chain on a
//! server, whose signed tree heads form a chain of their own.
//!
//! Every organization, every account and the operator have an audit chain.
//! At intervals the server takes the head of each chain (its name, last
//! sequence number and last hash) as one leaf, sorted by chain name, and
//! signs the root of the Merkle tree over them together with the hash of
//! the previous tree head. A tenant reads only its own chain plus an
//! inclusion proof of that chain's leaf, so it learns nothing about other
//! tenants' events, while the operator cannot roll back or drop one chain
//! without signing a tree head that contradicts what the tenant saw before,
//! or forking the sequence of tree heads that every tenant shares.
//!
//! Hashing follows RFC 9162 (section 2.1): a leaf hashes as
//! `SHA-256(0x00 ‖ leaf)`, an inner node as `SHA-256(0x01 ‖ left ‖ right)`,
//! and a tree of `n` leaves splits at the largest power of two below `n`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{Bytes, Hash};
use crate::envelope::{Context, PublicKey, verify};
use crate::{Error, Millis};

/// The head of one audit chain as a tree records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeLeaf {
    pub chain: String,
    pub seq: u64,
    pub hash: Hash,
}

impl TreeLeaf {
    /// The leaf's bytes: the chain name's length as a big-endian `u16`, the
    /// name in UTF-8, the sequence number as a big-endian `u64` and the
    /// chain's hash.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let name = self.chain.as_bytes();
        let length = u16::try_from(name.len()).unwrap_or(u16::MAX);
        let mut bytes = Vec::with_capacity(2 + name.len() + 8 + 32);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&name[..usize::from(length)]);
        bytes.extend_from_slice(&self.seq.to_be_bytes());
        bytes.extend_from_slice(&self.hash.0);
        bytes
    }

    /// The leaf's hash in the tree.
    #[must_use]
    pub fn hash(&self) -> Hash {
        let mut digest = Sha256::new();
        digest.update([0]);
        digest.update(self.encode());
        Hash(digest.finalize().into())
    }
}

fn node(left: &Hash, right: &Hash) -> Hash {
    let mut digest = Sha256::new();
    digest.update([1]);
    digest.update(left.0);
    digest.update(right.0);
    Hash(digest.finalize().into())
}

/// The largest power of two below `n`, for `n` of at least 2.
const fn split(n: usize) -> usize {
    let mut k = 1;
    while k << 1 < n {
        k <<= 1;
    }
    k
}

fn subtree_root(hashes: &[Hash]) -> Hash {
    match hashes {
        [] => Hash(Sha256::digest([]).into()),
        [only] => *only,
        _ => {
            let k = split(hashes.len());
            node(&subtree_root(&hashes[..k]), &subtree_root(&hashes[k..]))
        }
    }
}

/// The root of the tree over `leaves`, in the order given.
#[must_use]
pub fn root(leaves: &[TreeLeaf]) -> Hash {
    let hashes: Vec<Hash> = leaves.iter().map(TreeLeaf::hash).collect();
    subtree_root(&hashes)
}

fn path(index: usize, hashes: &[Hash], out: &mut Vec<Hash>) {
    if hashes.len() <= 1 {
        return;
    }
    let k = split(hashes.len());
    if index < k {
        path(index, &hashes[..k], out);
        out.push(subtree_root(&hashes[k..]));
    } else {
        path(index - k, &hashes[k..], out);
        out.push(subtree_root(&hashes[..k]));
    }
}

/// That a leaf is part of a tree: the leaf, its position and the hashes of
/// the sibling subtrees from the leaf up to the root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    pub leaf: TreeLeaf,
    pub index: u64,
    pub path: Vec<Hash>,
}

/// The proof that `leaves[index]` is part of the tree over `leaves`, or
/// `None` when `index` is out of range.
#[must_use]
pub fn prove(leaves: &[TreeLeaf], index: usize) -> Option<InclusionProof> {
    let leaf = leaves.get(index)?.clone();
    let hashes: Vec<Hash> = leaves.iter().map(TreeLeaf::hash).collect();
    let mut siblings = Vec::new();
    path(index, &hashes, &mut siblings);
    Some(InclusionProof {
        leaf,
        index: index as u64,
        path: siblings,
    })
}

/// Checks that `proof` places its leaf in the tree of `size` leaves with
/// `root`, after RFC 9162 section 2.1.3.2.
///
/// # Errors
///
/// Fails when the proof does not lead to `root`.
pub fn verify_inclusion(proof: &InclusionProof, size: u64, root: &Hash) -> Result<(), Error> {
    const REFUSED: Error = Error::Invalid("the inclusion proof does not match the tree head");
    if proof.index >= size {
        return Err(REFUSED);
    }
    let mut index = proof.index;
    let mut last = size - 1;
    let mut hash = proof.leaf.hash();
    for sibling in &proof.path {
        if last == 0 {
            return Err(REFUSED);
        }
        if index & 1 == 1 || index == last {
            hash = node(sibling, &hash);
            if index & 1 == 0 {
                while index & 1 == 0 && index != 0 {
                    index >>= 1;
                    last >>= 1;
                }
            }
        } else {
            hash = node(&hash, sibling);
        }
        index >>= 1;
        last >>= 1;
    }
    if last == 0 && hash == *root {
        Ok(())
    } else {
        Err(REFUSED)
    }
}

/// What the server signs about one tree.
///
/// It holds the tree's position in the sequence of tree heads, when it was
/// made, how many chains it covers, its root and the [`TreeHead::digest`] of
/// the tree head before it (the zero hash for the first one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHeadPayload {
    pub seq: u64,
    pub time: Millis,
    pub size: u64,
    pub root: Hash,
    pub prev: Hash,
}

/// A signed tree head: the payload's exact bytes and the server's
/// signature over them with the checkpoint key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeHead {
    pub payload: Bytes,
    pub signature: Bytes,
}

impl TreeHead {
    /// Parses the payload after checking the server's signature.
    ///
    /// # Errors
    ///
    /// Fails when the signature does not verify or the payload does not
    /// parse.
    pub fn verify(&self, server_key: &PublicKey) -> Result<TreeHeadPayload, Error> {
        verify(
            Context::TreeHead,
            &self.payload.0,
            server_key,
            &self.signature.0,
        )?;
        Ok(serde_json::from_slice(&self.payload.0)?)
    }

    /// The hash the next tree head names as `prev`: SHA-256 of the
    /// payload's bytes.
    #[must_use]
    pub fn digest(&self) -> Hash {
        Hash::of(&self.payload.0)
    }
}

/// What a client keeps between verifications of one chain: the last tree
/// head it accepted and the leaf of its chain in that tree, if the tree
/// held one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreePin {
    pub tree: u64,
    pub digest: Hash,
    pub leaf: Option<(u64, Hash)>,
}

/// The outcome of checking a chain's place in the latest tree head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchor {
    /// The latest tree head, `None` while the server has signed none.
    pub tree: Option<TreeHeadPayload>,
    /// The chain's leaf in that tree, `None` while the chain is younger
    /// than the tree.
    pub leaf: Option<TreeLeaf>,
    /// What to keep for the next verification.
    pub pin: Option<TreePin>,
}

/// Checks the tree heads a client receives for one chain, one after the
/// other, and keeps only the last.
///
/// The heads are the ones after the pinned one up to the latest, oldest
/// first; without a pin, the latest alone. Each must carry the server's
/// signature, follow its predecessor by sequence number and name its
/// digest as `prev`; the first must continue the pin (or be the pinned
/// tree head itself). [`HeadChain::finish`] then checks the chain's place
/// in the last one.
#[derive(Debug, Clone)]
pub struct HeadChain {
    server_key: PublicKey,
    pin: Option<TreePin>,
    latest: Option<(TreeHeadPayload, Hash)>,
}

impl HeadChain {
    /// A run of heads signed with `server_key` that continues `pin`.
    #[must_use]
    pub const fn new(server_key: PublicKey, pin: Option<TreePin>) -> Self {
        Self {
            server_key,
            pin,
            latest: None,
        }
    }

    /// Checks the next tree head.
    ///
    /// # Errors
    ///
    /// Fails when the signature or the link to its predecessor does not
    /// hold.
    pub fn push(&mut self, head: &TreeHead) -> Result<(), Error> {
        let payload = head
            .verify(&self.server_key)
            .map_err(|_| Error::Invalid("an audit tree head is not signed by the server"))?;
        let digest = head.digest();
        let previous = match (&self.latest, &self.pin) {
            (Some((latest, digest)), _) => Some((latest.seq, *digest)),
            (None, Some(pin)) if payload.seq == pin.tree => {
                if digest != pin.digest {
                    return Err(Error::Invalid(
                        "the audit tree head contradicts the pinned one",
                    ));
                }
                None
            }
            (None, Some(pin)) => Some((pin.tree, pin.digest)),
            (None, None) => None,
        };
        if let Some((seq, prev)) = previous
            && (seq.checked_add(1) != Some(payload.seq) || payload.prev != prev)
        {
            return Err(Error::Invalid(
                "the audit tree heads do not continue the pinned one",
            ));
        }
        self.latest = Some((payload, digest));
        Ok(())
    }

    /// Checks `chain`'s place in the last tree head: `proof` must place its
    /// leaf there. Once a pin holds a leaf, the chain may never leave the
    /// tree and its leaf may only move forward: an equal sequence number
    /// must carry the same hash.
    ///
    /// # Errors
    ///
    /// Fails without a tree head when one is pinned or `proof` is given,
    /// and when the proof or the leaf's progress does not hold.
    pub fn finish(self, chain: &str, proof: Option<&InclusionProof>) -> Result<Anchor, Error> {
        let Some((latest, digest)) = self.latest else {
            if self.pin.is_some() {
                return Err(Error::Invalid("the server withholds the audit tree heads"));
            }
            if proof.is_some() {
                return Err(Error::Invalid("an inclusion proof without a tree head"));
            }
            return Ok(Anchor {
                tree: None,
                leaf: None,
                pin: None,
            });
        };
        let pinned_leaf = self.pin.and_then(|pin| pin.leaf);
        let leaf = match proof {
            Some(proof) => {
                if proof.leaf.chain != chain {
                    return Err(Error::Invalid("the inclusion proof is for another chain"));
                }
                verify_inclusion(proof, latest.size, &latest.root)?;
                if let Some((seq, hash)) = pinned_leaf
                    && (proof.leaf.seq < seq || (proof.leaf.seq == seq && proof.leaf.hash != hash))
                {
                    return Err(Error::Invalid(
                        "the audit tree rolled the chain back behind the pinned head",
                    ));
                }
                Some(proof.leaf.clone())
            }
            None if pinned_leaf.is_some() => {
                return Err(Error::Invalid("the audit tree head omits the chain"));
            }
            None => None,
        };
        let pin = TreePin {
            tree: latest.seq,
            digest,
            leaf: leaf.as_ref().map(|leaf| (leaf.seq, leaf.hash)),
        };
        Ok(Anchor {
            tree: Some(latest),
            leaf,
            pin: Some(pin),
        })
    }
}

/// Checks the tree heads a client received for `chain` all at once, by the
/// rules of [`HeadChain`].
///
/// # Errors
///
/// Fails when a signature, a link, the proof or the leaf's progress does
/// not hold.
pub fn check_anchor(
    chain: &str,
    server_key: &PublicKey,
    pin: Option<&TreePin>,
    heads: &[TreeHead],
    proof: Option<&InclusionProof>,
) -> Result<Anchor, Error> {
    let mut checked = HeadChain::new(server_key.clone(), pin.cloned());
    for head in heads {
        checked.push(head)?;
    }
    checked.finish(chain, proof)
}

/// Checks a chain's leaf against the events a client verified: events
/// `first_seq..=last.0` of the chain, ending in `last.1`, and `hash_at`,
/// which answers the hash of a verified event by sequence number.
///
/// A leaf beyond the last verified event means the server withholds events
/// the tree vouches for; a leaf within the verified range must name the
/// event's hash. A leaf before `first_seq` names a pruned event and is not
/// checked.
///
/// # Errors
///
/// Fails when events are missing or the hashes differ.
pub fn check_leaf(
    leaf: &TreeLeaf,
    first_seq: u64,
    last: (u64, Hash),
    hash_at: impl Fn(u64) -> Option<Hash>,
) -> Result<(), Error> {
    if leaf.seq > last.0 {
        return Err(Error::Invalid(
            "the server withholds events the audit tree includes",
        ));
    }
    if leaf.seq < first_seq {
        return Ok(());
    }
    let hash = if leaf.seq == last.0 {
        Some(last.1)
    } else {
        hash_at(leaf.seq)
    };
    match hash {
        Some(hash) if hash == leaf.hash => Ok(()),
        Some(_) => Err(Error::Invalid(
            "the audit tree contradicts the chain's events",
        )),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::composite::{CompositeKey, EcdsaKey, MlDsaKey};
    use crate::envelope::{Signer, sign};

    fn leaf(index: usize) -> TreeLeaf {
        TreeLeaf {
            chain: format!("chain-{index:03}"),
            seq: index as u64 + 1,
            hash: Hash::of(&index.to_be_bytes()),
        }
    }

    fn leaves(count: usize) -> Vec<TreeLeaf> {
        (0..count).map(leaf).collect()
    }

    #[test]
    fn a_single_leaf_is_its_own_root_with_an_empty_path() {
        let tree = leaves(1);
        assert_eq!(root(&tree), tree[0].hash());
        let proof = prove(&tree, 0).unwrap();
        assert!(proof.path.is_empty());
        verify_inclusion(&proof, 1, &root(&tree)).unwrap();
        assert!(verify_inclusion(&proof, 2, &root(&tree)).is_err());
    }

    #[test]
    fn the_empty_tree_hashes_nothing() {
        assert_eq!(root(&[]), Hash::of(b""));
        assert!(prove(&[], 0).is_none());
    }

    #[test]
    fn every_leaf_of_trees_of_every_size_up_to_33_proves_its_inclusion() {
        for size in 1..=33 {
            let tree = leaves(size);
            let top = root(&tree);
            for index in 0..size {
                let proof = prove(&tree, index).unwrap();
                verify_inclusion(&proof, size as u64, &top)
                    .unwrap_or_else(|_| panic!("leaf {index} of {size}"));
            }
            assert!(prove(&tree, size).is_none());
        }
    }

    #[test]
    fn the_root_matches_rfc_9162_for_three_leaves() {
        let tree = leaves(3);
        let expected = node(&node(&tree[0].hash(), &tree[1].hash()), &tree[2].hash());
        assert_eq!(root(&tree), expected);
    }

    #[test]
    fn forged_proofs_fail() {
        let tree = leaves(7);
        let top = root(&tree);
        let proof = prove(&tree, 4).unwrap();

        let mut changed = proof.clone();
        changed.leaf.seq += 1;
        assert!(verify_inclusion(&changed, 7, &top).is_err());

        let mut changed = proof.clone();
        changed.index = 5;
        assert!(verify_inclusion(&changed, 7, &top).is_err());

        let mut changed = proof.clone();
        changed.path[0] = Hash::of(b"forged");
        assert!(verify_inclusion(&changed, 7, &top).is_err());

        let mut changed = proof.clone();
        changed.path.pop();
        assert!(verify_inclusion(&changed, 7, &top).is_err());

        let mut changed = proof.clone();
        changed.path.push(Hash::default());
        assert!(verify_inclusion(&changed, 7, &top).is_err());

        assert!(verify_inclusion(&proof, 4, &top).is_err());
        assert!(verify_inclusion(&proof, 7, &Hash::of(b"other")).is_err());
    }

    #[test]
    fn leaves_encode_their_name_length_sequence_and_hash() {
        let leaf = TreeLeaf {
            chain: "server".into(),
            seq: 258,
            hash: Hash([7; 32]),
        };
        let bytes = leaf.encode();
        assert_eq!(&bytes[..2], &[0, 6]);
        assert_eq!(&bytes[2..8], b"server");
        assert_eq!(&bytes[8..16], &[0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(&bytes[16..], &[7; 32]);
    }

    struct Server {
        key: CompositeKey,
        heads: Vec<TreeHead>,
    }

    impl Server {
        fn new() -> Self {
            Self {
                key: CompositeKey {
                    ml_dsa: MlDsaKey::from_seed(&[3; 32]),
                    ecdsa: EcdsaKey::from_scalar(&[3; 48]).unwrap(),
                },
                heads: Vec::new(),
            }
        }

        fn public(&self) -> PublicKey {
            Signer::public_key(&self.key)
        }

        fn sign(&mut self, tree: &[TreeLeaf]) -> &TreeHead {
            let payload = TreeHeadPayload {
                seq: self.heads.len() as u64 + 1,
                time: 1000,
                size: tree.len() as u64,
                root: root(tree),
                prev: self
                    .heads
                    .last()
                    .map_or_else(Hash::default, TreeHead::digest),
            };
            let bytes = serde_json::to_vec(&payload).unwrap();
            self.heads.push(TreeHead {
                signature: Bytes(sign(Context::TreeHead, &bytes, &self.key).unwrap()),
                payload: Bytes(bytes),
            });
            self.heads.last().unwrap()
        }
    }

    fn with_seq(mut tree: Vec<TreeLeaf>, index: usize, seq: u64, hash: Hash) -> Vec<TreeLeaf> {
        tree[index].seq = seq;
        tree[index].hash = hash;
        tree
    }

    #[test]
    fn a_chain_moving_forward_through_linked_heads_verifies() {
        let mut server = Server::new();
        let first = leaves(5);
        let head = server.sign(&first).clone();
        let chain = first[2].chain.clone();
        let anchor = check_anchor(
            &chain,
            &server.public(),
            None,
            &[head],
            prove(&first, 2).as_ref(),
        )
        .unwrap();
        let pin = anchor.pin.unwrap();
        assert_eq!(pin.leaf, Some((first[2].seq, first[2].hash)));

        server.sign(&first);
        let second = with_seq(first, 2, 9, Hash::of(b"nine"));
        server.sign(&second);
        let anchor = check_anchor(
            &chain,
            &server.public(),
            Some(&pin),
            &server.heads[1..],
            prove(&second, 2).as_ref(),
        )
        .unwrap();
        assert_eq!(anchor.tree.unwrap().seq, 3);
        assert_eq!(anchor.leaf.unwrap().seq, 9);
        // Asking again with the pin of the latest tree accepts that tree
        // head itself.
        let pin = anchor.pin.unwrap();
        check_anchor(
            &chain,
            &server.public(),
            Some(&pin),
            &server.heads[2..],
            prove(&second, 2).as_ref(),
        )
        .unwrap();
    }

    #[test]
    fn a_rolled_back_or_dropped_chain_fails_against_the_pin() {
        let mut server = Server::new();
        let tree = with_seq(leaves(4), 1, 10, Hash::of(b"ten"));
        let chain = tree[1].chain.clone();
        server.sign(&tree);
        let pin = check_anchor(
            &chain,
            &server.public(),
            None,
            &server.heads,
            prove(&tree, 1).as_ref(),
        )
        .unwrap()
        .pin
        .unwrap();

        let rolled_back = with_seq(tree.clone(), 1, 8, Hash::of(b"eight"));
        server.sign(&rolled_back);
        assert!(
            check_anchor(
                &chain,
                &server.public(),
                Some(&pin),
                &server.heads[1..],
                prove(&rolled_back, 1).as_ref(),
            )
            .is_err()
        );

        let rewritten = with_seq(tree.clone(), 1, 10, Hash::of(b"other ten"));
        server.sign(&rewritten);
        assert!(
            check_anchor(
                &chain,
                &server.public(),
                Some(&pin),
                &server.heads[1..],
                prove(&rewritten, 1).as_ref(),
            )
            .is_err()
        );

        let mut dropped = tree;
        dropped.remove(1);
        server.sign(&dropped);
        assert!(
            check_anchor(
                &chain,
                &server.public(),
                Some(&pin),
                &server.heads[1..],
                None
            )
            .is_err()
        );
        // A proof of another chain does not stand in for it.
        assert!(
            check_anchor(
                &chain,
                &server.public(),
                Some(&pin),
                &server.heads[1..],
                prove(&dropped, 1).as_ref(),
            )
            .is_err()
        );
    }

    #[test]
    fn heads_must_be_signed_linked_and_continue_the_pin() {
        let mut server = Server::new();
        let tree = leaves(3);
        for _ in 0..4 {
            server.sign(&tree);
        }
        let key = server.public();
        let pin = TreePin {
            tree: 1,
            digest: server.heads[0].digest(),
            leaf: Some((tree[0].seq, tree[0].hash)),
        };
        let proof = prove(&tree, 0);
        check_anchor(
            &tree[0].chain,
            &key,
            Some(&pin),
            &server.heads[1..],
            proof.as_ref(),
        )
        .unwrap();
        // A gap after the pin.
        assert!(
            check_anchor(
                &tree[0].chain,
                &key,
                Some(&pin),
                &server.heads[2..],
                proof.as_ref()
            )
            .is_err()
        );
        // A gap between heads.
        let gapped = [server.heads[1].clone(), server.heads[3].clone()];
        assert!(check_anchor(&tree[0].chain, &key, Some(&pin), &gapped, proof.as_ref()).is_err());
        // A forked head: a different tree head with the pinned number.
        let mut fork = Server::new();
        fork.sign(&leaves(2));
        assert!(check_anchor(&tree[0].chain, &key, Some(&pin), &fork.heads, None).is_err());
        // Another key.
        assert!(
            check_anchor(
                &tree[0].chain,
                &Signer::public_key(&CompositeKey::generate()),
                None,
                &server.heads[3..],
                proof.as_ref()
            )
            .is_err()
        );
        // No heads at all once pinned.
        assert!(check_anchor(&tree[0].chain, &key, Some(&pin), &[], None).is_err());
        // No heads and no pin: nothing to anchor yet.
        let anchor = check_anchor(&tree[0].chain, &key, None, &[], None).unwrap();
        assert_eq!(anchor.pin, None);
    }

    #[test]
    fn a_chain_younger_than_the_tree_passes_until_it_was_seen_in_one() {
        let mut server = Server::new();
        let tree = leaves(2);
        server.sign(&tree);
        let anchor = check_anchor("young", &server.public(), None, &server.heads, None).unwrap();
        assert!(anchor.leaf.is_none());
        assert_eq!(anchor.pin.unwrap().leaf, None);
    }

    #[test]
    fn leaves_are_checked_against_verified_events() {
        let leaf = TreeLeaf {
            chain: "c".into(),
            seq: 5,
            hash: Hash([5; 32]),
        };
        let hash_at = |seq: u64| Some(Hash([u8::try_from(seq).unwrap(); 32]));
        check_leaf(&leaf, 1, (7, Hash([7; 32])), hash_at).unwrap();
        check_leaf(&leaf, 1, (5, Hash([5; 32])), hash_at).unwrap();
        assert!(check_leaf(&leaf, 1, (5, Hash([6; 32])), hash_at).is_err());
        assert!(check_leaf(&leaf, 1, (4, Hash([4; 32])), hash_at).is_err());
        assert!(check_leaf(&leaf, 1, (7, Hash([7; 32])), |_| Some(Hash([0; 32]))).is_err());
        // Pruned before the first kept event.
        check_leaf(&leaf, 6, (7, Hash([7; 32])), hash_at).unwrap();
    }
}
