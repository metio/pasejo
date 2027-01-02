// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The sealed membership log of a file store, and how a device opens it.
//!
//! Every entry envelope is sealed with AES-256-GCM under a key derived from
//! the names key of one store epoch, so a reader of the repository sees how
//! many entries there are and when they were written, and nothing of their
//! content. An entry is sealed under [`sealing_epoch`]: the newest epoch
//! the log names once the entry is applied, or epoch 0 before the first. The
//! founding entries are therefore sealed under the keys their own
//! `store.epoch` 0 commits to, and a rotation entry under the keys it
//! introduces, so a device removed by the rotation cannot read it.
//!
//! [`open`] bootstraps a device from every key set its wrappings opened to.
//! It walks the epoch chain back, decrypts every entry it can, and arranges
//! the entries in a tree from a genesis whose hash the device pinned. Each
//! entry is judged once, against the state its predecessor leads to, and
//! counts only when it is sealed under the keys the log commits to.
//! Decryption gives confidentiality only. Authenticity comes from the
//! pinned genesis and the signatures, so keys that were not the store's
//! change no verdict.
//!
//! Nothing serializes the writers of a file store, so the tree may branch.
//! No rule picks a branch from what the branches contain, because a removed
//! member can sign valid entries at the position of their own removal. A
//! device that pinned an entry stays on the branch holding it; without one
//! it refuses the log. A fork ends when files go away.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::StoreIds;
use super::entries::{EntryRefusal, check_entry};
use super::verified::Verified;
use crate::Error;
use crate::crypto::{
    Chain, EpochKeys, Key, check_commitments, concat, derive, names_commitment, open_chain,
    open_padded, seal_padded,
};
use crate::encoding::{Hash, Id};
use crate::envelope::{Context, Envelope};
use crate::log::{Entry, OrgLog, OrgState, Rejection, Signatures, step};
use crate::store::{IndexEntry, ObjectPlain, open_object};

const LABEL: &[u8] = b"pasejo log v1";

/// Bytes in front of the ciphertext: the epoch whose keys sealed it.
const HEADER: usize = 8;

fn log_key(ids: StoreIds, keys: &EpochKeys) -> Key {
    derive(&keys.names, ids.store, LABEL)
}

fn log_aad(ids: StoreIds, epoch: u64) -> Vec<u8> {
    concat(&[
        LABEL,
        ids.org.as_bytes(),
        ids.store.as_bytes(),
        &epoch.to_be_bytes(),
    ])
}

/// The epoch an entry is sealed under, from the state the log reaches once
/// the entry is applied: the newest epoch of `store`, or 0 before its
/// first.
#[must_use]
pub fn sealing_epoch(after: &OrgState, store: Id) -> u64 {
    after
        .stores
        .get(&store)
        .and_then(crate::log::StoreState::current_epoch)
        .unwrap_or(0)
}

/// Seals a log entry's envelope under the keys of `epoch`.
///
/// The result is the epoch in eight big-endian bytes, then the padded
/// envelope sealed with the epoch and both identifiers as associated data.
/// Name the file by the hash of
/// the returned bytes.
///
/// # Errors
///
/// Fails only if the envelope cannot be serialized.
pub fn seal(
    ids: StoreIds,
    epoch: u64,
    keys: &EpochKeys,
    envelope: &Envelope,
) -> Result<Vec<u8>, Error> {
    let json = Zeroizing::new(serde_json::to_vec(envelope)?);
    let sealed = seal_padded(&log_key(ids, keys), &json, &log_aad(ids, epoch))?;
    let mut bytes = Vec::with_capacity(HEADER + sealed.len());
    bytes.extend_from_slice(&epoch.to_be_bytes());
    bytes.extend_from_slice(&sealed);
    Ok(bytes)
}

/// The epoch a sealed entry names in the clear.
///
/// # Errors
///
/// Fails for a file shorter than the header.
pub fn epoch_of(sealed: &[u8]) -> Result<u64, Error> {
    let header: [u8; HEADER] = sealed
        .get(..HEADER)
        .and_then(|header| header.try_into().ok())
        .ok_or(Error::Encoding("sealed log entry"))?;
    Ok(u64::from_be_bytes(header))
}

/// Opens a sealed entry with the keys of the epoch it names. The envelope
/// is not verified; [`open`] replays it.
///
/// # Errors
///
/// Fails when the keys or identifiers do not open it, or it holds no
/// envelope.
pub fn unseal(ids: StoreIds, keys: &EpochKeys, sealed: &[u8]) -> Result<Envelope, Error> {
    let epoch = epoch_of(sealed)?;
    let json = open_padded(&log_key(ids, keys), &sealed[HEADER..], &log_aad(ids, epoch))?;
    serde_json::from_slice(&json).map_err(|_| Error::Decryption)
}

/// Which genesis a device accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Genesis {
    /// The genesis whose envelope hash the device compared or kept.
    Pinned(Hash),
    /// Whatever single genesis the files hold, on first contact. The caller
    /// keeps [`Opened::genesis`] and pins it from then on.
    FirstUse,
}

/// Keys of one epoch that a wrapping opened to. Nobody signs wrappings, so
/// they may be anybody's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldKeys {
    pub epoch: u64,
    pub keys: EpochKeys,
}

/// The last log entry a device accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogPin {
    pub seq: u64,
    pub hash: Hash,
}

/// What a device brings to [`open`].
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    pub ids: StoreIds,
    /// The device, or the keyholder, whose wrappings gave `held`.
    pub device: Id,
    /// Every key set a wrapping for the device opened to.
    pub held: &'a [HeldKeys],
    /// Every chain link found, with the epoch it leads back from.
    pub links: &'a [(u64, Chain)],
    pub genesis: Genesis,
    /// `None` on first contact.
    pub pin: Option<LogPin>,
}

/// Why a file of the log did not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// No key this device holds opens it: junk, an entry of an epoch newer
    /// than the device's keys, or one of a rotation whose wrapping never
    /// reached the device.
    Unreadable,
    /// It opens, but holds no envelope of a log entry.
    Malformed,
    /// It opens and holds a signed entry of this store that this release
    /// cannot read: of a kind, or with a value, that only a newer one knows.
    Newer,
    /// It follows such an entry, directly or through others. What it changes
    /// may be valid, and only a newer release can tell.
    AfterNewer { seq: u64 },
    /// Another file holds the same entry; the one with the lower file hash
    /// counts.
    Duplicate,
    /// It extends an accepted entry, but the log's rules refuse it.
    Rejected { seq: u64, rejection: Rejection },
    /// It extends an accepted entry, but a file store refuses it.
    Refused { seq: u64, refusal: EntryRefusal },
    /// It is sealed under another epoch than [`sealing_epoch`] names.
    WrongEpoch { seq: u64 },
    /// It is sealed under other keys than the log commits to.
    WrongKeys { seq: u64 },
    /// It extends no accepted entry, and no active device signed it or it
    /// belongs to a foreign branch.
    Unchained { seq: u64 },
}

/// One file that did not count, by the hash of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub file: Hash,
    pub reason: Skip,
}

/// The last entry of one branch of the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Head {
    pub seq: u64,
    pub hash: Hash,
    pub author: Id,
    pub file: Hash,
}

impl Head {
    /// The pin of a device that settles on this branch.
    #[must_use]
    pub const fn pin(&self) -> LogPin {
        LogPin {
            seq: self.seq,
            hash: self.hash,
        }
    }
}

/// Why a device refuses the log.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// No wrapping and no chain link leads to the keys of `epoch`, which
    /// older entries are sealed under.
    #[error("the keys of epoch {epoch} are missing")]
    MissingKeys { epoch: u64 },
    #[error("no file holds a valid genesis")]
    NoGenesis,
    #[error("the files hold no genesis with the pinned hash")]
    GenesisMismatch,
    #[error("the files hold more than one valid genesis")]
    AmbiguousGenesis,
    /// The log branches, and the device pinned no entry that tells the
    /// branches apart. `heads` holds the end of every branch.
    #[error("the log forks into {} branches", heads.len())]
    Forked { heads: Vec<Head> },
    /// No file holds the pinned entry. Withdrawing an entry to end a fork
    /// and rolling the log back look the same, so only the person moves
    /// the pin.
    #[error("the pinned entry {} is gone", pin.seq)]
    PinGone { pin: LogPin, heads: Vec<Head> },
    /// An active device signed an entry that no chain of accepted entries
    /// leads to, so entries before it are missing or refused.
    #[error("entries before entry {seq} are missing")]
    Withheld { seq: u64, signer: Id, file: Hash },
    /// The entry at `seq`, which the device pinned or an active device
    /// signed, is one that only a newer release can read, or follows one.
    #[error("entry {seq} needs a newer release")]
    NewerRelease { seq: u64 },
    /// The log ends before the store's first epoch.
    #[error("the log commits to no keys")]
    NoEpoch,
    #[error("the keys of epoch {epoch} differ from the log's commitment")]
    Commitment { epoch: u64 },
    #[error("the log does not entitle this device to the store's keys")]
    NotEntitled,
}

/// An entry and every file that holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFiles {
    pub seq: u64,
    pub hash: Hash,
    pub prev: Option<Hash>,
    pub author: Id,
    /// By file hash. Withdrawing the entry takes all of them.
    pub files: Vec<Hash>,
}

/// A log a device opened.
#[derive(Debug, Clone)]
pub struct Opened {
    pub ids: StoreIds,
    pub log: OrgLog,
    /// The keys of every epoch, checked against the log, by epoch.
    pub keys: Vec<EpochKeys>,
    /// The genesis envelope's hash, to pin.
    pub genesis: Hash,
    /// The files that did not count, ordered by file hash.
    pub skipped: Vec<Skipped>,
    /// The entries of other branches than the pinned one, by position and
    /// hash. While there are any, the device writes nothing.
    pub foreign: Vec<EntryFiles>,
    /// Epochs the device holds keys of and the log does not reach. Anybody
    /// who can write files can cause them, so they are only reported.
    pub ahead: Vec<u64>,
    /// Every entry that opened, by its hash.
    known: BTreeMap<Hash, EntryFiles>,
}

impl Opened {
    /// Whether some file opened with no key this device holds, which is how
    /// entries sealed under a newer epoch look before the device receives
    /// its wrapping.
    #[must_use]
    pub fn unreadable(&self) -> bool {
        self.skipped
            .iter()
            .any(|skipped| skipped.reason == Skip::Unreadable)
    }

    /// Whether some file holds an entry that only a newer release can read
    /// or judge.
    #[must_use]
    pub fn newer(&self) -> bool {
        self.skipped
            .iter()
            .any(|skipped| matches!(skipped.reason, Skip::Newer | Skip::AfterNewer { .. }))
    }

    /// Opens the object `entry` names from the bytes of its file.
    ///
    /// An index entry does not say which epoch the object is sealed under,
    /// so the epochs are tried from the newest.
    ///
    /// # Errors
    ///
    /// Fails when the bytes are not the ones `entry` names or no epoch's
    /// data key opens them.
    pub fn open_object(&self, entry: &IndexEntry, bytes: &[u8]) -> Result<ObjectPlain, Error> {
        if Hash::of(bytes) != entry.hash {
            return Err(Error::Invalid("the object is not the one the index names"));
        }
        (0..self.keys.len() as u64)
            .rev()
            .zip(self.keys.iter().rev())
            .filter_map(|(epoch, keys)| Some((epoch, keys.data.as_ref()?)))
            .find_map(|(epoch, data)| {
                open_object(self.ids.store, epoch, entry.id, entry.version, data, bytes).ok()
            })
            .ok_or(Error::Decryption)
    }

    /// The pin to keep once the device acted on this log.
    #[must_use]
    pub const fn pin(&self) -> LogPin {
        LogPin {
            seq: self.log.state().next_seq - 1,
            hash: self.log.head(),
        }
    }

    /// The entry `entry` and everything built on it, by position and hash:
    /// what has to go away to withdraw it. Empty for an entry no file holds.
    #[must_use]
    pub fn branch(&self, entry: Hash) -> Vec<&EntryFiles> {
        let mut branch: Vec<&EntryFiles> = descendants(&self.known, [entry])
            .iter()
            .filter_map(|hash| self.known.get(hash))
            .collect();
        branch.sort_by_key(|entry| (entry.seq, entry.hash));
        branch
    }
}

/// `roots` and every entry whose chain of predecessors reaches one.
fn descendants(
    known: &BTreeMap<Hash, EntryFiles>,
    roots: impl IntoIterator<Item = Hash>,
) -> BTreeSet<Hash> {
    let mut children: BTreeMap<Hash, Vec<Hash>> = BTreeMap::new();
    for entry in known.values() {
        if let Some(prev) = entry.prev {
            children.entry(prev).or_default().push(entry.hash);
        }
    }
    let mut reached = BTreeSet::new();
    let mut open: Vec<Hash> = roots.into_iter().collect();
    while let Some(hash) = open.pop() {
        if reached.insert(hash) {
            open.extend(children.get(&hash).into_iter().flatten());
        }
    }
    reached
}

/// Every key set the device can reach, by epoch.
type KeySets = BTreeMap<u64, Vec<EpochKeys>>;

/// Walks every chain link back from every key set it opens under. A link or
/// key set that leads nowhere is left alone.
fn walk_back(reader: &Reader<'_>) -> KeySets {
    fn add(sets: &mut KeySets, epoch: u64, keys: EpochKeys) {
        let known = sets.entry(epoch).or_default();
        if !known.contains(&keys) {
            known.push(keys);
        }
    }
    let mut links: BTreeMap<u64, Vec<&Chain>> = BTreeMap::new();
    for (epoch, link) in reader.links {
        links.entry(*epoch).or_default().push(link);
    }
    let mut sets = KeySets::new();
    for held in reader.held {
        add(&mut sets, held.epoch, held.keys.clone());
    }
    let mut next = sets.keys().next_back().copied();
    while let Some(epoch) = next {
        if let Some(previous) = epoch.checked_sub(1) {
            let current = sets.get(&epoch).cloned().unwrap_or_default();
            for link in links.get(&epoch).into_iter().flatten() {
                for keys in &current {
                    if let Ok(keys) = open_chain(reader.ids.store, epoch, keys, link) {
                        add(&mut sets, previous, keys);
                    }
                }
            }
        }
        next = sets.range(..epoch).next_back().map(|(epoch, _)| *epoch);
    }
    sets
}

/// A file that opened under `names`, one of the key sets of `epoch`.
struct Candidate {
    file: Hash,
    epoch: u64,
    names: Key,
    envelope: Envelope,
    entry: Entry,
}

/// An accepted entry in the tree.
struct Node {
    hash: Hash,
    parent: Option<usize>,
    children: usize,
    author: Id,
    file: Hash,
    seq: u64,
    envelope: Envelope,
    /// The names keys its files are sealed under, until an epoch says which
    /// one is the store's.
    seals: Vec<Key>,
    /// Dropped once the children are judged; a leaf keeps it.
    state: Option<OrgState>,
}

/// The tree of accepted entries under one genesis, each parent before its
/// children.
struct Tree {
    nodes: Vec<Node>,
}

impl Tree {
    fn head(&self, at: usize) -> Head {
        let node = &self.nodes[at];
        Head {
            seq: node.seq,
            hash: node.hash,
            author: node.author,
            file: node.file,
        }
    }

    fn leaves(&self) -> Vec<usize> {
        (0..self.nodes.len())
            .filter(|at| self.nodes[*at].children == 0)
            .collect()
    }

    /// The nodes from `at` back to the genesis.
    fn path(&self, at: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(at), |at| self.nodes[*at].parent)
    }

    fn heads(&self) -> Vec<Head> {
        let mut heads: Vec<Head> = self.leaves().into_iter().map(|at| self.head(at)).collect();
        heads.sort();
        heads
    }
}

/// Why each file did not count. A file may open under several key sets, and
/// counts when one of its readings does.
#[derive(Default)]
struct Skips(BTreeMap<Hash, Skip>);

impl Skips {
    fn add(&mut self, file: Hash, reason: Skip) {
        self.0.entry(file).or_insert(reason);
    }

    fn into_list(self) -> Vec<Skipped> {
        self.0
            .into_iter()
            .map(|(file, reason)| Skipped { file, reason })
            .collect()
    }
}

/// Opens the sealed log in `files`, in any order, for `reader`.
///
/// The verdict depends on the set of files and the reader's pins alone.
/// Entries that do not verify are skipped; a fork the pin does not decide,
/// a pinned entry that is gone, a withheld entry, a genesis other than the
/// pinned one, and keys that do not match the log refuse the whole log.
/// `verified` only saves work.
///
/// # Errors
///
/// Returns why the log is refused.
pub fn open<'f>(
    reader: &Reader<'_>,
    verified: &mut Verified,
    files: impl IntoIterator<Item = &'f [u8]>,
) -> Result<Opened, Refusal> {
    let store = reader.ids.store;
    let sets = walk_back(reader);
    if let Some(epoch) = sets.keys().next().and_then(|lowest| lowest.checked_sub(1)) {
        return Err(Refusal::MissingKeys { epoch });
    }
    let mut skips = Skips::default();
    let (candidates, newer) = unseal_all(reader.ids, &sets, files, &mut skips);
    let known = entry_files(&candidates);
    let newer = descendants(&known, newer);
    let mut by_prev = by_predecessor(candidates);
    let roots = by_prev.remove(&None).unwrap_or_default();
    let root = pick_genesis(reader, verified, roots, &mut skips)?;
    let genesis = root.hash;
    let mut tree = grow(reader.ids, verified, root, &mut by_prev, &mut skips);
    let unattached: Vec<Candidate> = by_prev.into_values().flatten().collect();

    let leaf = choose_branch(&tree, reader.pin, &unattached, &newer)?;
    let mut accepted: Vec<usize> = tree.path(leaf).collect();
    accepted.reverse();
    let state = tree.nodes[leaf].state.take().ok_or(Refusal::NoGenesis)?;
    let on_branch: BTreeSet<usize> = accepted.iter().copied().collect();
    let off_branch = (0..tree.nodes.len()).filter(|at| !on_branch.contains(at));
    let foreign = descendants(&known, off_branch.map(|at| tree.nodes[at].hash));
    let log = OrgLog::from_steps(
        accepted
            .iter()
            .map(|at| tree.nodes[*at].envelope.clone())
            .collect(),
        state,
    );
    if !has_epoch(log.state(), store)
        && skips
            .0
            .values()
            .any(|skip| matches!(skip, Skip::WrongKeys { .. }))
    {
        return Err(Refusal::Commitment { epoch: 0 });
    }
    for candidate in &unattached {
        let seq = candidate.entry.seq;
        let hash = candidate.envelope.hash();
        let after_newer = newer.contains(&hash);
        if !foreign.contains(&hash)
            && sealed_as_committed(log.state(), store, candidate)
            && let Some(signer) = active_signer(log.state(), verified, candidate)
        {
            return Err(if after_newer {
                Refusal::NewerRelease { seq }
            } else {
                Refusal::Withheld {
                    seq,
                    signer,
                    file: candidate.file,
                }
            });
        }
        skips.add(candidate.file, unattached_reason(seq, after_newer));
    }
    let keys = committed_keys(reader, &log, &sets)?;
    for node in &tree.nodes {
        skips.0.remove(&node.file);
    }
    let epochs = keys.len() as u64;
    let mut foreign: Vec<EntryFiles> = foreign
        .iter()
        .filter_map(|hash| known.get(hash).cloned())
        .collect();
    foreign.sort_by_key(|entry| (entry.seq, entry.hash));
    Ok(Opened {
        ids: reader.ids,
        log,
        keys,
        genesis,
        skipped: skips.into_list(),
        foreign,
        ahead: sets.range(epochs..).map(|(epoch, _)| *epoch).collect(),
        known,
    })
}

/// Why files of a log that does not open do not count, by file hash. A file
/// that is not named extends the genesis and keeps every rule as far as the
/// files go.
///
/// [`Skip::Unchained`] says less here than in [`Opened::skipped`]: the
/// entry before may be one this device cannot read.
pub fn sift<'f>(
    reader: &Reader<'_>,
    verified: &mut Verified,
    files: impl IntoIterator<Item = &'f [u8]>,
) -> Vec<Skipped> {
    let sets = walk_back(reader);
    let mut skips = Skips::default();
    let (candidates, newer) = unseal_all(reader.ids, &sets, files, &mut skips);
    let newer = descendants(&entry_files(&candidates), newer);
    let mut by_prev = by_predecessor(candidates);
    let roots = by_prev.remove(&None).unwrap_or_default();
    let tree = pick_genesis(reader, verified, roots, &mut skips)
        .map(|root| grow(reader.ids, verified, root, &mut by_prev, &mut skips));
    for candidate in by_prev.into_values().flatten() {
        let after_newer = newer.contains(&candidate.envelope.hash());
        let reason = unattached_reason(candidate.entry.seq, after_newer);
        skips.add(candidate.file, reason);
    }
    for node in tree.iter().flat_map(|tree| &tree.nodes) {
        skips.0.remove(&node.file);
    }
    skips.into_list()
}

/// The candidates by the entry each says it follows.
fn by_predecessor(candidates: Vec<Candidate>) -> BTreeMap<Option<Hash>, Vec<Candidate>> {
    let mut by_prev: BTreeMap<Option<Hash>, Vec<Candidate>> = BTreeMap::new();
    for candidate in candidates {
        by_prev
            .entry(candidate.entry.prev)
            .or_default()
            .push(candidate);
    }
    by_prev
}

/// Why an entry at `seq` that no accepted one leads to does not count.
const fn unattached_reason(seq: u64, after_newer: bool) -> Skip {
    if after_newer {
        Skip::AfterNewer { seq }
    } else {
        Skip::Unchained { seq }
    }
}

/// Whether `envelope`, which holds no entry this release can read, is signed
/// and names the organization `org`, as an entry of a newer release is.
fn names_org(envelope: &Envelope, org: Id) -> bool {
    #[derive(Deserialize)]
    struct Owned {
        org: Id,
    }
    !envelope.signatures.is_empty() && envelope.open::<Owned>().is_ok_and(|entry| entry.org == org)
}

/// Opens every distinct file that a key set of its epoch opens and that
/// holds an entry of the file store's organization, ordered by file hash.
/// Also answers the hashes of the entries only a newer release can read.
fn unseal_all<'f>(
    ids: StoreIds,
    sets: &KeySets,
    files: impl IntoIterator<Item = &'f [u8]>,
    skips: &mut Skips,
) -> (Vec<Candidate>, BTreeSet<Hash>) {
    let files: BTreeMap<Hash, &[u8]> = files
        .into_iter()
        .map(|bytes| (Hash::of(bytes), bytes))
        .collect();
    let mut candidates = Vec::new();
    let mut newer = BTreeSet::new();
    for (file, bytes) in files {
        let Ok(epoch) = epoch_of(bytes) else {
            skips.add(file, Skip::Unreadable);
            continue;
        };
        let mut tried: Vec<&Key> = Vec::new();
        let mut opened = false;
        // AES-GCM does not commit to its key, so a file may open under more
        // than one; every reading is judged.
        for keys in sets.get(&epoch).into_iter().flatten() {
            if tried.contains(&&keys.names) {
                continue;
            }
            tried.push(&keys.names);
            let Ok(envelope) = unseal(ids, keys, bytes) else {
                continue;
            };
            opened = true;
            match envelope.open::<Entry>() {
                Ok(entry) if entry.org == ids.org => candidates.push(Candidate {
                    file,
                    epoch,
                    names: keys.names.clone(),
                    envelope,
                    entry,
                }),
                Err(_) if names_org(&envelope, ids.org) => {
                    newer.insert(envelope.hash());
                    skips.add(file, Skip::Newer);
                }
                _ => skips.add(file, Skip::Malformed),
            }
        }
        if !opened {
            skips.add(file, Skip::Unreadable);
        }
    }
    (candidates, newer)
}

/// The entries among `candidates` with the files that hold them.
fn entry_files(candidates: &[Candidate]) -> BTreeMap<Hash, EntryFiles> {
    let mut known: BTreeMap<Hash, EntryFiles> = BTreeMap::new();
    for candidate in candidates {
        let hash = candidate.envelope.hash();
        let entry = known.entry(hash).or_insert_with(|| EntryFiles {
            seq: candidate.entry.seq,
            hash,
            prev: candidate.entry.prev,
            author: candidate.entry.author,
            files: Vec::new(),
        });
        if !entry.files.contains(&candidate.file) {
            entry.files.push(candidate.file);
        }
    }
    known
}

/// Whether `names` is the names key `state` commits to for `epoch`; `None`
/// when `state` has no such epoch.
fn commits_to(state: &OrgState, store: Id, epoch: u64, names: &Key) -> Option<bool> {
    let record = state
        .stores
        .get(&store)?
        .epochs
        .get(usize::try_from(epoch).ok()?)?;
    Some(names_commitment(store, epoch, names) == record.names_commit)
}

/// Whether the log of `state` commits to any keys of `store`.
fn has_epoch(state: &OrgState, store: Id) -> bool {
    state
        .stores
        .get(&store)
        .is_some_and(|store| !store.epochs.is_empty())
}

/// Judges every entry that `by_prev` links to `root` against the state its
/// predecessor leads to. Entries no accepted one leads to stay in
/// `by_prev`.
fn grow(
    ids: StoreIds,
    verified: &mut Verified,
    root: Node,
    by_prev: &mut BTreeMap<Option<Hash>, Vec<Candidate>>,
    skips: &mut Skips,
) -> Tree {
    let mut tree = Tree { nodes: vec![root] };
    let mut open = VecDeque::from([0]);
    while let Some(parent) = open.pop_front() {
        let Some(candidates) = by_prev.remove(&Some(tree.nodes[parent].hash)) else {
            continue;
        };
        let Some(state) = tree.nodes[parent].state.take() else {
            continue;
        };
        let first = tree.nodes.len();
        for candidate in candidates {
            let hash = candidate.envelope.hash();
            let next = match judge(ids, verified, &tree, parent, &state, &candidate) {
                Ok(next) => next,
                Err(reason) => {
                    skips.add(candidate.file, reason);
                    continue;
                }
            };
            if let Some(twin) = tree.nodes[first..]
                .iter_mut()
                .find(|node| node.hash == hash)
            {
                twin.seals.push(candidate.names);
                if twin.file != candidate.file {
                    skips.add(candidate.file, Skip::Duplicate);
                }
                continue;
            }
            open.push_back(tree.nodes.len());
            tree.nodes.push(Node {
                hash,
                parent: Some(parent),
                children: 0,
                author: candidate.entry.author,
                file: candidate.file,
                seq: candidate.entry.seq,
                envelope: candidate.envelope,
                seals: vec![candidate.names],
                state: Some(next),
            });
        }
        let children = tree.nodes.len() - first;
        tree.nodes[parent].children = children;
        if children == 0 {
            tree.nodes[parent].state = Some(state);
        }
    }
    tree
}

/// The state after `candidate` when it may follow the entry at `parent`,
/// which leads to `state`.
fn judge(
    ids: StoreIds,
    verified: &mut Verified,
    tree: &Tree,
    parent: usize,
    state: &OrgState,
    candidate: &Candidate,
) -> Result<OrgState, Skip> {
    let seq = state.next_seq;
    check_entry(ids, &candidate.entry).map_err(|refusal| Skip::Refused { seq, refusal })?;
    let (_, next) = step(state, &candidate.envelope, Signatures::Remember(verified))
        .map_err(|rejection| Skip::Rejected { seq, rejection })?;
    if candidate.epoch != sealing_epoch(&next, ids.store) {
        return Err(Skip::WrongEpoch { seq });
    }
    let committed = |names: &Key| commits_to(&next, ids.store, candidate.epoch, names);
    if committed(&candidate.names) == Some(false) {
        return Err(Skip::WrongKeys { seq });
    }
    // The first epoch says which keys the entries before it had to be
    // sealed under.
    let founds_keys = committed(&candidate.names).is_some()
        && commits_to(state, ids.store, 0, &candidate.names).is_none();
    if founds_keys
        && !tree.path(parent).all(|at| {
            tree.nodes[at]
                .seals
                .iter()
                .any(|names| committed(names) == Some(true))
        })
    {
        return Err(Skip::WrongKeys { seq });
    }
    Ok(next)
}

/// The leaf of the branch the device follows.
fn choose_branch(
    tree: &Tree,
    pin: Option<LogPin>,
    unattached: &[Candidate],
    newer: &BTreeSet<Hash>,
) -> Result<usize, Refusal> {
    let mut leaves = tree.leaves();
    if let Some(pin) = pin {
        let Some(pinned) = tree
            .nodes
            .iter()
            .position(|node| node.hash == pin.hash && node.seq == pin.seq)
        else {
            // As after going back to an older release.
            if newer.contains(&pin.hash) {
                return Err(Refusal::NewerRelease { seq: pin.seq });
            }
            return Err(unattached
                .iter()
                .find(|candidate| candidate.envelope.hash() == pin.hash)
                .map_or_else(
                    || Refusal::PinGone {
                        pin,
                        heads: tree.heads(),
                    },
                    |candidate| Refusal::Withheld {
                        seq: candidate.entry.seq,
                        signer: candidate.entry.author,
                        file: candidate.file,
                    },
                ));
        };
        leaves.retain(|leaf| tree.path(*leaf).any(|at| at == pinned));
    }
    match leaves[..] {
        [leaf] => Ok(leaf),
        _ => Err(Refusal::Forked {
            heads: tree.heads(),
        }),
    }
}

/// The genesis among `candidates` that `reader` accepts.
fn pick_genesis(
    reader: &Reader<'_>,
    verified: &mut Verified,
    candidates: Vec<Candidate>,
    skips: &mut Skips,
) -> Result<Node, Refusal> {
    let mut valid: BTreeMap<Hash, Node> = BTreeMap::new();
    for candidate in candidates {
        let state = match OrgLog::genesis_remembered(candidate.envelope.clone(), verified) {
            Ok(log) if candidate.epoch == 0 => log.state().clone(),
            Ok(_) => {
                skips.add(candidate.file, Skip::WrongEpoch { seq: 0 });
                continue;
            }
            Err(rejection) => {
                skips.add(candidate.file, Skip::Rejected { seq: 0, rejection });
                continue;
            }
        };
        let hash = candidate.envelope.hash();
        if let Some(twin) = valid.get_mut(&hash) {
            twin.seals.push(candidate.names);
            if twin.file != candidate.file {
                skips.add(candidate.file, Skip::Duplicate);
            }
            continue;
        }
        valid.insert(
            hash,
            Node {
                hash,
                parent: None,
                children: 0,
                author: candidate.entry.author,
                file: candidate.file,
                seq: 0,
                envelope: candidate.envelope,
                seals: vec![candidate.names],
                state: Some(state),
            },
        );
    }
    let chosen = match reader.genesis {
        Genesis::Pinned(hash) => match valid.remove(&hash) {
            Some(node) => node,
            None if valid.is_empty() => return Err(Refusal::NoGenesis),
            None => {
                for node in valid.into_values() {
                    skips.add(node.file, Skip::Unchained { seq: 0 });
                }
                return Err(Refusal::GenesisMismatch);
            }
        },
        Genesis::FirstUse => {
            if valid.len() > 1 {
                return Err(Refusal::AmbiguousGenesis);
            }
            valid.pop_first().ok_or(Refusal::NoGenesis)?.1
        }
    };
    for node in valid.into_values() {
        skips.add(node.file, Skip::Unchained { seq: 0 });
    }
    Ok(chosen)
}

/// Whether the candidate is sealed under keys the log commits to, or under
/// an epoch the log does not reach. A file under junk keys of a known epoch
/// is no evidence of a missing entry, so a junk wrapping changes nothing.
fn sealed_as_committed(state: &OrgState, store: Id, candidate: &Candidate) -> bool {
    commits_to(state, store, candidate.epoch, &candidate.names) != Some(false)
}

/// The author of `candidate` when it is an active device of `state` and its
/// signature verifies.
fn active_signer(state: &OrgState, verified: &mut Verified, candidate: &Candidate) -> Option<Id> {
    let author = candidate.entry.author;
    let record = state.active_device(author)?;
    let signature = candidate
        .envelope
        .signatures
        .iter()
        .find(|signature| signature.device == author)?;
    verified
        .check(
            Context::LogEntry,
            &candidate.envelope.payload.0,
            &record.signing_key,
            signature,
        )
        .ok()
        .map(|()| author)
}

/// The keys of every epoch of the log: of the sets the device reached, the
/// one the log commits to, with the data key when the device holds it.
fn committed_keys(
    reader: &Reader<'_>,
    log: &OrgLog,
    sets: &KeySets,
) -> Result<Vec<EpochKeys>, Refusal> {
    let store = reader.ids.store;
    let state = log.state();
    let records = state
        .stores
        .get(&store)
        .map(|store| store.epochs.as_slice())
        .filter(|epochs| !epochs.is_empty())
        .ok_or(Refusal::NoEpoch)?;
    let mut keys = Vec::with_capacity(records.len());
    for (epoch, record) in (0..).zip(records) {
        let matching = sets
            .get(&epoch)
            .into_iter()
            .flatten()
            .filter(|keys| {
                check_commitments(
                    store,
                    epoch,
                    keys,
                    &record.names_commit,
                    &record.data_commit,
                )
                .is_ok()
            })
            .max_by_key(|keys| keys.data.is_some())
            .ok_or(Refusal::Commitment { epoch })?;
        keys.push(matching.clone());
    }
    let entitled = state.entitled(store, state.last_time);
    if !entitled.full.contains(&reader.device) && !entitled.names_only.contains(&reader.device) {
        return Err(Refusal::NotEntitled);
    }
    Ok(keys)
}
