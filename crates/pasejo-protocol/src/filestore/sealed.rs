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
//! [`open`] bootstraps a device from the keys of one epoch: it walks the
//! epoch chain back to epoch 0, decrypts every entry it can, replays the
//! entries from a genesis whose hash the device pinned, and only then
//! checks every key it used against the commitments of the replayed log.
//! Decryption gives confidentiality only. Authenticity comes from the pinned
//! genesis and the signatures the replay checks, so keys that were not the
//! store's cannot make a forged entry count: at worst they decrypt entries
//! the forger already knew, which then fail the commitment check, unless
//! they were the store's keys of an epoch the forger held.

use std::collections::btree_map::Entry as Slot;
use std::collections::{BTreeMap, BTreeSet};

use zeroize::Zeroizing;

use super::StoreIds;
use crate::Error;
use crate::crypto::{
    Chain, EpochKeys, Key, check_commitments, concat, derive, open_chain, open_padded, seal_padded,
};
use crate::encoding::{Hash, Id};
use crate::envelope::{Context, Envelope};
use crate::log::{Entry, OrgLog, OrgState, Rejection};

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

/// The keys of every epoch from 0 to `epoch`, from the keys of `epoch` and
/// the chain links of epochs 1 to `epoch`.
///
/// Names-only keys give names-only
/// keys. Nothing is checked against commitments here; [`open`] does that
/// after the replay.
///
/// # Errors
///
/// Fails when a link is missing or does not open.
pub fn walk_back(
    ids: StoreIds,
    epoch: u64,
    keys: &EpochKeys,
    chain: &BTreeMap<u64, Chain>,
) -> Result<Vec<EpochKeys>, Error> {
    let mut walked = vec![keys.clone()];
    for current in (1..=epoch).rev() {
        let link = chain
            .get(&current)
            .ok_or(Error::Invalid("an epoch chain link is missing"))?;
        let previous = open_chain(ids.store, current, walked.last().unwrap_or(keys), link)?;
        walked.push(previous);
    }
    walked.reverse();
    Ok(walked)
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

/// What a device brings to [`open`].
#[derive(Debug, Clone, Copy)]
pub struct Reader<'a> {
    pub ids: StoreIds,
    /// The device, or the keyholder, whose wrapping gave `keys`.
    pub device: Id,
    /// The epoch of `keys`.
    pub epoch: u64,
    pub keys: &'a EpochKeys,
    /// The chain links of epochs 1 to `epoch`.
    pub chain: &'a BTreeMap<u64, Chain>,
    pub genesis: Genesis,
}

/// Why a file of the log did not count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skip {
    /// No key this device holds opens it: junk, or an entry of an epoch
    /// newer than the device's keys.
    Unreadable,
    /// It opens, but holds no envelope of a log entry.
    Malformed,
    /// Another file holds the same entry; the one with the lower file hash
    /// counts.
    Duplicate,
    /// It extends the log, but the log refuses it.
    Rejected { seq: u64, rejection: Rejection },
    /// It is sealed under another epoch than [`sealing_epoch`] names.
    WrongEpoch { seq: u64 },
    /// It does not extend the replayed log, and no active device signed it.
    Unchained { seq: u64 },
}

/// One file that did not count, by the hash of its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    pub file: Hash,
    pub reason: Skip,
}

/// Why a device refuses the log.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the keys do not open the epoch chain: {0}")]
    Keys(Error),
    #[error("no file holds a valid genesis")]
    NoGenesis,
    #[error("the files hold no genesis with the pinned hash")]
    GenesisMismatch,
    #[error("the files hold more than one valid genesis")]
    AmbiguousGenesis,
    /// Several entries extend the log at `seq`, each validly signed.
    #[error("the log forks at entry {seq}")]
    Forked { seq: u64, heads: Vec<Hash> },
    /// An active device signed an entry beyond the replayed log that does
    /// not extend it, so entries between are missing.
    #[error("entries before entry {seq} are missing")]
    Withheld { seq: u64, signer: Id },
    #[error("the log names a store other than the file store's")]
    ForeignStore,
    /// The log ends before the epoch of the device's keys.
    #[error("the log does not reach epoch {epoch}")]
    MissingEpoch { epoch: u64 },
    #[error("the keys of epoch {epoch} differ from the log's commitment")]
    Commitment { epoch: u64 },
    #[error("the log does not entitle this device to the store's keys")]
    NotEntitled,
}

/// A log a device opened.
#[derive(Debug, Clone)]
pub struct Opened {
    pub log: OrgLog,
    /// The keys of every epoch, checked against the log, by epoch.
    pub keys: Vec<EpochKeys>,
    /// The genesis envelope's hash, to pin.
    pub genesis: Hash,
    /// The files that did not count, ordered by file hash.
    pub skipped: Vec<Skipped>,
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
}

/// An entry that opened.
struct Candidate {
    file: Hash,
    epoch: u64,
    envelope: Envelope,
    entry: Entry,
}

/// Opens the sealed log in `files`, in any order, for `reader`.
///
/// The verdict depends on the set of files alone. Identical files count
/// once and entries that do not verify are skipped; a fork, a withheld
/// entry, a genesis other than the pinned one, and keys that do not match
/// the replayed log refuse the whole log.
///
/// # Errors
///
/// Returns why the log is refused.
pub fn open<'f>(
    reader: &Reader<'_>,
    files: impl IntoIterator<Item = &'f [u8]>,
) -> Result<Opened, Refusal> {
    let ids = reader.ids;
    let keys = walk_back(ids, reader.epoch, reader.keys, reader.chain).map_err(Refusal::Keys)?;
    let mut skipped = Vec::new();
    let mut by_seq = unseal_all(ids, &keys, files, &mut skipped);
    let (mut log, genesis) = pick_genesis(reader, by_seq.remove(&0), &mut skipped)?;
    loop {
        let seq = log.state().next_seq;
        let Some(candidates) = by_seq.remove(&seq) else {
            break;
        };
        let head = log.head();
        let (extending, unchained): (Vec<_>, Vec<_>) = candidates
            .into_iter()
            .partition(|candidate| candidate.entry.prev == Some(head));
        by_seq.insert(seq, unchained);
        match extend(&log, ids.store, extending, &mut skipped)? {
            Some(next) => log = next,
            None => break,
        }
    }
    for (seq, candidates) in by_seq {
        for candidate in candidates {
            if seq >= log.state().next_seq
                && let Some(signer) = active_signer(log.state(), &candidate)
            {
                return Err(Refusal::Withheld { seq, signer });
            }
            skipped.push(Skipped {
                file: candidate.file,
                reason: Skip::Unchained { seq },
            });
        }
    }
    check_keys(reader, &log, &keys)?;
    skipped.sort_by_key(|skipped| skipped.file);
    Ok(Opened {
        log,
        keys,
        genesis,
        skipped,
    })
}

/// Opens every distinct file that `keys` open and that holds an entry of
/// the file store's organization, grouped by sequence number and ordered
/// by file hash.
fn unseal_all<'f>(
    ids: StoreIds,
    keys: &[EpochKeys],
    files: impl IntoIterator<Item = &'f [u8]>,
    skipped: &mut Vec<Skipped>,
) -> BTreeMap<u64, Vec<Candidate>> {
    let files: BTreeMap<Hash, &[u8]> = files
        .into_iter()
        .map(|bytes| (Hash::of(bytes), bytes))
        .collect();
    let mut by_seq: BTreeMap<u64, Vec<Candidate>> = BTreeMap::new();
    for (file, bytes) in files {
        let opened = epoch_of(bytes).ok().and_then(|epoch| {
            let keys = keys.get(usize::try_from(epoch).ok()?)?;
            Some((epoch, unseal(ids, keys, bytes).ok()?))
        });
        let Some((epoch, envelope)) = opened else {
            skipped.push(Skipped {
                file,
                reason: Skip::Unreadable,
            });
            continue;
        };
        match envelope.open::<Entry>() {
            Ok(entry) if entry.org == ids.org => {
                by_seq.entry(entry.seq).or_default().push(Candidate {
                    file,
                    epoch,
                    envelope,
                    entry,
                });
            }
            _ => skipped.push(Skipped {
                file,
                reason: Skip::Malformed,
            }),
        }
    }
    by_seq
}

/// The log after the one entry among `extending` that it admits, sealed
/// under the epoch the rule names; `None` when it admits none.
fn extend(
    log: &OrgLog,
    store: Id,
    extending: Vec<Candidate>,
    skipped: &mut Vec<Skipped>,
) -> Result<Option<OrgLog>, Refusal> {
    let seq = log.state().next_seq;
    let mut accepted: BTreeMap<Hash, OrgLog> = BTreeMap::new();
    for candidate in extending {
        let mut next = log.clone();
        if let Err(rejection) = next.append(candidate.envelope.clone()) {
            skipped.push(Skipped {
                file: candidate.file,
                reason: Skip::Rejected { seq, rejection },
            });
            continue;
        }
        if candidate.epoch != sealing_epoch(next.state(), store) {
            skipped.push(Skipped {
                file: candidate.file,
                reason: Skip::WrongEpoch { seq },
            });
            continue;
        }
        match accepted.entry(candidate.envelope.hash()) {
            Slot::Occupied(_) => skipped.push(Skipped {
                file: candidate.file,
                reason: Skip::Duplicate,
            }),
            Slot::Vacant(slot) => {
                slot.insert(next);
            }
        }
    }
    if accepted.len() > 1 {
        return Err(Refusal::Forked {
            seq,
            heads: accepted.into_keys().collect(),
        });
    }
    Ok(accepted.pop_first().map(|(_, next)| next))
}

/// The genesis among the files at sequence number 0 that `reader` accepts.
fn pick_genesis(
    reader: &Reader<'_>,
    candidates: Option<Vec<Candidate>>,
    skipped: &mut Vec<Skipped>,
) -> Result<(OrgLog, Hash), Refusal> {
    let mut valid: BTreeMap<Hash, (Hash, OrgLog)> = BTreeMap::new();
    for candidate in candidates.unwrap_or_default() {
        let log = match OrgLog::genesis(candidate.envelope.clone()) {
            Ok(log) if candidate.epoch == sealing_epoch(log.state(), reader.ids.store) => log,
            Ok(_) => {
                skipped.push(Skipped {
                    file: candidate.file,
                    reason: Skip::WrongEpoch { seq: 0 },
                });
                continue;
            }
            Err(rejection) => {
                skipped.push(Skipped {
                    file: candidate.file,
                    reason: Skip::Rejected { seq: 0, rejection },
                });
                continue;
            }
        };
        match valid.entry(candidate.envelope.hash()) {
            Slot::Occupied(_) => skipped.push(Skipped {
                file: candidate.file,
                reason: Skip::Duplicate,
            }),
            Slot::Vacant(slot) => {
                slot.insert((candidate.file, log));
            }
        }
    }
    let chosen = match reader.genesis {
        Genesis::Pinned(hash) => match valid.remove(&hash) {
            Some((_, log)) => (log, hash),
            None if valid.is_empty() => return Err(Refusal::NoGenesis),
            None => return Err(Refusal::GenesisMismatch),
        },
        Genesis::FirstUse => {
            if valid.len() > 1 {
                return Err(Refusal::AmbiguousGenesis);
            }
            let (hash, (_, log)) = valid.pop_first().ok_or(Refusal::NoGenesis)?;
            (log, hash)
        }
    };
    for (file, _) in valid.into_values() {
        skipped.push(Skipped {
            file,
            reason: Skip::Unchained { seq: 0 },
        });
    }
    Ok(chosen)
}

/// The author of `candidate` when it is an active device of `state` and
/// its signature verifies.
fn active_signer(state: &OrgState, candidate: &Candidate) -> Option<Id> {
    let author = candidate.entry.author;
    let record = state.active_device(author)?;
    candidate
        .envelope
        .verify_by(Context::LogEntry, author, &record.signing_key)
        .ok()
        .map(|()| author)
}

/// Checks the replayed log against the reader: one store, the file
/// store's; every epoch up to the reader's is in the log and its keys match
/// the commitment; and the log entitles the reader to the keys.
fn check_keys(reader: &Reader<'_>, log: &OrgLog, keys: &[EpochKeys]) -> Result<(), Refusal> {
    let state = log.state();
    let stores: BTreeSet<Id> = state.stores.keys().copied().collect();
    if stores.iter().any(|store| *store != reader.ids.store) {
        return Err(Refusal::ForeignStore);
    }
    let store = reader.ids.store;
    // Every epoch up to the reader's must be in the log. None after it can
    // be: a rotation is sealed under the keys it introduces, which the
    // reader's keys do not reach, so the reader's epoch is the current one.
    for (epoch, keys) in (0..).zip(keys) {
        let record = log
            .epoch(store, epoch)
            .ok_or(Refusal::MissingEpoch { epoch })?;
        check_commitments(
            store,
            epoch,
            keys,
            &record.names_commit,
            &record.data_commit,
        )
        .map_err(|_| Refusal::Commitment { epoch })?;
    }
    let entitled = state.entitled(store, state.last_time);
    if !entitled.full.contains(&reader.device) && !entitled.names_only.contains(&reader.device) {
        return Err(Refusal::NotEntitled);
    }
    Ok(())
}
