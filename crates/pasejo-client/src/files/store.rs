// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An open file store.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::Id;
use pasejo_protocol::crypto::{EpochKeys, open_chain};
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::envelope::{Context, Envelope};
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::entries::RotationDue;
use pasejo_protocol::filestore::index::{
    self, Blocker, Fault, Index, PinnedVersionGone, Standing, VersionFile, View,
};
use pasejo_protocol::filestore::merge::{NameConflict, merge, open_version};
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{Genesis, Opened, Skip, epoch_of, unseal};
use pasejo_protocol::filestore::verified::Verified;
use pasejo_protocol::log::{Entry, OrgLog, OrgState};
use pasejo_protocol::store::{
    IndexEntry, IndexPlain, LookupPlain, ObjectPlain, OtpParams, open_lookup,
};

use super::access::{Area, StoreFiles};
use super::limits::Filling;
use super::load::parse_link;
use super::memory::Memory;
use super::open::{Inputs, Seat};
use super::pack::PackFiles;
use super::refusal::{Person, Refusal, Removable, UnreadEntry};
use crate::error::{Error, Result, Unavailable};
use crate::keys::KeyRing;
use crate::opened::{
    Access, Block, Committed, Lookup, OpenedStore, ReadOnly, Remembered, StoreView, WaitingVersion,
    read_only,
};
use crate::store::{Changes, Kind, entries};

/// A store kept as files, open with this device's keys.
///
/// Calls that read or write files need the caller's lock on the store.
#[derive(Debug, Clone)]
pub struct FileStore<F> {
    pub(super) files: F,
    pub(super) inputs: Inputs,
    pub(super) judged: Judged,
}

/// What an opening noticed about the files, none of which keeps the store
/// from opening.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Files that never count: damaged ones, oversized ones, and index
    /// files that hold no version.
    pub unusable: BTreeSet<FilePath>,
    /// Log files that no key of this device opens, whether set aside or
    /// not.
    pub unread: Vec<UnreadEntry>,
    /// Log files with an entry only a newer release can read or that follows
    /// one, whether set aside or not.
    pub newer: Vec<UnreadEntry>,
    /// Files of no use, wrappings for this device among them, which
    /// [`remove_listed`](super::remove_listed) takes once the person
    /// confirmed them.
    pub removable: Removable,
    /// Versions whose index does not decrypt.
    pub undecipherable: Vec<Hash>,
    /// Epochs the device holds keys of and the log does not reach, as after
    /// a rotation that stopped before its log entry.
    pub ahead: Vec<u64>,
    /// The limits the store has reached half of.
    pub filling: Vec<Filling>,
}

/// The store as its log and its index versions make it.
#[derive(Debug, Clone)]
pub(super) struct Judged {
    pub log: Opened,
    pub index: Index,
    pub ring: KeyRing,
    pub view: StoreView,
    pub report: Report,
}

/// Log files no key opens. Of a newer epoch than the log reaches, one may be
/// a rotation this device was not told of; of any other, the rotation of
/// somebody who did not know of this branch. One without a header is junk.
pub(super) fn unread_entries(inputs: &Inputs, log: &Opened) -> Vec<UnreadEntry> {
    skipped_entries(inputs, log, |reason| *reason == Skip::Unreadable)
}

/// The log files with a header that were skipped for a reason `wanted`
/// accepts.
fn skipped_entries(
    inputs: &Inputs,
    log: &Opened,
    wanted: impl Fn(&Skip) -> bool,
) -> Vec<UnreadEntry> {
    let skipped: BTreeSet<Hash> = log
        .skipped
        .iter()
        .filter(|skipped| wanted(&skipped.reason))
        .map(|skipped| skipped.file)
        .collect();
    inputs
        .loaded
        .area(Area::Log)
        .filter_map(|(path, bytes)| {
            let FilePath::Log { seq, file } = path else {
                return None;
            };
            let epoch = epoch_of(bytes).ok()?;
            skipped.contains(file).then_some(UnreadEntry {
                position: *seq,
                epoch,
                file: *file,
            })
        })
        .collect()
}

/// Whether the device may write, going by the log, the index, the person's
/// decisions and who asks.
fn access(
    log: &Opened,
    index: &Index,
    unread: &[UnreadEntry],
    newer: &[UnreadEntry],
    aside: &BTreeSet<Hash>,
    seat: &Seat,
    full: bool,
) -> Access {
    let Seat::Device(device) = seat else {
        return Access::ReadOnly(ReadOnly::Keyholder);
    };
    let state = log.log.state();
    // No right in a file store ends by the clock, so the log's own time
    // serves.
    if let Some(reason) = read_only(state, log.ids.store, device.id, full, state.last_time) {
        return Access::ReadOnly(reason);
    }
    let mut blocks: Vec<Block> = index
        .blockers()
        .into_iter()
        .map(|blocker| match blocker {
            Blocker::Foreign => Block::ForeignBranch,
            Blocker::Pending(version) => Block::FilesMissing(version),
            Blocker::RotationDue(due) => Block::RotationDue(due),
        })
        .collect();
    let undecided = |entries: &[UnreadEntry]| -> Vec<UnreadEntry> {
        let entries = entries.iter().copied();
        entries
            .filter(|entry| !aside.contains(&entry.file))
            .collect()
    };
    let unseen = undecided(unread);
    if !unseen.is_empty() {
        blocks.push(Block::UnseenRotation(unseen));
    }
    let newer = undecided(newer);
    if !newer.is_empty() {
        blocks.push(Block::NewerRelease(newer));
    }
    if let View::OnlyWaiting(versions) = index.view() {
        blocks.push(Block::OnlyWaiting(
            versions.iter().map(|version| version.hash).collect(),
        ));
    }
    if blocks.is_empty() {
        Access::Writable
    } else {
        Access::Blocked(blocks)
    }
}

fn people(state: &OrgState, users: &BTreeSet<Id>) -> Vec<Person> {
    users
        .iter()
        .map(|user| Person {
            user: *user,
            devices: state
                .devices_of(*user)
                .map(|device| device.label.clone())
                .collect(),
        })
        .collect()
}

/// What a write answers while `block` stands.
pub(super) fn refusal_of(block: &Block, state: &OrgState) -> Refusal {
    match block {
        Block::ForeignBranch => Refusal::ForeignBranch,
        Block::FilesMissing(version) => Refusal::FilesMissing(Some(*version)),
        Block::RotationDue(RotationDue {
            rotators, rescuers, ..
        }) => Refusal::RotationDue {
            rotators: people(state, rotators),
            rescuers: people(state, rescuers),
        },
        Block::UnseenRotation(entries) => Refusal::UnseenRotation(entries.clone()),
        Block::NewerRelease(entries) => Refusal::NewerRelease(entries.clone()),
        Block::OnlyWaiting(versions) => Refusal::OnlyWaiting(versions.clone()),
    }
}

/// A log file that a key set the device reaches opens.
struct Reading<'a> {
    path: FilePath,
    skip: Option<&'a Skip>,
    epoch: u64,
    /// Which of the key sets of `epoch` opens it.
    set: usize,
    /// Whether the open log commits to that key set.
    committed: bool,
    envelope: Envelope,
}

impl Reading<'_> {
    /// Whether the entry keeps every rule in this file.
    const fn sound(&self) -> bool {
        matches!(self.skip, None | Some(Skip::Duplicate))
    }
}

/// The log files that can go, going by why each one does not count.
fn removable_log(
    inputs: &mut Inputs,
    sets: &BTreeMap<u64, Vec<EpochKeys>>,
    log: Option<&Opened>,
) -> Removable {
    let skipped = log.map_or_else(|| inputs.sift_log(), |log| log.skipped.clone());
    let skips: BTreeMap<Hash, &Skip> = skipped
        .iter()
        .map(|skipped| (skipped.file, &skipped.reason))
        .collect();
    let newest = sets.keys().next_back().copied();
    let mut listed = Removable::default();
    let mut readings = Vec::new();
    for (path, bytes) in inputs.loaded.area(Area::Log) {
        let FilePath::Log { file, .. } = path else {
            continue;
        };
        let Ok(epoch) = epoch_of(bytes) else {
            listed.junk.push(*path);
            continue;
        };
        let skip = skips.get(file).copied();
        match skip {
            Some(Skip::Malformed) => listed.junk.push(*path),
            Some(Skip::Newer) => listed.unproven.push(*path),
            // Without an open log a missing chain link may be why a file of
            // an older epoch does not open.
            Some(Skip::Unreadable) => {
                if log.is_some()
                    || sets.contains_key(&epoch)
                    || newest.is_some_and(|newest| epoch > newest)
                {
                    listed.unproven.push(*path);
                }
            }
            _ => {
                let opened =
                    sets.get(&epoch)
                        .into_iter()
                        .flatten()
                        .enumerate()
                        .find_map(|(set, keys)| {
                            Some((set, keys, unseal(inputs.ids, keys, bytes).ok()?))
                        });
                if let Some((set, keys, envelope)) = opened {
                    let ours = log.and_then(|log| log.keys.get(usize::try_from(epoch).ok()?));
                    readings.push(Reading {
                        path: *path,
                        skip,
                        epoch,
                        set,
                        committed: ours.is_some_and(|ours| ours.names == keys.names),
                        envelope,
                    });
                }
            }
        }
    }
    // An entry no accepted one leads to says something only when the device
    // reads every epoch and every entry before it.
    let readable = newest.is_some_and(|newest| (0..=newest).all(|epoch| sets.contains_key(&epoch)))
        && !skipped.iter().any(|skipped| skipped.reason == Skip::Newer)
        && !inputs
            .loaded
            .damaged
            .iter()
            .any(|path| matches!(path, FilePath::Log { .. }));
    let committed: BTreeSet<Hash> = readings
        .iter()
        .filter(|reading| reading.sound() && reading.committed)
        .map(|reading| reading.envelope.hash())
        .collect();
    let mut seen: BTreeSet<(Hash, u64, usize)> = BTreeSet::new();
    for reading in readings {
        // Of files equal in every respect that counts, the first by path is
        // enough. Everybody keeps the same one, so two people who clean up
        // at once do not take all of them. An entry's hash leaves the
        // signatures out, which were checked for the sound ones alone.
        let same = if reading.sound() {
            Some(reading.envelope.hash())
        } else {
            serde_json::to_vec(&reading.envelope)
                .ok()
                .map(|bytes| Hash::of(&bytes))
        };
        if same.is_some_and(|same| !seen.insert((same, reading.epoch, reading.set))) {
            listed.junk.push(reading.path);
            continue;
        }
        let unproven = match reading.skip {
            // A copy under planted keys beside one under the store's.
            None | Some(Skip::Duplicate) => {
                !reading.committed && committed.contains(&reading.envelope.hash())
            }
            // Under other keys than the log's anybody can claim any author,
            // and a check that fails is paid for at every opening.
            Some(Skip::Unchained { .. } | Skip::AfterNewer { .. }) => log.map_or(readable, |log| {
                !(reading.committed
                    && signed_by_known(log, &mut inputs.verified, &reading.envelope))
            }),
            Some(_) => true,
        };
        if unproven {
            listed.unproven.push(reading.path);
        }
    }
    listed
}

/// Whether a device the log knows signed the entry in `envelope` as its
/// author.
fn signed_by_known(log: &Opened, verified: &mut Verified, envelope: &Envelope) -> bool {
    let Ok(entry) = envelope.open::<Entry>() else {
        return false;
    };
    let signature = envelope
        .signatures
        .iter()
        .find(|signature| signature.device == entry.author);
    let device = log.log.state().devices.get(&entry.author);
    device.zip(signature).is_some_and(|(device, signature)| {
        let key = &device.record.signing_key;
        verified
            .check(Context::LogEntry, &envelope.payload.0, key, signature)
            .is_ok()
    })
}

/// Whether `bytes` are a signed version of `store` in a form this release
/// does not know.
fn newer_version(store: Id, bytes: &[u8]) -> bool {
    #[derive(serde::Deserialize)]
    struct Named {
        store: Id,
    }
    serde_json::from_slice::<Envelope>(bytes).is_ok_and(|envelope| {
        envelope.signers().next().is_some()
            && envelope
                .open::<Named>()
                .is_ok_and(|payload| payload.store == store)
    })
}

/// The index files that can go, going by the open log.
fn removable_index(inputs: &Inputs, log: &Opened, index: &Index) -> Removable {
    let known = &log.log.state().devices;
    let malformed: BTreeSet<Hash> = index.malformed().iter().copied().collect();
    let mut junk: BTreeSet<Hash> = BTreeSet::new();
    let mut unproven: BTreeSet<Hash> = BTreeSet::new();
    for version in index.versions() {
        let mut signed = BTreeSet::new();
        for VersionFile {
            file,
            author,
            fault,
        } in &version.files
        {
            let known = known.contains_key(author);
            match version.standing {
                _ if fault.is_some() => junk.insert(*file),
                // The parent counts as soon as a better file of it arrives.
                Standing::Invalid(Fault::Parent) => unproven.insert(*file),
                // The other faults follow from the log entry and the parents
                // that the version names, which no branch changes.
                Standing::Invalid(_) => junk.insert(*file),
                Standing::Pending { .. } if !known => unproven.insert(*file),
                // The same author signed it twice, and both were checked. The
                // files are in the order of their hashes, so everybody keeps
                // the same one.
                _ if known && !signed.insert(*author) => junk.insert(*file),
                _ => false,
            };
        }
    }
    let mut listed = Removable::default();
    for (path, bytes) in inputs.loaded.area(Area::Index) {
        let FilePath::Index { file, .. } = path else {
            continue;
        };
        let newer = malformed.contains(file) && newer_version(inputs.ids.store, bytes);
        if newer || unproven.contains(file) {
            listed.unproven.push(*path);
        } else if malformed.contains(file) || junk.contains(file) {
            listed.junk.push(*path);
        }
    }
    listed
}

/// The chain links that can go.
fn removable_links(
    inputs: &Inputs,
    sets: &BTreeMap<u64, Vec<EpochKeys>>,
    log: Option<&Opened>,
) -> Removable {
    let store = inputs.ids.store;
    let newest = sets.keys().next_back().copied();
    let introductions = inputs.loaded.introductions(inputs.ids, sets);
    let foreign: BTreeSet<Hash> = log
        .into_iter()
        .flat_map(|log| &log.foreign)
        .map(|entry| entry.hash)
        .collect();
    // Whether the log brings in the keys a link leads back to, or may.
    let belongs = |epoch: u64, keys: &EpochKeys| {
        let Some(log) = log else {
            return introductions.any(epoch, keys);
        };
        let ours = usize::try_from(epoch)
            .ok()
            .and_then(|epoch| log.keys.get(epoch));
        ours.is_some_and(|ours| ours.names == keys.names)
            || introductions
                .of(epoch, keys)
                .any(|entry| foreign.contains(entry))
    };
    let mut listed = Removable::default();
    let mut seen = BTreeSet::new();
    for (path, bytes) in inputs.loaded.area(Area::Chain) {
        let Some((epoch, link)) = parse_link(path, bytes) else {
            listed.junk.push(*path);
            continue;
        };
        let Some(previous) = epoch.checked_sub(1) else {
            listed.junk.push(*path);
            continue;
        };
        let Some(keys) = sets.get(&epoch) else {
            // A rotation this device has no keys of has a link of its own.
            // Below the newest keys held, a missing link may be why there
            // are none.
            if log.is_some() || newest.is_some_and(|newest| epoch > newest) {
                listed.unproven.push(*path);
            }
            continue;
        };
        let opened = keys.iter().enumerate().find_map(|(set, keys)| {
            let back = open_chain(store, epoch, keys, &link).ok()?;
            Some((set, back))
        });
        match opened {
            // A rotation on another branch has a link that opens with keys
            // this device may lack.
            None => listed.unproven.push(*path),
            Some((set, back)) => {
                // A reader of names alone cannot open the part that leads to
                // the data key, so only the same bytes make a copy. Others
                // are on no list: one of them is the real link.
                let data = match &back.data {
                    Some(data) => Hash::of(&data.0),
                    None => Hash::of(&link.prev_data),
                };
                let leads_to = (epoch, set, Hash::of(&back.names.0), data);
                if !seen.insert(leads_to) {
                    listed.junk.push(*path);
                } else if inputs.loaded.log_whole() && !belongs(previous, &back) {
                    listed.unproven.push(*path);
                }
            }
        }
    }
    listed
}

/// The files read by this opening that the store can lose, wrappings aside.
pub(super) fn removable(inputs: &mut Inputs, judged: Option<(&Opened, &Index)>) -> Removable {
    let sets = inputs.key_sets();
    let log = judged.map(|(log, _)| log);
    let mut listed = removable_log(inputs, &sets, log);
    if let Some((log, index)) = judged {
        listed = listed.and(removable_index(inputs, log, index));
    }
    listed.add_damaged(&inputs.loaded.damaged);
    listed.and(removable_links(inputs, &sets, log))
}

impl Judged {
    /// Judges the index versions of `inputs` under the opened `log` and
    /// moves what the device trusts to the result.
    pub fn new(inputs: &mut Inputs, log: Opened) -> Result<Self> {
        let versions = inputs.loaded.area(Area::Index).map(|(_, bytes)| bytes);
        let index = index::judge(&log, &mut inputs.verified, versions);
        if inputs.loaded.over {
            let listed = removable(inputs, Some((&log, &index)));
            return Err(Refusal::TooManyFiles(listed.and(inputs.useless_wrappings())).into());
        }
        index
            .check_pin(&inputs.trust.index)
            .map_err(|PinnedVersionGone(version)| Refusal::PinnedVersionGone(version))?;
        let store = inputs.ids.store;
        let ring = (0_u64..)
            .zip(&log.keys)
            .fold(None, |ring: Option<KeyRing>, (epoch, keys)| {
                Some(KeyRing::generated(
                    store,
                    epoch,
                    keys.clone(),
                    ring.as_ref(),
                ))
            })
            .ok_or_else(|| Error::from(Unavailable::StoreWithoutKeys))?;
        let merged = merge(&index, |version| open_version(&log, version).ok()).unwrap_or_default();
        let unread = unread_entries(inputs, &log);
        let newer = skipped_entries(inputs, &log, |reason| {
            matches!(reason, Skip::Newer | Skip::AfterNewer { .. })
        });
        let tips = match index.view() {
            View::Tips(tips) => tips.iter().map(|version| version.hash).collect(),
            View::OnlyWaiting(_) | View::Empty => Vec::new(),
        };
        let view = StoreView {
            plain: merged.plain,
            tips,
            conflicts: merged.conflicts,
            waiting: index
                .waiting()
                .into_iter()
                .map(|version| WaitingVersion {
                    hash: version.hash,
                    authors: version.authors.clone(),
                    time: version.payload.time,
                })
                .collect(),
            access: access(
                &log,
                &index,
                &unread,
                &newer,
                &inputs.aside,
                &inputs.seat,
                ring.full(),
            ),
        };
        let malformed: BTreeSet<Hash> = index.malformed().iter().copied().collect();
        let mut unusable = inputs.loaded.oversized.clone();
        unusable.extend(&inputs.loaded.damaged);
        unusable.extend(inputs.loaded.area(Area::Index).filter_map(|(path, _)| {
            matches!(path, FilePath::Index { file, .. } if malformed.contains(file))
                .then_some(*path)
        }));
        let report = Report {
            unusable,
            unread,
            newer,
            removable: removable(inputs, Some((&log, &index))).and(inputs.useless_wrappings()),
            undecipherable: merged.unreadable,
            ahead: log.ahead.clone(),
            filling: inputs.loaded.filling.clone(),
        };
        inputs.trust.genesis = Genesis::Pinned(log.genesis);
        inputs.trust.head = Some(log.pin());
        inputs.trust.index = index.next_pin(&inputs.trust.index);
        inputs.trust.known = true;
        Ok(Self {
            log,
            index,
            ring,
            view,
            report,
        })
    }
}

/// What tells two values of an entry apart.
type Held = (Id, u64, Hash);

const fn held(entry: &IndexEntry) -> Held {
    (entry.id, entry.version, entry.hash)
}

impl<F: StoreFiles> FileStore<F> {
    pub(super) const fn new(files: F, inputs: Inputs, judged: Judged) -> Self {
        Self {
            files,
            inputs,
            judged,
        }
    }

    /// The same store over other files that hold the same.
    pub(super) fn moved_to<G: StoreFiles>(self, files: G) -> FileStore<G> {
        FileStore {
            files,
            inputs: self.inputs,
            judged: self.judged,
        }
    }

    #[must_use]
    pub const fn ids(&self) -> StoreIds {
        self.inputs.ids
    }

    /// The membership log of the store.
    #[must_use]
    pub const fn log(&self) -> &OrgLog {
        &self.judged.log.log
    }

    /// What the opening noticed about the files.
    #[must_use]
    pub const fn report(&self) -> &Report {
        &self.judged.report
    }

    /// The files the store is read from.
    #[must_use]
    pub const fn files(&self) -> &F {
        &self.files
    }

    /// Lets this device write in spite of the log files `shown`, as the
    /// person decided who was shown them. Files that neither
    /// [`Report::unread`] nor [`Report::newer`] lists are left alone.
    ///
    /// A real rotation looks the same as junk, be it on this branch or on
    /// another one. If one of the files belongs to one, whoever it removed
    /// can read what is written from now on.
    /// The files stay part of every opening and count once their keys
    /// arrive.
    pub fn set_aside(&mut self, shown: &[UnreadEntry]) {
        let judged = &mut self.judged;
        let report = &judged.report;
        let listed = shown
            .iter()
            .filter(|entry| report.unread.contains(entry) || report.newer.contains(entry));
        self.inputs.aside.extend(listed.map(|entry| entry.file));
        judged.view.access = access(
            &judged.log,
            &judged.index,
            &judged.report.unread,
            &judged.report.newer,
            &self.inputs.aside,
            &self.inputs.seat,
            judged.ring.full(),
        );
    }

    /// What the device keeps and hands back at the next opening.
    ///
    /// # Panics
    ///
    /// Never: an open store knows its genesis and its head.
    #[must_use]
    #[allow(clippy::expect_used)]
    pub fn memory(&self) -> Memory {
        self.inputs
            .memory()
            .expect("an open store has pinned its genesis and its head")
    }

    /// The object `entry` names, or `None` when it has not arrived.
    pub(super) fn object(&self, entry: &IndexEntry) -> Result<Option<ObjectPlain>> {
        self.files
            .read(&FilePath::of_object(entry))?
            .map(|bytes| Ok(self.judged.log.open_object(entry, &bytes)?))
            .transpose()
    }

    /// The lookup fields of the entries in `plain`, from the lookup objects
    /// of `versions`.
    pub(super) fn lookup_from(&self, versions: &[Hash], plain: &IndexPlain) -> Result<Lookup> {
        let mut texts: BTreeMap<Held, String> = BTreeMap::new();
        let mut passkeys = BTreeMap::new();
        let store = self.inputs.ids.store;
        self.judged.ring.current().data()?;
        for hash in versions {
            let Some(version) = self.judged.index.get(hash) else {
                continue;
            };
            let Ok(theirs) = open_version(&self.judged.log, version) else {
                continue;
            };
            let payload = &version.payload;
            let Some(file) = payload.lookup_hash else {
                continue;
            };
            let Some(bytes) = self.files.read(&FilePath::Lookup { file })? else {
                continue;
            };
            let keys = self.judged.ring.epoch(payload.epoch)?.data()?;
            let Ok(lookup) = open_lookup(store, payload.epoch, payload.version, keys, &bytes)
            else {
                continue;
            };
            // Texts made for other lookup keys may lack fields.
            if theirs.settings.uri_keys == plain.settings.uri_keys
                && theirs.settings.username_keys == plain.settings.username_keys
            {
                for (name, entry) in &theirs.secrets {
                    if let Some(text) = lookup.secrets.get(name) {
                        texts.insert(held(entry), text.clone());
                    }
                }
            }
            for (name, entry) in &theirs.passkeys {
                if let Some(metadata) = lookup.passkeys.get(name) {
                    passkeys.insert(held(entry), metadata.clone());
                }
            }
        }
        let mut lookup = LookupPlain::default();
        let mut incomplete = BTreeSet::new();
        for (name, entry) in &plain.secrets {
            if let Some(text) = texts.get(&held(entry)) {
                lookup.secrets.insert(name.clone(), text.clone());
            } else {
                incomplete.insert((Kind::Secret, name.clone()));
            }
        }
        for (name, entry) in &plain.passkeys {
            if let Some(metadata) = passkeys.get(&held(entry)) {
                lookup.passkeys.insert(name.clone(), metadata.clone());
            } else {
                incomplete.insert((Kind::Passkey, name.clone()));
            }
        }
        Ok(Lookup {
            plain: lookup,
            incomplete,
        })
    }

    /// The one-time password every side of the conflicts about `name`
    /// means, when they differ in the counter alone: the one with the
    /// highest counter, so that no code is used twice.
    pub(super) fn furthest(
        &self,
        name: &str,
        conflicts: &[NameConflict],
    ) -> Result<Option<OtpParams>> {
        let mut furthest: Option<OtpParams> = None;
        for conflict in conflicts {
            let NameConflict::Entry {
                kind: Kind::Otp,
                name: about,
                current,
                other,
                ..
            } = conflict
            else {
                continue;
            };
            if about != name {
                continue;
            }
            let (Some(current), Some(other)) = (current, other) else {
                return Ok(None);
            };
            for entry in [current, other] {
                let otp = match self.object(entry)? {
                    Some(ObjectPlain::Otp { ref otp }) => otp.clone(),
                    Some(_) => return Ok(None),
                    None => return Err(Refusal::ObjectMissing(name.to_owned()).into()),
                };
                let Some(best) = &mut furthest else {
                    furthest = Some(otp);
                    continue;
                };
                let counter = best.counter.max(otp.counter);
                best.counter = otp.counter;
                if *best != otp {
                    return Ok(None);
                }
                best.counter = counter;
            }
        }
        Ok(furthest)
    }
}

impl FileStore<PackFiles> {
    /// Adds the files of another copy of the store, which the next write
    /// judges.
    pub(super) fn unite(&mut self, other: &PackFiles) -> Result<()> {
        self.files = self.files.unite(other)?;
        Ok(())
    }
}

impl<F: StoreFiles> OpenedStore for FileStore<F> {
    fn view(&self) -> &StoreView {
        &self.judged.view
    }

    fn lookup(&self) -> Result<Lookup> {
        self.lookup_from(&self.judged.view.tips, &self.judged.view.plain)
    }

    fn objects(&self, names: &[(Kind, String)]) -> Result<BTreeMap<(Kind, String), ObjectPlain>> {
        let view = &self.judged.view;
        let mut values = BTreeMap::new();
        for (kind, name) in names {
            let entry = entries(&view.plain, *kind)
                .get(name)
                .ok_or_else(|| Error::from(Unavailable::NoSuchEntry(name.clone())))?;
            let furthest = if *kind == Kind::Otp {
                self.furthest(name, &view.conflicts)?
            } else {
                None
            };
            let value = match furthest {
                Some(otp) => ObjectPlain::Otp { otp },
                None => self
                    .object(entry)?
                    .ok_or_else(|| Error::from(Refusal::ObjectMissing(name.clone())))?,
            };
            values.insert((*kind, name.clone()), value);
        }
        Ok(values)
    }

    fn commit(&mut self, changes: &Changes, adopt: &[Hash]) -> Result<Committed> {
        self.write_version(changes, adopt)
    }

    fn remembered(&self) -> Remembered {
        Remembered::Files(Box::new(self.memory()))
    }
}
