// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An open file store.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::Id;
use pasejo_protocol::crypto::open_chain;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::entries::RotationDue;
use pasejo_protocol::filestore::index::{
    self, Blocker, Fault, Index, PinnedVersionGone, Standing, View,
};
use pasejo_protocol::filestore::merge::{NameConflict, merge, open_version};
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{Genesis, Opened, Skip, epoch_of};
use pasejo_protocol::log::{OrgLog, OrgState};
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

/// Log files no key opens, which say that they belong to an epoch the log
/// does not reach.
fn unread_entries(inputs: &Inputs, log: &Opened) -> Vec<UnreadEntry> {
    let unreadable: BTreeSet<Hash> = log
        .skipped
        .iter()
        .filter(|skipped| skipped.reason == Skip::Unreadable)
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
            (unreadable.contains(file) && epoch >= log.keys.len() as u64).then_some(UnreadEntry {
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
    let unseen: Vec<UnreadEntry> = unread
        .iter()
        .filter(|entry| !aside.contains(&entry.file))
        .copied()
        .collect();
    if !unseen.is_empty() {
        blocks.push(Block::UnseenRotation(unseen));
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
        Block::OnlyWaiting(versions) => Refusal::OnlyWaiting(versions.clone()),
    }
}

/// The files a store over its limits can lose. Without an open log only
/// log files are judged, and only when some of them open: a device whose
/// keys open nothing cannot tell its own store from junk.
pub(super) fn removable(inputs: &Inputs, judged: Option<(&Opened, &Index)>) -> Removable {
    let mut listed = Removable::default();
    let Some((log, index)) = judged else {
        let opens = |bytes: &[u8]| {
            inputs.held.iter().any(|held| {
                pasejo_protocol::filestore::sealed::unseal(inputs.ids, &held.keys, bytes).is_ok()
            })
        };
        let files: Vec<(FilePath, bool, bool)> = inputs
            .loaded
            .area(Area::Log)
            .map(|(path, bytes)| (*path, epoch_of(bytes).is_err(), opens(bytes)))
            .collect();
        let any = files.iter().any(|(_, _, opens)| *opens);
        for (path, unparsable, opens) in files {
            if unparsable {
                listed.junk.push(path);
            } else if any && !opens {
                listed.unproven.push(path);
            }
        }
        return listed;
    };
    let skips: BTreeMap<Hash, &Skip> = log
        .skipped
        .iter()
        .map(|skipped| (skipped.file, &skipped.reason))
        .collect();
    let epochs = log.keys.len() as u64;
    for (path, bytes) in inputs.loaded.area(Area::Log) {
        let FilePath::Log { file, .. } = path else {
            continue;
        };
        match skips.get(file) {
            Some(Skip::Unreadable) if epoch_of(bytes).is_ok_and(|epoch| epoch >= epochs) => {
                listed.unproven.push(*path);
            }
            Some(Skip::Unreadable | Skip::Malformed) => listed.junk.push(*path),
            _ => {}
        }
    }
    let mut junk: BTreeSet<Hash> = index.malformed().iter().copied().collect();
    let mut unproven: BTreeSet<Hash> = BTreeSet::new();
    let known = &log.log.state().devices;
    for version in index.versions() {
        match version.standing {
            Standing::Invalid(Fault::Signature) => junk.extend(&version.files),
            Standing::Pending { .. }
                if version
                    .authors
                    .iter()
                    .all(|author| !known.contains_key(author)) =>
            {
                unproven.extend(&version.files);
            }
            _ => {}
        }
    }
    for (path, _) in inputs.loaded.area(Area::Index) {
        let FilePath::Index { file, .. } = path else {
            continue;
        };
        if junk.contains(file) {
            listed.junk.push(*path);
        } else if unproven.contains(file) {
            listed.unproven.push(*path);
        }
    }
    for (path, bytes) in inputs.loaded.area(Area::Chain) {
        let Some((epoch, link)) = parse_link(path, bytes) else {
            listed.junk.push(*path);
            continue;
        };
        match usize::try_from(epoch).ok().and_then(|at| log.keys.get(at)) {
            None => listed.unproven.push(*path),
            Some(keys) if epoch == 0 || open_chain(log.ids.store, epoch, keys, &link).is_err() => {
                listed.junk.push(*path);
            }
            Some(_) => {}
        }
    }
    listed
}

impl Judged {
    /// Judges the index versions of `inputs` under the opened `log` and
    /// moves what the device trusts to the result.
    pub fn new(inputs: &mut Inputs, log: Opened) -> Result<Self> {
        let versions = inputs.loaded.area(Area::Index).map(|(_, bytes)| bytes);
        let index = index::judge(&log, &mut inputs.verified, versions);
        if inputs.loaded.over {
            return Err(Refusal::TooManyFiles(removable(inputs, Some((&log, &index)))).into());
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
                &inputs.aside,
                &inputs.seat,
                ring.full(),
            ),
        };
        let malformed: BTreeSet<Hash> = index.malformed().iter().copied().collect();
        let mut unusable = inputs.loaded.unusable.clone();
        unusable.extend(inputs.loaded.area(Area::Index).filter_map(|(path, _)| {
            matches!(path, FilePath::Index { file, .. } if malformed.contains(file))
                .then_some(*path)
        }));
        let report = Report {
            unusable,
            unread,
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
    /// person decided who was shown them. Files that [`Report::unread`]
    /// does not list are left alone.
    ///
    /// A real rotation looks the same as junk. If one of the files belongs
    /// to one, whoever it removed can read what is written from now on.
    /// The files stay part of every opening and count once their keys
    /// arrive.
    pub fn set_aside(&mut self, shown: &[UnreadEntry]) {
        let judged = &mut self.judged;
        let listed = shown
            .iter()
            .filter(|entry| judged.report.unread.contains(entry));
        self.inputs.aside.extend(listed.map(|entry| entry.file));
        judged.view.access = access(
            &judged.log,
            &judged.index,
            &judged.report.unread,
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
