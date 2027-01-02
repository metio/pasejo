// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The index versions of a file store: which of them count, what the store
//! holds now, and what the next version has to name.
//!
//! Nothing serializes the writers, so versions written apart are siblings.
//! A later version absorbs them by naming one parent as `prev` and the
//! others in `merges`. Every version is judged on its own, against the log
//! position it names, and only then does the view follow: a function of the
//! files and the accepted log, never of a pin.
//!
//! A version is the hash of its payload, because parents and pins name
//! that. Several files may hold one payload under different signatures; each
//! is judged by itself and the version stands when one of them does, so
//! nobody spoils somebody else's version by signing it too.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::entries::{RotationDue, rotation_due};
use super::names::FilePath;
use super::sealed::{LogPin, Opened};
use super::verified::Verified;
use crate::device::DeviceRecord;
use crate::encoding::{Hash, Id};
use crate::envelope::{Context, Envelope};
use crate::log::{OrgState, check_index_at};
use crate::store::{IndexPayload, IndexPlain};

/// Why an index version can never count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Fault {
    #[error("it names another store")]
    Store,
    #[error("its parents are malformed")]
    Parents,
    #[error("it does not carry exactly one signature")]
    Signers,
    #[error("its signature does not verify")]
    Signature,
    #[error("its author could not write at the log entry it names")]
    Author,
    #[error("its epoch was not the current one at the log entry it names")]
    Epoch,
    #[error("its number is not one above its highest parent's")]
    Number,
    #[error("it names an older log entry than a parent")]
    HeadOrder,
    #[error("a parent is invalid")]
    Parent,
}

/// What a version is worth under the accepted log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// An author who may write since the entry it names, or a version built
    /// on it that counts, stands behind it.
    Counts,
    /// Valid, but its author lost the right to write and nobody who has it
    /// built on the version. It counts once somebody adopts it by naming it
    /// as a parent.
    Waiting,
    /// A log entry or a parent it names is missing. `blocks` when somebody
    /// who may write now signed it, which shows that files are missing.
    Pending {
        blocks: bool,
    },
    /// It rests on an entry of another branch of the log.
    Foreign,
    Invalid(Fault),
}

/// A file that holds a version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VersionFile {
    pub file: Hash,
    /// Who it says signed it. Checked when there is no `fault` and the
    /// accepted log knows the device.
    pub author: Id,
    /// What is wrong with this file alone. Another file may still bring the
    /// same version in.
    pub fault: Option<Fault>,
}

/// One index version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// The hash of the payload, which parents and pins name.
    pub hash: Hash,
    pub payload: IndexPayload,
    /// Every file that holds the payload, by file hash.
    pub files: Vec<VersionFile>,
    /// Who signed the files that are not invalid. Of a pending or foreign
    /// version, an author the accepted log does not know is a mere claim.
    pub authors: Vec<Id>,
    pub standing: Standing,
    /// The position of the log entry it names.
    at: Option<u64>,
}

impl Version {
    /// The versions it was built on.
    pub fn parents(&self) -> impl Iterator<Item = Hash> + '_ {
        parents(&self.payload)
    }

    /// Whether every rule but the author's standing holds.
    const fn valid(&self) -> bool {
        matches!(self.standing, Standing::Counts | Standing::Waiting)
    }
}

fn parents(payload: &IndexPayload) -> impl Iterator<Item = Hash> + '_ {
    payload.prev.iter().chain(&payload.merges).copied()
}

/// What a store holds now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum View<'a> {
    /// The counting versions that no other counting version was built on.
    /// Several are concurrent edits, which
    /// [`super::merge::merge`] combines. In the order of a merge.
    Tips(Vec<&'a Version>),
    /// Nothing counts, but these valid versions wait for somebody to adopt
    /// one. The store is not empty.
    OnlyWaiting(Vec<&'a Version>),
    /// No valid version at all.
    Empty,
}

/// The index versions a device last accepted.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IndexPin(pub BTreeSet<Hash>);

impl IndexPin {
    /// Gives up a pinned version that waits, by an explicit act of the
    /// person. Answers whether it was pinned.
    pub fn release(&mut self, version: &Hash) -> bool {
        self.0.remove(version)
    }
}

/// What a device remembers of a store between two openings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pins {
    pub log: LogPin,
    pub index: IndexPin,
}

impl Pins {
    /// The pins after the person settled on another head of the log, such
    /// as one of [`super::sealed::Refusal::PinGone`]'s. A pinned version may
    /// rest on an entry the new branch does not hold, so the index is
    /// pinned anew.
    #[must_use]
    pub fn moved_to(head: LogPin) -> Self {
        Self {
            log: head,
            index: IndexPin::default(),
        }
    }
}

/// A pin that holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PinReport {
    /// The pinned versions that wait, which refuses nothing.
    pub waiting: Vec<Hash>,
}

/// A pinned version, or one it was built on, is no longer among the files.
/// Index versions are never collected, so this is a rollback.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the pinned index version {0} is gone")]
pub struct PinnedVersionGone(pub Hash);

/// Why a device must not write yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocker {
    /// The log has another branch.
    Foreign,
    /// Somebody who may write signed a version whose log entry or parent is
    /// missing.
    Pending(Hash),
    /// Somebody who lost access may still hold the current keys.
    RotationDue(RotationDue),
}

/// What the next version names as its parents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parents {
    pub version: u64,
    pub prev: Option<Hash>,
    pub merges: Vec<Hash>,
}

/// Why versions cannot become the parents of the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdoptError {
    #[error("the version {0} does not wait for adoption")]
    NotWaiting(Hash),
    /// Writing without a parent would replace the store by an empty one.
    #[error("every version waits for adoption; name the one to go on from")]
    OnlyWaiting,
}

/// The judged index versions of a store.
#[derive(Debug, Clone)]
pub struct Index {
    store: Id,
    versions: BTreeMap<Hash, Version>,
    /// The files that hold no index version.
    malformed: Vec<Hash>,
    /// The devices that may write, since which position.
    writers: BTreeMap<Id, u64>,
    foreign_log: bool,
    rotation: Option<RotationDue>,
}

/// One file of a version while it is judged.
struct Signed {
    file: Hash,
    author: Id,
    envelope: Envelope,
    fault: Option<Fault>,
}

/// A version while it is judged.
struct Draft {
    payload: IndexPayload,
    at: Option<u64>,
    fault: Option<Fault>,
    files: Vec<Signed>,
}

/// Judges the index envelopes in `files`, in any order, against `log`.
///
/// The result depends on the set of files and the accepted log alone;
/// `verified` only saves work.
#[must_use]
pub fn judge<'f>(
    log: &Opened,
    verified: &mut Verified,
    files: impl IntoIterator<Item = &'f [u8]>,
) -> Index {
    let store = log.ids.store;
    let (mut drafts, malformed) = read(log, store, files);
    check_signatures(log, verified, &mut drafts);
    let writers = log.log.writers_since(store);
    let foreign: BTreeSet<Hash> = log.foreign.iter().map(|entry| entry.hash).collect();
    let mut order: Vec<(u64, Hash)> = drafts
        .iter()
        .map(|(hash, draft)| (draft.payload.version, *hash))
        .collect();
    order.sort_unstable();
    let mut versions: BTreeMap<Hash, Version> = BTreeMap::new();
    for (_, hash) in order {
        let Some(draft) = drafts.get(&hash) else {
            continue;
        };
        let standing = standing(draft, &drafts, &versions, &foreign, &writers);
        let sound =
            |file: &&Signed| matches!(standing, Standing::Invalid(_)) || file.fault.is_none();
        let mut authors: Vec<Id> = draft
            .files
            .iter()
            .filter(sound)
            .map(|file| file.author)
            .collect();
        authors.sort_unstable();
        authors.dedup();
        versions.insert(
            hash,
            Version {
                hash,
                payload: draft.payload.clone(),
                files: draft
                    .files
                    .iter()
                    .map(|file| VersionFile {
                        file: file.file,
                        author: file.author,
                        fault: file.fault,
                    })
                    .collect(),
                authors,
                standing,
                at: draft.at,
            },
        );
    }
    let counting = counting(&versions, |author, at| {
        writers.get(&author).is_some_and(|since| *since <= at)
    });
    for hash in counting {
        if let Some(version) = versions.get_mut(&hash) {
            version.standing = Standing::Counts;
        }
    }
    Index {
        store,
        versions,
        malformed,
        writers,
        foreign_log: !log.foreign.is_empty(),
        rotation: rotation_due(&log.log, store),
    }
}

/// Reads every distinct file, grouped by payload, with the faults a payload
/// and an envelope show by themselves.
fn read<'f>(
    log: &Opened,
    store: Id,
    files: impl IntoIterator<Item = &'f [u8]>,
) -> (BTreeMap<Hash, Draft>, Vec<Hash>) {
    let files: BTreeMap<Hash, &[u8]> = files
        .into_iter()
        .map(|bytes| (Hash::of(bytes), bytes))
        .collect();
    let positions: BTreeMap<Hash, u64> = log
        .log
        .entries()
        .iter()
        .map(Envelope::hash)
        .zip(0..)
        .collect();
    let mut drafts: BTreeMap<Hash, Draft> = BTreeMap::new();
    let mut malformed = Vec::new();
    for (file, bytes) in files {
        let parsed = serde_json::from_slice::<Envelope>(bytes)
            .ok()
            .and_then(|envelope| Some((envelope.open::<IndexPayload>().ok()?, envelope)));
        let Some((payload, envelope)) = parsed else {
            malformed.push(file);
            continue;
        };
        let Some(author) = envelope.signers().next() else {
            malformed.push(file);
            continue;
        };
        let fault = (envelope.signatures.len() != 1).then_some(Fault::Signers);
        drafts
            .entry(envelope.hash())
            .or_insert_with(|| Draft {
                at: positions.get(&payload.log_head).copied(),
                fault: shape(&payload, store).err(),
                payload,
                files: Vec::new(),
            })
            .files
            .push(Signed {
                file,
                author,
                envelope,
                fault,
            });
    }
    (drafts, malformed)
}

/// What a payload shows without the log or its parents.
fn shape(payload: &IndexPayload, store: Id) -> Result<(), Fault> {
    if payload.store != store {
        return Err(Fault::Store);
    }
    let first = payload.version == 1;
    let sorted = payload.merges.windows(2).all(|pair| pair[0] < pair[1]);
    if payload.version == 0
        || first != payload.prev.is_none()
        || (first && !payload.merges.is_empty())
        || !sorted
        || payload
            .prev
            .is_some_and(|prev| payload.merges.contains(&prev))
    {
        return Err(Fault::Parents);
    }
    Ok(())
}

/// Checks signature, author and epoch of every draft: against the state at
/// the log entry it names, or, when the log lacks the entry, the signature
/// alone with the key the log knows for the author. A paper device signs no
/// index version, wherever its user may write.
fn check_signatures(log: &Opened, verified: &mut Verified, drafts: &mut BTreeMap<Hash, Draft>) {
    let mut by_position: BTreeMap<u64, Vec<&mut Draft>> = BTreeMap::new();
    for draft in drafts.values_mut().filter(|draft| draft.fault.is_none()) {
        if let Some(at) = draft.at {
            by_position.entry(at).or_default().push(draft);
            continue;
        }
        for file in draft.files.iter_mut().filter(|file| file.fault.is_none()) {
            let Some(device) = log.log.state().devices.get(&file.author) else {
                continue;
            };
            if device.record.is_paper() {
                file.fault = Some(Fault::Author);
                continue;
            }
            let checked = verified.check(
                Context::Index,
                &file.envelope.payload.0,
                &device.record.signing_key,
                &file.envelope.signatures[0],
            );
            file.fault = checked.err().map(|_| Fault::Signature);
        }
    }
    log.log.walk(|seq, state| {
        for draft in by_position.remove(&seq).into_iter().flatten() {
            let current = state
                .stores
                .get(&draft.payload.store)
                .and_then(crate::log::StoreState::current_epoch);
            if current != Some(draft.payload.epoch) {
                draft.fault = Some(Fault::Epoch);
                continue;
            }
            for file in draft.files.iter_mut().filter(|file| file.fault.is_none()) {
                if state
                    .active_device(file.author)
                    .is_some_and(DeviceRecord::is_paper)
                {
                    file.fault = Some(Fault::Author);
                    continue;
                }
                let mut fault = Fault::Author;
                let checked = check_index_at(state, file.author, &draft.payload, |key| {
                    verified
                        .check(
                            Context::Index,
                            &file.envelope.payload.0,
                            key,
                            &file.envelope.signatures[0],
                        )
                        .inspect_err(|_| fault = Fault::Signature)
                });
                file.fault = checked.err().map(|_| fault);
            }
        }
    });
}

/// The standing of `draft`, whose parents with lower numbers are judged in
/// `versions`. A valid version waits until [`counting`] says otherwise.
fn standing(
    draft: &Draft,
    drafts: &BTreeMap<Hash, Draft>,
    versions: &BTreeMap<Hash, Version>,
    foreign: &BTreeSet<Hash>,
    writers: &BTreeMap<Id, u64>,
) -> Standing {
    let file_fault = || {
        draft
            .files
            .iter()
            .map(|file| file.fault)
            .collect::<Option<Vec<Fault>>>()
            .and_then(|faults| faults.first().copied())
    };
    if let Some(fault) = draft.fault.or_else(file_fault) {
        return Standing::Invalid(fault);
    }
    let payload = &draft.payload;
    let mut highest = 0;
    let mut missing = false;
    let mut on_foreign = foreign.contains(&payload.log_head);
    let mut on_pending = draft.at.is_none();
    for parent in parents(payload) {
        let Some(number) = drafts.get(&parent).map(|parent| parent.payload.version) else {
            missing = true;
            continue;
        };
        if number >= payload.version {
            return Standing::Invalid(Fault::Number);
        }
        highest = highest.max(number);
        let Some(parent) = versions.get(&parent) else {
            continue;
        };
        if let (Some(at), Some(before)) = (draft.at, parent.at)
            && at < before
        {
            return Standing::Invalid(Fault::HeadOrder);
        }
        match parent.standing {
            Standing::Invalid(_) => return Standing::Invalid(Fault::Parent),
            Standing::Foreign => on_foreign = true,
            Standing::Pending { .. } => on_pending = true,
            Standing::Counts | Standing::Waiting => {}
        }
    }
    if !missing && payload.version != highest + 1 {
        return Standing::Invalid(Fault::Number);
    }
    if on_foreign {
        return Standing::Foreign;
    }
    if missing || on_pending {
        // A device that may write is one the log knows, so its signature
        // was checked.
        let blocks = draft
            .files
            .iter()
            .any(|file| file.fault.is_none() && writers.contains_key(&file.author));
        return Standing::Pending { blocks };
    }
    Standing::Waiting
}

/// The valid versions an author with a standing right signed, and all they
/// were built on. `stands` answers whether a device's right to write holds
/// since a position.
fn counting(
    versions: &BTreeMap<Hash, Version>,
    stands: impl Fn(Id, u64) -> bool,
) -> BTreeSet<Hash> {
    let roots = versions.values().filter(|version| {
        version.valid()
            && version
                .at
                .is_some_and(|at| version.authors.iter().any(|author| stands(*author, at)))
    });
    lineage(versions, roots.map(|version| version.hash))
}

/// `of` and every version they were built on, as far as the files go.
fn lineage(
    versions: &BTreeMap<Hash, Version>,
    of: impl IntoIterator<Item = Hash>,
) -> BTreeSet<Hash> {
    let mut reached = BTreeSet::new();
    let mut open: Vec<Hash> = of.into_iter().collect();
    while let Some(hash) = open.pop() {
        if let Some(version) = versions.get(&hash)
            && reached.insert(hash)
        {
            open.extend(version.parents());
        }
    }
    reached
}

/// Highest number first, then by hash: the order in which a merge takes
/// versions, the same on every device.
fn in_merge_order<'a>(versions: impl Iterator<Item = &'a Version>) -> Vec<&'a Version> {
    let mut ordered: Vec<&Version> = versions.collect();
    ordered.sort_by_key(|version| (Reverse(version.payload.version), version.hash));
    ordered
}

impl Index {
    #[must_use]
    pub const fn store(&self) -> Id {
        self.store
    }

    /// Every version, by hash.
    pub fn versions(&self) -> impl Iterator<Item = &Version> {
        self.versions.values()
    }

    #[must_use]
    pub fn get(&self, hash: &Hash) -> Option<&Version> {
        self.versions.get(hash)
    }

    /// The files that hold no index version at all.
    #[must_use]
    pub fn malformed(&self) -> &[Hash] {
        &self.malformed
    }

    /// The valid versions that wait for adoption, in the order of a merge.
    #[must_use]
    pub fn waiting(&self) -> Vec<&Version> {
        in_merge_order(
            self.versions
                .values()
                .filter(|version| version.standing == Standing::Waiting),
        )
    }

    #[must_use]
    pub fn view(&self) -> View<'_> {
        let tips = self.tips();
        if !tips.is_empty() {
            return View::Tips(tips);
        }
        let waiting = self.waiting();
        if waiting.is_empty() {
            View::Empty
        } else {
            View::OnlyWaiting(waiting)
        }
    }

    fn tips(&self) -> Vec<&Version> {
        let counting = || {
            self.versions
                .values()
                .filter(|version| version.standing == Standing::Counts)
        };
        let built_on: BTreeSet<Hash> = counting().flat_map(Version::parents).collect();
        in_merge_order(counting().filter(|version| !built_on.contains(&version.hash)))
    }

    /// Checks that every pinned version still counts or waits.
    ///
    /// # Errors
    ///
    /// Fails with the first pinned version the files no longer hold with
    /// everything it was built on.
    pub fn check_pin(&self, pin: &IndexPin) -> Result<PinReport, PinnedVersionGone> {
        let mut report = PinReport::default();
        for hash in &pin.0 {
            match self.versions.get(hash).map(|version| version.standing) {
                Some(Standing::Counts) => {}
                Some(Standing::Waiting) => report.waiting.push(*hash),
                _ => return Err(PinnedVersionGone(*hash)),
            }
        }
        Ok(report)
    }

    /// The pin after the device accepted this index: the tips, and of the
    /// `held` pin the versions that still wait. While the files are
    /// incomplete or the log has another branch, the held pin stays. A
    /// rotation that is due says nothing against the files, so the pin moves.
    #[must_use]
    pub fn next_pin(&self, held: &IndexPin) -> IndexPin {
        if self.foreign_log || self.blocking_versions().next().is_some() {
            return held.clone();
        }
        let waiting = held.0.iter().filter(|hash| {
            self.versions
                .get(hash)
                .is_some_and(|version| version.standing == Standing::Waiting)
        });
        IndexPin(
            self.tips()
                .iter()
                .map(|version| version.hash)
                .chain(waiting.copied())
                .collect(),
        )
    }

    fn blocking_versions(&self) -> impl Iterator<Item = Hash> + '_ {
        self.versions
            .values()
            .filter(|version| version.standing == Standing::Pending { blocks: true })
            .map(|version| version.hash)
    }

    /// Why the device must not write; empty when it may.
    #[must_use]
    pub fn blockers(&self) -> Vec<Blocker> {
        self.foreign_log
            .then_some(Blocker::Foreign)
            .into_iter()
            .chain(self.blocking_versions().map(Blocker::Pending))
            .chain(self.rotation.clone().map(Blocker::RotationDue))
            .collect()
    }

    /// The parents of the next version: every tip and the waiting versions
    /// in `adopt`, without those another parent was built on.
    ///
    /// # Errors
    ///
    /// Fails when a version to adopt does not wait, or when nothing counts
    /// and nothing is adopted.
    pub fn next_parents(&self, adopt: &[Hash]) -> Result<Parents, AdoptError> {
        let mut chosen = self.tips();
        for hash in adopt {
            let version = self
                .versions
                .get(hash)
                .filter(|version| version.standing == Standing::Waiting)
                .ok_or(AdoptError::NotWaiting(*hash))?;
            chosen.push(version);
        }
        if chosen.is_empty() && !self.waiting().is_empty() {
            return Err(AdoptError::OnlyWaiting);
        }
        let parents = in_merge_order(
            self.newest(chosen.iter().map(|version| version.hash))
                .iter()
                .filter_map(|hash| self.versions.get(hash)),
        );
        let mut merges: Vec<Hash> = parents.iter().skip(1).map(|parent| parent.hash).collect();
        merges.sort_unstable();
        Ok(Parents {
            version: parents.first().map_or(0, |parent| parent.payload.version) + 1,
            prev: parents.first().map(|parent| parent.hash),
            merges,
        })
    }

    /// Whether the next version may have the parents `payload` names: each
    /// one a tip or a waiting version, and every tip among them or what
    /// they were built on.
    pub(crate) fn admits_parents(&self, payload: &IndexPayload) -> bool {
        let named: BTreeSet<Hash> = parents(payload).collect();
        let tips: BTreeSet<Hash> = self.tips().iter().map(|tip| tip.hash).collect();
        let covered = lineage(&self.versions, named.iter().copied());
        let admissible = |hash: &Hash| {
            tips.contains(hash)
                || self
                    .versions
                    .get(hash)
                    .is_some_and(|version| version.standing == Standing::Waiting)
        };
        let highest = named
            .iter()
            .filter_map(|hash| self.versions.get(hash))
            .map(|version| version.payload.version)
            .max();
        shape(payload, self.store).is_ok()
            && named.iter().all(admissible)
            && tips.is_subset(&covered)
            && payload.version == highest.unwrap_or(0) + 1
            && (!named.is_empty() || self.waiting().is_empty())
    }

    /// The highest number among the tips, 0 without any.
    pub(crate) fn current_version(&self) -> u64 {
        self.tips().first().map_or(0, |tip| tip.payload.version)
    }

    /// The counting versions that would wait once the log reaches `next`,
    /// whatever kind of entry leads there. Whoever removes a writer or
    /// revokes a device adopts them in a version of their own.
    #[must_use]
    pub fn waiting_after(&self, next: &OrgState) -> Vec<Hash> {
        let remaining = next.writers(self.store);
        let kept = counting(&self.versions, |author, at| {
            remaining.contains(&author)
                && self.writers.get(&author).is_some_and(|since| *since <= at)
        });
        self.versions
            .values()
            .filter(|version| version.standing == Standing::Counts && !kept.contains(&version.hash))
            .map(|version| version.hash)
            .collect()
    }

    /// The versions that name one of the log entries `heads` and every
    /// version built on those, by number. They go away with the entries;
    /// their payloads name the lookup objects and changed identifiers.
    #[must_use]
    pub fn resting_on(&self, heads: &BTreeSet<Hash>) -> Vec<&Version> {
        let mut built: BTreeMap<Hash, Vec<&Version>> = BTreeMap::new();
        for version in self.versions.values() {
            for parent in version.parents() {
                built.entry(parent).or_default().push(version);
            }
        }
        let mut open: Vec<&Version> = self
            .versions
            .values()
            .filter(|version| heads.contains(&version.payload.log_head))
            .collect();
        let mut reached = BTreeMap::new();
        while let Some(version) = open.pop() {
            if reached
                .insert((version.payload.version, version.hash), version)
                .is_none()
            {
                open.extend(built.get(&version.hash).into_iter().flatten());
            }
        }
        reached.into_values().collect()
    }

    /// The files among `paths` that nothing refers to, which may be deleted
    /// and never block: objects and lookup objects no version names, and
    /// wrappings and chain links of epochs the log does not have.
    ///
    /// Files arrive in any order, those of a rotation before its entry and
    /// objects before the version that names them. So the answer is empty
    /// while a version that is not invalid shows that files are missing: its
    /// log entry or a parent is not there, or `open`, which decrypts a
    /// version's index, answers `None` for it. Wrappings and links also stay
    /// while the log has another branch, an unreadable file or an entry of a
    /// newer release, and while the device holds keys of their epoch. What a
    /// pending or foreign version names stays, because its log entry may still
    /// arrive or win.
    ///
    /// Files whose version or entry is missing without a trace are listed,
    /// so a caller deletes only after a transfer that ran to its end.
    #[must_use]
    pub fn leftovers(
        &self,
        log: &Opened,
        paths: impl IntoIterator<Item = FilePath>,
        mut open: impl FnMut(&Version) -> Option<IndexPlain>,
    ) -> Vec<FilePath> {
        let mut named: BTreeSet<FilePath> = BTreeSet::new();
        let foreign: BTreeSet<Hash> = log.foreign.iter().map(|entry| entry.hash).collect();
        for version in self.versions.values() {
            if matches!(version.standing, Standing::Invalid(_)) {
                continue;
            }
            if (version.at.is_none() && !foreign.contains(&version.payload.log_head))
                || version
                    .parents()
                    .any(|parent| !self.versions.contains_key(&parent))
            {
                return Vec::new();
            }
            let Some(plain) = open(version) else {
                return Vec::new();
            };
            let lookup = version.payload.lookup_hash;
            named.extend(lookup.map(|file| FilePath::Lookup { file }));
            named.extend(
                plain
                    .secrets
                    .values()
                    .chain(plain.otp.values())
                    .chain(plain.passkeys.values())
                    .map(FilePath::of_object),
            );
        }
        let complete = log.foreign.is_empty() && !log.unreadable() && !log.newer();
        let unknown_epoch =
            |epoch: u64| complete && epoch >= log.keys.len() as u64 && !log.ahead.contains(&epoch);
        paths
            .into_iter()
            .filter(|path| match path {
                FilePath::Object { .. } | FilePath::Lookup { .. } => !named.contains(path),
                FilePath::Keys { epoch, .. } | FilePath::Chain { epoch, .. } => {
                    unknown_epoch(*epoch)
                }
                FilePath::Format | FilePath::Log { .. } | FilePath::Index { .. } => false,
            })
            .collect()
    }

    /// `of` and everything they were built on.
    pub(super) fn lineage(&self, of: impl IntoIterator<Item = Hash>) -> BTreeSet<Hash> {
        lineage(&self.versions, of)
    }

    /// Those of `of` that no other one of them was built on.
    pub(super) fn newest(&self, of: impl IntoIterator<Item = Hash>) -> BTreeSet<Hash> {
        let mut newest: BTreeSet<Hash> = of.into_iter().collect();
        let older = self.lineage(
            newest
                .iter()
                .filter_map(|hash| self.versions.get(hash))
                .flat_map(Version::parents),
        );
        newest.retain(|hash| !older.contains(hash));
        newest
    }

    /// `of` in the order a merge takes them.
    pub(super) fn merge_order(&self, of: &BTreeSet<Hash>) -> Vec<Hash> {
        in_merge_order(of.iter().filter_map(|hash| self.versions.get(hash)))
            .iter()
            .map(|version| version.hash)
            .collect()
    }

    /// The hashes of the tips.
    pub(super) fn tip_hashes(&self) -> BTreeSet<Hash> {
        self.tips().iter().map(|tip| tip.hash).collect()
    }
}
