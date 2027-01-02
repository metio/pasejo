// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Opening a file store.
//!
//! [`Found`] knows which store it is, [`Sealed`] holds its files as bytes
//! and [`FileStore`] is open. Reading the files needs the caller's lock on
//! the store. Opening them does no I/O, so nobody waits for the lock while
//! a hardware key waits for a touch.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::device::keyholder_id;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::index::{IndexPin, Pins};
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{
    self, Genesis, Head, HeldKeys, LogPin, Opened, Reader, Skipped,
};
use pasejo_protocol::filestore::verified::Verified;
use pasejo_protocol::log::Entry;
use pasejo_protocol::wrapping::unwrap_age;
use pasejo_protocol::{Id, Millis};

use super::access::{Area, StoreFiles};
use super::limits::{Limits, size_limit};
use super::load::{Introductions, Loaded, key_sets};
use super::memory::{Memory, WrappingOutcome};
use super::refusal::{Refusal, Removable};
use super::store::{FileStore, Judged, removable, unread_entries};
use crate::error::{Error, Result};
use crate::transport::DeviceIdentity;

/// Who opens the store.
#[derive(Clone)]
pub enum Seat {
    Device(DeviceIdentity),
    /// An age recipient that holds the store's keys and no signing key, so
    /// it reads and never writes.
    Keyholder {
        recipient: String,
    },
}

impl std::fmt::Debug for Seat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Device(device) => f.debug_tuple("Device").field(&device.id).finish(),
            Self::Keyholder { recipient } => f.debug_tuple("Keyholder").field(recipient).finish(),
        }
    }
}

impl Seat {
    /// The identifier the wrappings of `store` name.
    #[must_use]
    pub fn id(&self, store: Id) -> Id {
        match self {
            Self::Device(device) => device.id,
            Self::Keyholder { recipient } => keyholder_id(store, recipient),
        }
    }

    fn recipient(&self) -> &str {
        match self {
            Self::Device(device) => &device.recipient,
            Self::Keyholder { recipient } => recipient,
        }
    }
}

/// How much this device knows of the store it opens.
#[derive(Debug, Clone)]
pub enum Opening {
    /// It has opened the store before.
    Known(Box<Memory>),
    /// It sees the store for the first time. Without the `genesis` somebody
    /// told the person, whatever store the files hold is trusted. `head` is
    /// the branch to follow when the log forks.
    FirstUse {
        genesis: Option<Hash>,
        head: Option<LogPin>,
    },
}

/// The identities to open wrappings with.
pub struct Identities<'a> {
    pub list: &'a [Box<dyn age::Identity>],
    /// Whether `list` holds every identity of the device, each present and
    /// unlocked. Only then does a wrapping that none of them opens count as
    /// one for somebody else, because a hardware key that is not plugged in
    /// looks the same.
    ///
    /// It also promises that an identity of the seat's own recipient is
    /// among them. Without it every real wrapping would be remembered as
    /// somebody else's for good and listed as junk.
    pub complete: bool,
}

/// What the device trusts of the store's history.
#[derive(Debug, Clone)]
pub(super) struct Trust {
    pub genesis: Genesis,
    pub head: Option<LogPin>,
    pub index: IndexPin,
    /// Whether the device has opened the store before.
    pub known: bool,
}

/// Everything a store is judged from.
#[derive(Debug, Clone)]
pub(super) struct Inputs {
    pub ids: StoreIds,
    pub seat: Seat,
    pub limits: Limits,
    pub loaded: Loaded,
    /// The keys the wrappings gave.
    pub held: Vec<HeldKeys>,
    pub tried: Tried,
    pub trust: Trust,
    pub verified: Verified,
    pub aside: BTreeSet<Hash>,
    pub wrappings: BTreeMap<FilePath, WrappingOutcome>,
    /// A hash over the names of the log files the outcomes go by.
    pub log_files: Hash,
}

/// What this opening learned of the wrappings and does not remember.
#[derive(Debug, Clone, Default)]
pub(super) struct Tried {
    /// The wrappings behind `Inputs::held`, in the same order.
    gave: Vec<FilePath>,
    /// Those that made an identity fail.
    failed: Vec<FilePath>,
    /// Those whose bytes do not match their name.
    damaged: Vec<FilePath>,
    /// Whether an identity was missing. A wrapping made for it gives no
    /// keys either, so nothing tried says anything about the files.
    incomplete: bool,
}

impl Inputs {
    /// Opens the log with the held keys, following `head`.
    pub fn open_log(&mut self, head: Option<LogPin>) -> Result<Opened, sealed::Refusal> {
        let links = self.loaded.links();
        let reader = Reader {
            ids: self.ids,
            device: self.seat.id(self.ids.store),
            held: &self.held,
            links: &links,
            genesis: self.trust.genesis,
            pin: head,
        };
        let files = self.loaded.area(Area::Log).map(|(_, bytes)| bytes);
        sealed::open(&reader, &mut self.verified, files)
    }

    /// Why files of a log that does not open do not count.
    pub fn sift_log(&mut self) -> Vec<Skipped> {
        let links = self.loaded.links();
        let reader = Reader {
            ids: self.ids,
            device: self.seat.id(self.ids.store),
            held: &self.held,
            links: &links,
            genesis: self.trust.genesis,
            pin: None,
        };
        let files = self.loaded.area(Area::Log).map(|(_, bytes)| bytes);
        sealed::sift(&reader, &mut self.verified, files)
    }

    /// Every key set the device reaches, by epoch.
    pub fn key_sets(&self) -> BTreeMap<u64, Vec<EpochKeys>> {
        key_sets(self.ids.store, &self.held, &self.loaded.links())
    }

    fn introductions(&self) -> Introductions {
        self.loaded.introductions(self.ids, &self.key_sets())
    }

    /// The memory to keep, once the genesis is known.
    pub fn memory(&self) -> Option<Memory> {
        let (Genesis::Pinned(genesis), Some(log)) = (self.trust.genesis, self.trust.head) else {
            return None;
        };
        Some(Memory {
            ids: self.ids,
            genesis,
            pins: Pins {
                log,
                index: self.trust.index.clone(),
            },
            verified: self.verified.clone(),
            aside: self.aside.clone(),
            wrappings: self.wrappings.clone(),
            log_files: self.log_files,
        })
    }

    /// Remembers what the keys of this opening are worth under the accepted
    /// `log`. Keys another branch was given leave no outcome.
    fn remember(&mut self, log: &Opened) {
        let introductions = self.introductions();
        let foreign: BTreeSet<Hash> = log.foreign.iter().map(|entry| entry.hash).collect();
        for (path, held) in self.tried.gave.iter().zip(&self.held) {
            let outcome = WrappingOutcome::of_keys(held, log);
            let on_foreign = introductions
                .of(held.epoch, &held.keys)
                .any(|entry| foreign.contains(entry));
            if outcome == WrappingOutcome::Opens || !on_foreign {
                self.wrappings.insert(*path, outcome);
            } else {
                self.wrappings.remove(path);
            }
        }
    }

    /// The wrappings for this device that gave no keys of use.
    pub fn useless_wrappings(&self) -> Removable {
        let mut listed = Removable::default();
        listed.add_damaged(&self.tried.damaged);
        let unsure: BTreeSet<&FilePath> = if self.tried.incomplete {
            self.tried.gave.iter().collect()
        } else {
            BTreeSet::new()
        };
        let mut unproven: BTreeSet<FilePath> = BTreeSet::new();
        for (path, outcome) in &self.wrappings {
            match outcome {
                WrappingOutcome::NoMatch { recipient } if recipient == self.seat.recipient() => {
                    listed.junk.push(*path);
                }
                WrappingOutcome::Uncommitted | WrappingOutcome::Early { .. }
                    if !unsure.contains(path) =>
                {
                    unproven.insert(*path);
                }
                _ => {}
            }
        }
        if !self.tried.incomplete {
            // One that opened before is real, whatever its identity answers
            // now.
            let failed = self.tried.failed.iter();
            unproven.extend(
                failed.filter(|path| self.wrappings.get(path) != Some(&WrappingOutcome::Opens)),
            );
            // Without the whole log, the entry that brings the keys in may be
            // missing.
            if self.loaded.log_whole() {
                let introductions = self.introductions();
                let given = self.tried.gave.iter().zip(&self.held);
                unproven.extend(
                    given
                        .filter(|(_, held)| !introductions.any(held.epoch, &held.keys))
                        .map(|(path, _)| *path),
                );
            }
        }
        listed.unproven.extend(unproven);
        listed
    }
}

/// A store whose `FORMAT` file names it.
#[derive(Debug)]
pub struct Found<F> {
    files: F,
    ids: StoreIds,
    opening: Opening,
    limits: Limits,
}

impl<F: StoreFiles> Found<F> {
    /// Looks for a store in `files`.
    ///
    /// # Errors
    ///
    /// Fails when there is none, when its format is unknown, and when the
    /// device knows it and `FORMAT` no longer says so.
    pub fn new(files: F, opening: Opening) -> Result<Self> {
        let format = files.read(&FilePath::Format)?;
        let ids = format
            .as_deref()
            .and_then(|bytes| StoreIds::parse_format_file(bytes).ok());
        let ids = match (&opening, ids) {
            (Opening::Known(memory), ids) if ids != Some(memory.ids) => {
                return Err(Refusal::FormatChanged.into());
            }
            (_, Some(ids)) => ids,
            (_, None) if format.is_some_and(|bytes| bytes.starts_with(b"pasejo-file-store ")) => {
                return Err(Refusal::UnknownFormat.into());
            }
            (_, None) => return Err(Refusal::NotAStore.into()),
        };
        Ok(Self {
            files,
            ids,
            opening,
            limits: Limits::default(),
        })
    }

    /// Reads within other limits than the default ones.
    #[must_use]
    pub const fn within(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    #[must_use]
    pub const fn ids(&self) -> StoreIds {
        self.ids
    }

    /// Reads the files `seat` opens the store from. The caller holds the
    /// store's lock.
    ///
    /// # Errors
    ///
    /// Fails when the files cannot be read.
    pub fn read(self, seat: Seat) -> Result<Sealed<F>> {
        let mut loaded = Loaded::default();
        loaded.refresh(&self.files, &self.limits)?;
        let log_files = loaded.log_files();
        let (trust, verified, aside, wrappings) = match self.opening {
            Opening::Known(mut memory) => {
                if memory.log_files != log_files {
                    memory
                        .wrappings
                        .retain(|_, outcome| outcome.outlives_the_log());
                }
                (
                    Trust {
                        genesis: Genesis::Pinned(memory.genesis),
                        head: Some(memory.pins.log),
                        index: memory.pins.index,
                        known: true,
                    },
                    memory.verified,
                    memory.aside,
                    memory.wrappings,
                )
            }
            Opening::FirstUse { genesis, head } => (
                Trust {
                    genesis: genesis.map_or(Genesis::FirstUse, Genesis::Pinned),
                    head,
                    index: IndexPin::default(),
                    known: false,
                },
                Verified::default(),
                BTreeSet::new(),
                BTreeMap::new(),
            ),
        };
        let mut inputs = Inputs {
            ids: self.ids,
            seat,
            limits: self.limits,
            loaded,
            held: Vec::new(),
            tried: Tried::default(),
            trust,
            verified,
            aside,
            wrappings,
            log_files,
        };
        let (candidates, more) = read_wrappings(&self.files, &mut inputs)?;
        Ok(Sealed {
            files: self.files,
            inputs,
            candidates,
            more,
        })
    }
}

/// A wrapping for this device.
#[derive(Debug, Clone)]
struct Wrapping {
    path: FilePath,
    at: Untried,
    bytes: Vec<u8>,
}

/// Reads the wrappings worth trying, in the order to try them: those that
/// opened before, then from the newest epoch down. Also answers whether
/// there are more than the limits allow.
///
/// Every rotation has a log entry that names its epoch, so a wrapping of an
/// epoch no log file names is what a rotation left that stopped before its
/// entry, or junk.
fn read_wrappings(files: &impl StoreFiles, inputs: &mut Inputs) -> Result<(Vec<Wrapping>, bool)> {
    let reader = inputs.seat.id(inputs.ids.store);
    let mut present = BTreeSet::new();
    let mut found: Vec<(bool, u64, FilePath)> = Vec::new();
    files.list(Area::Keys, &mut |path, size| {
        let FilePath::Keys { epoch, device, .. } = path else {
            return;
        };
        if device != reader || size > size_limit(&path) {
            return;
        }
        present.insert(path);
        let outcome = inputs.wrappings.get(&path);
        if inputs.loaded.names(epoch)
            && outcome.is_none_or(|outcome| outcome.worth_trying(inputs.seat.recipient()))
        {
            let opened_before = outcome == Some(&WrappingOutcome::Opens);
            found.push((opened_before, epoch, path));
        }
    })?;
    inputs.wrappings.retain(|path, _| present.contains(path));
    found.sort_unstable_by(|a, b| b.cmp(a));
    let mut per_epoch: BTreeMap<u64, usize> = BTreeMap::new();
    let mut read = 0_usize;
    let mut wrappings = Vec::new();
    let mut more = false;
    for (opened_before, epoch, path) in found {
        let of_epoch = per_epoch.entry(epoch).or_default();
        if *of_epoch == inputs.limits.wrappings_per_epoch || read == inputs.limits.wrappings {
            more = true;
            continue;
        }
        *of_epoch += 1;
        read += 1;
        match files.read(&path)? {
            Some(bytes) => wrappings.push(Wrapping {
                path,
                at: Untried {
                    epoch,
                    opened_before,
                },
                bytes,
            }),
            None => inputs.tried.damaged.push(path),
        }
    }
    Ok((wrappings, more))
}

/// What the held keys do for the log.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LogState {
    /// Not tried since the last keys came in.
    Untried,
    /// It opens, and the files no key opens name the epochs `unread`.
    Opens { unread: BTreeSet<u64> },
    /// It is refused, and keys that are still wrapped may change that.
    LacksKeys,
    /// It is refused whatever keys the device holds.
    Refused,
}

/// A wrapping that is left to try.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Untried {
    epoch: u64,
    /// Whether it gave keys the log commits to at an earlier opening.
    opened_before: bool,
}

/// How far the wrappings have been tried.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unlocking {
    log: LogState,
    /// In the order to try them.
    untried: Vec<Untried>,
    /// How many wrappings this opening may still try.
    tries: usize,
    /// Whether the store holds more wrappings than were read.
    more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Try the wrapping at this place of the untried ones.
    Try(usize),
    /// Open the log with the keys held now.
    Open,
    Finish,
    /// Nothing tried opened the log, and this opening tries no more.
    Exhausted,
}

/// What to do next. An open log ends the work, unless it leaves a file
/// unread whose epoch a wrapping names: that may be a rotation this device
/// was not told of, on its own branch or on another one. Which epochs the
/// held keys belong to says nothing, since anybody can wrap keys for any.
fn next_step(at: &Unlocking) -> Step {
    match &at.log {
        LogState::Untried => Step::Open,
        LogState::Opens { .. } if at.tries == 0 => Step::Finish,
        LogState::Opens { unread } => at
            .untried
            .iter()
            .position(|wrapping| !wrapping.opened_before && unread.contains(&wrapping.epoch))
            .map_or(Step::Finish, Step::Try),
        LogState::LacksKeys if at.tries == 0 => Step::Exhausted,
        LogState::LacksKeys if !at.untried.is_empty() => Step::Try(0),
        LogState::LacksKeys if at.more => Step::Exhausted,
        LogState::LacksKeys | LogState::Refused => Step::Finish,
    }
}

/// The branches `refusal` lets the person choose from.
fn heads_of(refusal: &sealed::Refusal) -> &[Head] {
    match refusal {
        sealed::Refusal::Forked { heads } | sealed::Refusal::PinGone { heads, .. } => heads,
        _ => &[],
    }
}

/// Whether more keys could lift `refusal`.
const fn lacks_keys(refusal: &sealed::Refusal) -> bool {
    !matches!(
        refusal,
        sealed::Refusal::Forked { .. }
            | sealed::Refusal::AmbiguousGenesis
            | sealed::Refusal::NewerRelease { .. }
    )
}

/// The files of a store, read and not opened.
#[derive(Debug)]
pub struct Sealed<F> {
    files: F,
    inputs: Inputs,
    candidates: Vec<Wrapping>,
    more: bool,
}

impl<F: StoreFiles> Sealed<F> {
    /// Opens the store with `identities`, which may ask the person for a
    /// touch or a PIN. Nothing is read or written.
    ///
    /// # Errors
    ///
    /// Answers the store as it stands when it does not open, with the keys
    /// it has given so far.
    pub fn unlock(mut self, identities: &Identities<'_>) -> Result<FileStore<F>, Box<Locked<F>>> {
        let mut candidates = std::mem::take(&mut self.candidates);
        let mut at = Unlocking {
            log: LogState::Untried,
            untried: candidates.iter().map(|wrapping| wrapping.at).collect(),
            tries: self.inputs.limits.tries,
            more: self.more,
        };
        self.inputs.tried.incomplete = !identities.complete;
        let mut failure = None;
        let mut missed = None;
        let mut log = Err(sealed::Refusal::NoGenesis);
        let exhausted = loop {
            match next_step(&at) {
                Step::Open => {
                    log = self.inputs.open_log(self.inputs.trust.head);
                    at.log = match &log {
                        Ok(log) => LogState::Opens {
                            unread: unread_entries(&self.inputs, log)
                                .iter()
                                .map(|entry| entry.epoch)
                                .collect(),
                        },
                        Err(refusal) if lacks_keys(refusal) => LogState::LacksKeys,
                        Err(_) => LogState::Refused,
                    };
                }
                Step::Try(next) => {
                    at.untried.remove(next);
                    at.tries -= 1;
                    let wrapping = candidates.remove(next);
                    match self.unwrap(&wrapping, identities) {
                        Ok(keys) => {
                            at.log = LogState::Untried;
                            self.inputs.tried.gave.push(wrapping.path);
                            self.inputs.held.push(HeldKeys {
                                epoch: wrapping.at.epoch,
                                keys,
                            });
                        }
                        Err(Error::Protocol(pasejo_protocol::Error::Decryption)) => {
                            if wrapping.at.opened_before && !identities.complete {
                                let epoch = Some(wrapping.at.epoch);
                                missed.get_or_insert_with(|| Refusal::MissingKeys { epoch }.into());
                            }
                        }
                        // A file somebody planted can make a plugin fail,
                        // so the others get their turn.
                        Err(error) => {
                            self.inputs.tried.failed.push(wrapping.path);
                            if wrapping.at.opened_before {
                                missed.get_or_insert(error);
                            } else {
                                failure.get_or_insert(error);
                            }
                        }
                    }
                }
                Step::Finish => break false,
                Step::Exhausted => break true,
            }
        };
        // A wrapping that opened before holds keys of this log. Without them
        // its entries seem gone, so nothing the files say now is offered.
        if let Some(error) = missed.filter(|_| log.is_err()) {
            return Err(self.locked(error, Vec::new()));
        }
        // A branch to choose is a way on that no planted wrapping may hide.
        let stuck = log
            .as_ref()
            .is_err_and(|refusal| lacks_keys(refusal) && heads_of(refusal).is_empty());
        if stuck {
            if exhausted {
                let listed = self.inputs.useless_wrappings();
                if !listed.is_empty() {
                    let error = Refusal::TooManyWrappings(listed).into();
                    return Err(self.locked(error, Vec::new()));
                }
            }
            // Over a limit, files the person can remove help more than
            // another try.
            let flooded = self.inputs.loaded.over && !removable(&mut self.inputs, None).is_empty();
            if let Some(error) = failure.filter(|_| !flooded) {
                return Err(self.locked(error, Vec::new()));
            }
        }
        self.assemble(log)
    }

    /// The keys in `wrapping`, remembering when it holds none for this
    /// device.
    fn unwrap(&mut self, wrapping: &Wrapping, identities: &Identities<'_>) -> Result<EpochKeys> {
        let store = self.inputs.ids.store;
        let opened = unwrap_age(store, wrapping.at.epoch, &wrapping.bytes, identities.list);
        if matches!(opened, Err(pasejo_protocol::Error::Decryption)) && identities.complete {
            let recipient = self.inputs.seat.recipient().to_owned();
            self.inputs
                .wrappings
                .insert(wrapping.path, WrappingOutcome::NoMatch { recipient });
        }
        Ok(opened?)
    }

    fn locked(self, error: Error, heads: Vec<Head>) -> Box<Locked<F>> {
        Box::new(Locked {
            sealed: self,
            error,
            heads,
        })
    }

    /// Judges the store once its log opened or did not.
    fn assemble(
        mut self,
        log: Result<Opened, sealed::Refusal>,
    ) -> Result<FileStore<F>, Box<Locked<F>>> {
        let log = match log {
            Ok(log) => log,
            Err(refusal) => {
                let heads = heads_of(&refusal).to_vec();
                // What a log says that was not read whole may be wrong.
                let whole = self.inputs.loaded.log_whole();
                if self.inputs.loaded.over && (!whole || heads.is_empty()) {
                    let listed =
                        removable(&mut self.inputs, None).and(self.inputs.useless_wrappings());
                    if !whole || !listed.is_empty() {
                        return Err(self.locked(Refusal::TooManyFiles(listed).into(), Vec::new()));
                    }
                }
                let refusal = Refusal::of_log(refusal, self.inputs.held.len());
                return Err(self.locked(refusal.into(), heads));
            }
        };
        if self.inputs.loaded.log_whole() {
            self.inputs.remember(&log);
        }
        let head = head_of(&log);
        match Judged::new(&mut self.inputs, log) {
            Ok(judged) => Ok(FileStore::new(self.files, self.inputs, judged)),
            Err(Error::FileStore(refusal)) => {
                let heads = match &*refusal {
                    Refusal::PinnedVersionGone(_) => head.into_iter().collect(),
                    _ => Vec::new(),
                };
                Err(self.locked(Error::FileStore(refusal), heads))
            }
            Err(error) => Err(self.locked(error, Vec::new())),
        }
    }
}

/// The end of the branch `log` followed.
fn head_of(log: &Opened) -> Option<Head> {
    let pin = log.pin();
    log.branch(pin.hash).first().and_then(|entry| {
        Some(Head {
            seq: entry.seq,
            hash: entry.hash,
            author: entry.author,
            file: *entry.files.first()?,
        })
    })
}

/// A store that did not open. It keeps the keys it gave, so nothing asks
/// for a second touch when the person settles on a branch.
#[derive(Debug)]
pub struct Locked<F> {
    sealed: Sealed<F>,
    error: Error,
    heads: Vec<Head>,
}

/// An entry of the store's log, as a person compares branches by it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchEntry {
    pub seq: u64,
    pub device: Id,
    /// What the log knows of the device: its label and its person.
    pub label: Option<String>,
    pub user: Option<Id>,
    pub time: Millis,
    /// What the entry does, such as `member.role`.
    pub kind: &'static str,
}

impl<F: StoreFiles> Locked<F> {
    /// Why the store did not open.
    #[must_use]
    pub const fn error(&self) -> &Error {
        &self.error
    }

    #[must_use]
    pub fn into_error(self) -> Error {
        self.error
    }

    /// The branches of the log the person can settle on; empty when the
    /// refusal is none a choice would lift.
    #[must_use]
    pub fn heads(&self) -> &[Head] {
        &self.heads
    }

    /// The files this opening found of no use, those of the refusal or else
    /// the wrappings. Beside a choice of [`Self::heads`] they matter when a
    /// planted wrapping took the turn of a real one: an entry that seems gone
    /// may then be one this device has no keys for yet.
    #[must_use]
    pub fn removable(&self) -> Removable {
        match &self.error {
            Error::FileStore(refusal) => refusal.removable().cloned(),
            _ => None,
        }
        .unwrap_or_else(|| self.sealed.inputs.useless_wrappings())
    }

    /// What to remember of a store that stays closed, such as wrappings
    /// that hold no keys for this device. `None` on a first use.
    #[must_use]
    pub fn remembered(&self) -> Option<Memory> {
        self.sealed
            .inputs
            .trust
            .known
            .then(|| self.sealed.inputs.memory())
            .flatten()
    }

    /// The entries of the branch that ends in `head` which the others do
    /// not share. Without another branch nothing tells where the one this
    /// device followed parted from it, so every entry is answered.
    ///
    /// # Errors
    ///
    /// Fails for a branch that does not open with the keys held.
    pub fn describe(&mut self, head: &Head) -> Result<Vec<BranchEntry>> {
        let inputs = &mut self.sealed.inputs;
        let key_sets = inputs.held.len();
        let mut open = |head: &Head| {
            inputs
                .open_log(Some(head.pin()))
                .map_err(|refusal| Error::from(Refusal::of_log(refusal, key_sets)))
        };
        let branch = open(head)?;
        let entries = branch.log.entries();
        let mut shared: Option<usize> = None;
        for other in self.heads.iter().filter(|other| *other != head) {
            let other = open(other)?;
            let common = entries
                .iter()
                .zip(other.log.entries())
                .take_while(|(ours, theirs)| ours.hash() == theirs.hash())
                .count();
            shared = Some(shared.map_or(common, |shared| shared.min(common)));
        }
        let devices = &branch.log.state().devices;
        entries
            .iter()
            .skip(shared.unwrap_or_default())
            .map(|envelope| {
                let entry: Entry = envelope.open()?;
                let device = devices.get(&entry.author).map(|state| &state.record);
                Ok(BranchEntry {
                    seq: entry.seq,
                    device: entry.author,
                    label: device.map(|device| device.label.clone()),
                    user: device.map(|device| device.user),
                    time: entry.time,
                    kind: entry.body.kind(),
                })
            })
            .collect()
    }

    /// Opens the store on the branch that ends in `head`, one of
    /// [`Self::heads`], as the person decided. What the device had accepted
    /// of other branches is forgotten.
    ///
    /// # Errors
    ///
    /// Answers the store again when it does not open on that branch either.
    pub fn settle(self, head: &Head) -> Result<FileStore<F>, Box<Self>> {
        if !self.heads.contains(head) {
            return Err(Box::new(self));
        }
        let mut sealed = self.sealed;
        let moved = Pins::moved_to(head.pin());
        sealed.inputs.trust.head = Some(moved.log);
        sealed.inputs.trust.index = moved.index;
        sealed
            .inputs
            .wrappings
            .retain(|_, outcome| outcome.holds_everywhere());
        let log = sealed.inputs.open_log(Some(moved.log));
        sealed.assemble(log)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_tried_until_the_log_opens_and_no_wrapping_names_an_unread_epoch() {
        let at = |log, untried: &[u64], tries, more| Unlocking {
            log,
            untried: untried
                .iter()
                .map(|epoch| Untried {
                    epoch: *epoch,
                    opened_before: *epoch == 9,
                })
                .collect(),
            tries,
            more,
        };
        let opens = |unread: &[u64]| LogState::Opens {
            unread: unread.iter().copied().collect(),
        };
        let lacks = || LogState::LacksKeys;
        for (state, step) in [
            (at(LogState::Untried, &[3], 9, false), Step::Open),
            (at(lacks(), &[3, 2], 9, false), Step::Try(0)),
            (at(lacks(), &[3, 2], 0, false), Step::Exhausted),
            (at(lacks(), &[], 9, true), Step::Exhausted),
            (at(lacks(), &[], 9, false), Step::Finish),
            (at(opens(&[]), &[3, 2], 9, true), Step::Finish),
            (at(opens(&[2]), &[3, 2], 9, false), Step::Try(1)),
            (at(opens(&[2]), &[3, 2], 0, false), Step::Finish),
            (at(opens(&[5]), &[3, 2], 9, false), Step::Finish),
            // What opened before gives keys the log commits to.
            (at(opens(&[9]), &[9], 9, false), Step::Finish),
            (at(LogState::Refused, &[4], 9, true), Step::Finish),
        ] {
            assert_eq!(next_step(&state), step, "{state:?}");
        }
    }
}
