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
use pasejo_protocol::filestore::sealed::{self, Genesis, Head, HeldKeys, LogPin, Opened, Reader};
use pasejo_protocol::filestore::verified::Verified;
use pasejo_protocol::log::Entry;
use pasejo_protocol::wrapping::unwrap_age;
use pasejo_protocol::{Id, Millis};

use super::access::{Area, StoreFiles};
use super::limits::{Limits, size_limit};
use super::load::Loaded;
use super::memory::{Memory, WrappingOutcome};
use super::refusal::Refusal;
use super::store::{FileStore, Judged, removable};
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
    pub held: Vec<HeldKeys>,
    pub trust: Trust,
    pub verified: Verified,
    pub aside: BTreeSet<Hash>,
    pub wrappings: BTreeMap<Hash, WrappingOutcome>,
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
        })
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
        let (trust, verified, aside, wrappings) = match self.opening {
            Opening::Known(memory) => (
                Trust {
                    genesis: Genesis::Pinned(memory.genesis),
                    head: Some(memory.pins.log),
                    index: memory.pins.index,
                    known: true,
                },
                memory.verified,
                memory.aside,
                memory.wrappings,
            ),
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
            trust,
            verified,
            aside,
            wrappings,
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
    file: Hash,
    epoch: u64,
    bytes: Vec<u8>,
}

/// Reads the wrappings worth trying, in the order to try them: those that
/// opened before, then from the newest epoch down. Also answers whether
/// there are more than the limits allow.
fn read_wrappings(files: &impl StoreFiles, inputs: &mut Inputs) -> Result<(Vec<Wrapping>, bool)> {
    let reader = inputs.seat.id(inputs.ids.store);
    let named = inputs.loaded.newest_named_epoch();
    let mut present = BTreeSet::new();
    let mut found: Vec<(bool, u64, Hash)> = Vec::new();
    files.list(Area::Keys, &mut |path, size| {
        let FilePath::Keys {
            epoch,
            device,
            file,
        } = path
        else {
            return;
        };
        if device != reader || size > size_limit(&path) {
            return;
        }
        present.insert(file);
        let outcome = inputs.wrappings.get(&file);
        if outcome.is_none_or(|outcome| outcome.worth_trying(inputs.seat.recipient(), named)) {
            let opened_before = outcome == Some(&WrappingOutcome::Opens);
            found.push((opened_before, epoch, file));
        }
    })?;
    inputs.wrappings.retain(|file, _| present.contains(file));
    found.sort_unstable_by(|a, b| b.cmp(a));
    let mut per_epoch: BTreeMap<u64, usize> = BTreeMap::new();
    let mut wrappings = Vec::new();
    let mut more = false;
    for (_, epoch, file) in found {
        let tries = per_epoch.entry(epoch).or_default();
        if *tries == inputs.limits.tries_per_epoch || wrappings.len() == inputs.limits.tries {
            more = true;
            continue;
        }
        let path = FilePath::Keys {
            epoch,
            device: reader,
            file,
        };
        if let Some(bytes) = files.read(&path)? {
            *tries += 1;
            wrappings.push(Wrapping {
                path,
                file,
                epoch,
                bytes,
            });
        }
    }
    Ok((wrappings, more))
}

/// What the held keys do for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LogState {
    /// Not tried since the last keys came in.
    Untried,
    Opens,
    /// It is refused, and keys that are still wrapped may change that.
    LacksKeys,
    /// It is refused whatever keys the device holds.
    Refused,
}

/// How far the wrappings have been tried.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unlocking {
    log: LogState,
    /// The epochs of the wrappings left to try, in order.
    untried: Vec<u64>,
    /// The newest epoch the device holds keys of.
    newest: Option<u64>,
    /// Whether the store holds more wrappings than one opening tries.
    more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// Try the wrapping at this place of the untried ones.
    Try(usize),
    /// Open the log with the keys held now.
    Open,
    Finish,
    /// Nothing tried opened the log, and wrappings are left that one
    /// opening does not try.
    Exhausted,
}

/// What to do next. An open log ends the work, unless a wrapping names a
/// newer epoch than the device holds keys of: a rotation whose entry it
/// would not see otherwise.
fn next_step(at: &Unlocking) -> Step {
    match at.log {
        LogState::Untried => Step::Open,
        LogState::Opens => at
            .untried
            .iter()
            .position(|epoch| Some(*epoch) > at.newest)
            .map_or(Step::Finish, Step::Try),
        LogState::LacksKeys if !at.untried.is_empty() => Step::Try(0),
        LogState::LacksKeys if at.more => Step::Exhausted,
        LogState::LacksKeys | LogState::Refused => Step::Finish,
    }
}

/// Whether more keys could lift `refusal`.
const fn lacks_keys(refusal: &sealed::Refusal) -> bool {
    !matches!(
        refusal,
        sealed::Refusal::Forked { .. } | sealed::Refusal::AmbiguousGenesis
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
            untried: candidates.iter().map(|wrapping| wrapping.epoch).collect(),
            newest: None,
            more: self.more,
        };
        let mut gave: Vec<Hash> = Vec::new();
        let mut empty: Vec<FilePath> = Vec::new();
        let mut failure = None;
        let mut log = Err(sealed::Refusal::NoGenesis);
        let exhausted = loop {
            match next_step(&at) {
                Step::Open => {
                    log = self.inputs.open_log(self.inputs.trust.head);
                    at.log = match &log {
                        Ok(_) => LogState::Opens,
                        Err(refusal) if lacks_keys(refusal) => LogState::LacksKeys,
                        Err(_) => LogState::Refused,
                    };
                }
                Step::Try(next) => {
                    at.untried.remove(next);
                    let wrapping = candidates.remove(next);
                    match self.unwrap(&wrapping, identities) {
                        Ok(keys) => {
                            at.newest = at.newest.max(Some(wrapping.epoch));
                            at.log = LogState::Untried;
                            gave.push(wrapping.file);
                            self.inputs.held.push(HeldKeys {
                                epoch: wrapping.epoch,
                                keys,
                            });
                        }
                        Err(Error::Protocol(pasejo_protocol::Error::Decryption)) => {
                            empty.push(wrapping.path);
                        }
                        // A file somebody planted can make a plugin fail,
                        // so the others get their turn.
                        Err(error) => {
                            failure.get_or_insert(error);
                        }
                    }
                }
                Step::Finish => break false,
                Step::Exhausted => break true,
            }
        };
        match log {
            Ok(log) => {
                for (file, held) in gave.iter().zip(&self.inputs.held) {
                    let outcome = WrappingOutcome::of_keys(held, &log);
                    self.inputs.wrappings.insert(*file, outcome);
                }
                self.assemble(Ok(log))
            }
            Err(_) if failure.is_some() && at.log == LogState::LacksKeys => {
                let error = failure.unwrap_or(Error::NoSession);
                Err(self.locked(error, Vec::new()))
            }
            Err(_) if exhausted => {
                let error = Refusal::TooManyWrappings(empty).into();
                Err(self.locked(error, Vec::new()))
            }
            Err(refusal) => self.assemble(Err(refusal)),
        }
    }

    /// The keys in `wrapping`, remembering when it holds none for this
    /// device.
    fn unwrap(&mut self, wrapping: &Wrapping, identities: &Identities<'_>) -> Result<EpochKeys> {
        let store = self.inputs.ids.store;
        let opened = unwrap_age(store, wrapping.epoch, &wrapping.bytes, identities.list);
        if matches!(opened, Err(pasejo_protocol::Error::Decryption)) && identities.complete {
            let recipient = self.inputs.seat.recipient().to_owned();
            self.inputs
                .wrappings
                .insert(wrapping.file, WrappingOutcome::NoMatch { recipient });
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
            Err(_) if self.inputs.loaded.over => {
                let listed = removable(&self.inputs, None);
                return Err(self.locked(Refusal::TooManyFiles(listed).into(), Vec::new()));
            }
            Err(refusal) => {
                let refusal = Refusal::of_log(refusal, self.inputs.held.len());
                let heads = match &refusal {
                    Refusal::Forked(heads) | Refusal::PinGone { heads, .. } => heads.clone(),
                    _ => Vec::new(),
                };
                return Err(self.locked(refusal.into(), heads));
            }
        };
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
    /// not share, or those since the entry this device last accepted.
    ///
    /// # Errors
    ///
    /// Fails for a branch that does not open with the keys held.
    pub fn describe(&mut self, head: &Head) -> Result<Vec<BranchEntry>> {
        let inputs = &mut self.sealed.inputs;
        let key_sets = inputs.held.len();
        let pinned = inputs.trust.head;
        let mut open = |head: &Head| {
            inputs
                .open_log(Some(head.pin()))
                .map_err(|refusal| Error::from(Refusal::of_log(refusal, key_sets)))
        };
        let branch = open(head)?;
        let entries = branch.log.entries();
        let mut shared = pinned
            .and_then(|pin| usize::try_from(pin.seq).ok())
            .unwrap_or(usize::MAX);
        for other in self.heads.iter().filter(|other| *other != head) {
            let other = open(other)?;
            let common = entries
                .iter()
                .zip(other.log.entries())
                .take_while(|(ours, theirs)| ours.hash() == theirs.hash())
                .count();
            shared = shared.min(common);
        }
        let devices = &branch.log.state().devices;
        entries
            .iter()
            .skip(shared)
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
    fn keys_are_tried_until_the_log_opens_and_no_newer_epoch_is_left() {
        let at = |log, untried: &[u64], newest, more| Unlocking {
            log,
            untried: untried.to_vec(),
            newest,
            more,
        };
        for (state, step) in [
            (at(LogState::Untried, &[3], None, false), Step::Open),
            (at(LogState::LacksKeys, &[3, 2], None, false), Step::Try(0)),
            (at(LogState::Opens, &[3, 2], Some(3), false), Step::Finish),
            (
                at(LogState::Opens, &[1, 4, 2], Some(3), false),
                Step::Try(1),
            ),
            (at(LogState::Opens, &[], Some(3), true), Step::Finish),
            (at(LogState::LacksKeys, &[], Some(3), true), Step::Exhausted),
            (at(LogState::LacksKeys, &[], None, false), Step::Finish),
            (at(LogState::Refused, &[4], Some(3), true), Step::Finish),
        ] {
            assert_eq!(next_step(&state), step, "{state:?}");
        }
    }
}
