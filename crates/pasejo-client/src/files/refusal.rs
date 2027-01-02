// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Why a file store does not open, or takes no write.

use std::collections::BTreeSet;

use pasejo_protocol::Id;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{self, Head};

use super::access::{Area, StoreFiles};
use crate::error::Result;
use crate::opened::ReadOnly;

/// What keeps a file store from opening or from being written.
///
/// None of them is a conflict another attempt would settle: each ends when
/// the person at this device, another person, or the sync brings about what
/// it names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The directory or pack holds no `FORMAT` file.
    #[error("there is no file store here")]
    NotAStore,
    /// `FORMAT` names a format this release does not read.
    #[error("the file store has a format this release does not know")]
    UnknownFormat,
    /// This device knows the store, and `FORMAT` is gone or names another.
    #[error("the FORMAT file of the store was removed or replaced")]
    FormatChanged,
    /// A new store would take the place of something else.
    #[error("{0} exists already and is not an empty directory")]
    Occupied(String),
    /// No wrapping gives this device keys of `epoch`, or any at all.
    #[error("the store's keys are missing for this device")]
    MissingKeys { epoch: Option<u64> },
    #[error("the store was founded by another genesis than the one this device trusts")]
    GenesisMismatch,
    #[error("the files hold more than one genesis")]
    AmbiguousGenesis,
    /// The log branches and nothing tells which branch this device follows.
    #[error("the membership log forks into {} branches", .0.len())]
    Forked(Vec<Head>),
    /// The last log entry this device accepted is gone.
    #[error("entry {seq} of the membership log is gone")]
    PinGone { seq: u64, heads: Vec<Head> },
    /// The last index version this device accepted is gone.
    #[error("the index version {0} is gone")]
    PinnedVersionGone(Hash),
    /// Entries before the one at `seq` have not arrived or do not count.
    #[error("log entries before entry {seq}, signed by device {signer}, are missing")]
    Withheld { seq: u64, signer: Id },
    /// The log goes on past an entry only a newer release can read, up to
    /// the one at `seq` at least.
    #[error("log entry {seq} needs a newer release")]
    NewerLog { seq: u64 },
    #[error("the keys of epoch {epoch} are not the ones the log commits to")]
    KeysDiffer { epoch: u64 },
    #[error("the membership log does not entitle this device to the store's keys")]
    NotEntitled,
    #[error("this device may only read the store")]
    ReadOnly(ReadOnly),
    /// The log has another branch than the one this device follows.
    #[error("the membership log has another branch")]
    ForeignBranch,
    /// The index version named rests on files that have not arrived; `None`
    /// when the log itself is incomplete.
    #[error("files of the store have not arrived yet")]
    FilesMissing(Option<Hash>),
    /// Somebody who lost access may still hold the current keys.
    #[error("the store's keys have to be replaced first")]
    RotationDue {
        /// Who can replace them.
        rotators: Vec<Person>,
        /// Who can appoint somebody, when nobody can replace them.
        rescuers: Vec<Person>,
    },
    /// Log files no key of this device opens. One may be a rotation it was
    /// not told of, or a rotation on another branch.
    #[error("{} files of the log belong to keys this device does not hold", .0.len())]
    UnseenRotation(Vec<UnreadEntry>),
    /// Log entries only a newer release can read, and those after them.
    #[error("a newer release wrote {} entries of the log", .0.len())]
    NewerRelease(Vec<UnreadEntry>),
    /// Every index version waits for somebody to go on from it.
    #[error("every version of the store waits for somebody to adopt it")]
    OnlyWaiting(Vec<Hash>),
    #[error("the version {0} does not wait for adoption")]
    NotWaiting(Hash),
    /// Neither the lookup text of an entry nor its object has arrived, so
    /// writing would drop the text.
    #[error("the lookup fields of {0} have not arrived yet")]
    LookupMissing(String),
    #[error("the value of {0} has not arrived yet")]
    ObjectMissing(String),
    /// The store's keys were replaced while it was open.
    #[error("the store's keys were replaced; open the store again")]
    OpenAgain,
    /// A link or another special file stands where the store keeps a file
    /// or a directory.
    #[error("{0} is not a regular file or directory")]
    Unsafe(String),
    #[error("the store holds too many files")]
    TooManyFiles(Removable),
    /// Wrappings for this device that gave no keys of use, while more of them
    /// are left than one opening tries.
    #[error("{} wrappings for this device give no keys of use", .0.junk.len() + .0.unproven.len())]
    TooManyWrappings(Removable),
    /// What a write would bring to `size`, over the `limit` every release
    /// refuses to read.
    #[error("{part} would reach {size} of at most {limit} bytes")]
    TooLarge { part: String, size: u64, limit: u64 },
    #[error("{path}: {reason}")]
    Io { path: String, reason: String },
}

/// A member as the log of a file store names them: it holds no names of
/// people, and labels of their devices.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub user: Id,
    pub devices: Vec<String>,
}

/// A log file this device cannot judge: no key of it opens the file, or a
/// newer release wrote the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnreadEntry {
    /// The position its name claims, which nobody signed.
    pub position: u64,
    /// The epoch it says it is sealed under.
    pub epoch: u64,
    pub file: Hash,
}

/// Files a store can lose, in two lists that the person confirms apart.
/// Both are empty for a store that simply outgrew the limits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Removable {
    /// Files that can count on no branch and for no device.
    pub junk: Vec<FilePath>,
    /// Files this device cannot place. They may be somebody's work whose
    /// log entry or keys are still on their way.
    pub unproven: Vec<FilePath>,
    /// Those of `junk` whose bytes do not match their name.
    pub damaged: BTreeSet<FilePath>,
}

impl Removable {
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.junk.is_empty() && self.unproven.is_empty()
    }

    pub(super) fn add_damaged<'a>(&mut self, paths: impl IntoIterator<Item = &'a FilePath>) {
        for path in paths {
            self.junk.push(*path);
            self.damaged.insert(*path);
        }
    }

    pub(super) fn and(mut self, other: Self) -> Self {
        self.junk.extend(other.junk);
        self.unproven.extend(other.unproven);
        self.damaged.extend(other.damaged);
        self
    }
}

impl Refusal {
    pub(crate) fn io(path: impl std::fmt::Display, error: &std::io::Error) -> crate::Error {
        Self::Io {
            path: path.to_string(),
            reason: error.to_string(),
        }
        .into()
    }

    /// The files of this refusal that
    /// [`remove_listed`](super::remove_listed) may remove.
    #[must_use]
    pub const fn removable(&self) -> Option<&Removable> {
        match self {
            Self::TooManyFiles(listed) | Self::TooManyWrappings(listed) => Some(listed),
            _ => None,
        }
    }
}

impl From<Refusal> for crate::Error {
    fn from(refusal: Refusal) -> Self {
        Self::FileStore(Box::new(refusal))
    }
}

impl Refusal {
    /// The refusal of a log that did not open with the keys of `held` key
    /// sets.
    pub(crate) fn of_log(refusal: sealed::Refusal, held: usize) -> Self {
        match refusal {
            sealed::Refusal::NoGenesis if held == 0 => Self::MissingKeys { epoch: None },
            sealed::Refusal::MissingKeys { epoch } => Self::MissingKeys { epoch: Some(epoch) },
            sealed::Refusal::NoGenesis | sealed::Refusal::NoEpoch => Self::FilesMissing(None),
            sealed::Refusal::GenesisMismatch => Self::GenesisMismatch,
            sealed::Refusal::AmbiguousGenesis => Self::AmbiguousGenesis,
            sealed::Refusal::Forked { heads } => Self::Forked(heads),
            sealed::Refusal::PinGone { pin, heads } => Self::PinGone {
                seq: pin.seq,
                heads,
            },
            sealed::Refusal::Withheld { seq, signer, .. } => Self::Withheld { seq, signer },
            sealed::Refusal::NewerRelease { seq } => Self::NewerLog { seq },
            sealed::Refusal::Commitment { epoch } => Self::KeysDiffer { epoch },
            sealed::Refusal::NotEntitled => Self::NotEntitled,
        }
    }
}

/// Whether a file stands at `path`, whatever it holds.
fn stands(files: &impl StoreFiles, path: &FilePath) -> Result<bool> {
    let area = match path {
        FilePath::Log { .. } => Area::Log,
        FilePath::Index { .. } => Area::Index,
        FilePath::Chain { .. } => Area::Chain,
        FilePath::Keys { .. } => Area::Keys,
        FilePath::Format | FilePath::Lookup { .. } | FilePath::Object { .. } => return Ok(false),
    };
    let mut found = false;
    files.list(area, &mut |other, _| found |= other == *path)?;
    Ok(found)
}

/// Removes those of the files `confirmed` that `listed` holds, and answers
/// how many it removed.
///
/// A file goes only while it is what was judged: one
/// listed for its content while its name still proves the content, and a
/// damaged one while its bytes still do not match its name.
///
/// # Errors
///
/// Fails when a file cannot be removed. Those before it are gone.
pub fn remove_listed(
    files: &mut impl StoreFiles,
    listed: &Removable,
    confirmed: &[FilePath],
) -> Result<usize> {
    let all: BTreeSet<&FilePath> = listed.junk.iter().chain(&listed.unproven).collect();
    let mut removed = 0;
    for path in confirmed.iter().filter(|path| all.contains(path)) {
        let whole = files.read(path)?.is_some();
        let judged = if listed.damaged.contains(path) {
            !whole && stands(files, path)?
        } else {
            whole
        };
        if judged {
            files.remove(path)?;
            removed += 1;
        }
    }
    Ok(removed)
}
