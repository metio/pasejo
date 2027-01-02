// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An open store, whatever holds it.
//!
//! [`OpenedStore`] is what a command needs of a store once its keys are
//! open: what it holds, the lookup object, values by name, and a commit.
//! How a store opens differs too much between the kinds to be part of it:
//! a server's membership log verifies before any key opens, and the log of a
//! file store opens with the keys.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::entries::RotationDue;
use pasejo_protocol::filestore::merge::NameConflict;
use pasejo_protocol::log::{OrgState, StoreRole};
use pasejo_protocol::store::{IndexPlain, LookupPlain, ObjectPlain, Pin};
use pasejo_protocol::{Id, Millis};

use crate::error::Result;
use crate::files::{Memory, UnreadEntry};
use crate::store::{Changes, Kind};

/// A store whose keys are open.
pub trait OpenedStore {
    /// What the store holds, as of the opening or the last commit.
    fn view(&self) -> &StoreView;

    /// The lookup fields of every secret and the metadata of every passkey.
    ///
    /// # Errors
    ///
    /// Fails when the lookup object cannot be read or does not verify.
    fn lookup(&self) -> Result<Lookup>;

    /// The values of the named entries.
    ///
    /// # Errors
    ///
    /// Fails for unknown names and for objects that cannot be read or do
    /// not verify.
    fn objects(&self, names: &[(Kind, String)]) -> Result<BTreeMap<(Kind, String), ObjectPlain>>;

    /// Writes `changes` as the next version of the store. `adopt` names
    /// versions of [`StoreView::waiting`] to go on from.
    ///
    /// # Errors
    ///
    /// Fails with [`crate::Error::ConcurrentChange`] when another writer
    /// changed an entry that `changes` touch since the view, and when the
    /// store takes no write from this device.
    fn commit(&mut self, changes: &Changes, adopt: &[Hash]) -> Result<Committed>;

    /// What the caller keeps and hands back at the next opening, so that
    /// the store cannot go backwards unnoticed.
    fn remembered(&self) -> Remembered;
}

/// What an open store holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreView {
    pub plain: IndexPlain,
    /// The versions the view merges. Empty before the first commit.
    pub tips: Vec<Hash>,
    /// What those versions changed differently.
    pub conflicts: Vec<NameConflict>,
    /// The versions that count only once somebody who may write goes on
    /// from them.
    pub waiting: Vec<WaitingVersion>,
    pub access: Access,
}

/// A version whose authors lost the right to write before anybody built on
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingVersion {
    pub hash: Hash,
    pub authors: Vec<Id>,
    pub time: Millis,
}

/// Whether this device may write the store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Access {
    Writable,
    ReadOnly(ReadOnly),
    /// The device may write, and the store takes no write until every one of
    /// these is settled. Only a file store is blocked.
    Blocked(Vec<Block>),
}

/// What keeps everybody from writing a file store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Block {
    /// The files hold another branch of the store's log.
    ForeignBranch,
    /// Files have not arrived that this index version rests on.
    FilesMissing(Hash),
    /// Somebody who lost access holds the current keys.
    RotationDue(RotationDue),
    /// Log files are sealed under keys this device lacks, so somebody may
    /// have lost access without this device knowing.
    UnseenRotation(Vec<UnreadEntry>),
    /// Log entries a newer release wrote, which this one cannot judge. The
    /// person may set them aside.
    NewerRelease(Vec<UnreadEntry>),
    /// Every version is by somebody who may no longer write. A commit that
    /// adopts one of them passes.
    OnlyWaiting(Vec<Hash>),
}

/// Why a store is open for reading only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadOnly {
    /// The store is open with the keys of a keyholder, who cannot sign.
    Keyholder,
    /// The device's user holds no writer or admin grant.
    Role,
    /// The device holds keys to the names and none to the values.
    NamesOnly,
    /// Paper devices write nothing.
    PaperDevice,
}

/// The lookup object of a view.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Lookup {
    pub plain: LookupPlain,
    /// The entries whose lookup text is not known here.
    pub incomplete: BTreeSet<(Kind, String)>,
}

/// What a commit brought about.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Committed {
    /// The conflicts the new version settled. Each names the version that
    /// holds the value that lost, which nothing else refers to any more.
    pub settled: Vec<NameConflict>,
}

/// What a caller keeps of a store between two openings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Remembered {
    /// The last index version seen on a server; `None` before the first.
    Server(Option<Pin>),
    /// What the device remembers of a file store.
    Files(Box<Memory>),
}

/// What keeps `device` from writing `store` at `now`, going by its rights
/// and the keys it holds.
pub(crate) fn read_only(
    state: &OrgState,
    store: Id,
    device: Id,
    full: bool,
    now: Millis,
) -> Option<ReadOnly> {
    let record = state.active_device(device);
    if record.is_some_and(pasejo_protocol::device::DeviceRecord::is_paper) {
        return Some(ReadOnly::PaperDevice);
    }
    let role = record.and_then(|record| state.store_role(store, record.user, now));
    if !matches!(role, Some(StoreRole::Writer | StoreRole::Admin)) {
        return Some(ReadOnly::Role);
    }
    (!full).then_some(ReadOnly::NamesOnly)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{Fixture, TIME};

    #[test]
    fn rights_and_keys_decide_whether_a_device_writes() {
        let fixture = Fixture::new(1);
        let (store, device) = (fixture.store, fixture.device.id);
        let state = fixture.log.state();
        assert_eq!(read_only(state, store, device, true, TIME), None);
        assert_eq!(
            read_only(state, store, device, false, TIME),
            Some(ReadOnly::NamesOnly)
        );
        assert_eq!(
            read_only(state, store, Id::random(), true, TIME),
            Some(ReadOnly::Role)
        );
    }
}
