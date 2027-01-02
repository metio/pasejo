// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A store in a pack that somebody else reads and writes, such as a phone's
//! document provider.

use pasejo_protocol::encoding::Hash;

use super::pack::PackFiles;
use super::store::FileStore;
use crate::error::{Error, Result};
use crate::opened::Committed;
use crate::store::Changes;

/// An open store whose pack the caller writes.
///
/// A write has two steps. [`Self::save`] answers the document to write,
/// and only [`Self::written`] makes it the store this value shows. Until
/// then the caller holds back what depends on the write, such as the code
/// of an advanced counter.
#[derive(Debug)]
pub struct PackStore {
    state: State,
}

#[derive(Debug)]
enum State {
    Settled(Box<FileStore<PackFiles>>),
    /// The document with the hash `document` was answered, and nobody said
    /// yet that it is written.
    Pending {
        before: Box<FileStore<PackFiles>>,
        after: Box<FileStore<PackFiles>>,
        committed: Committed,
        document: Hash,
    },
}

impl PackStore {
    #[must_use]
    pub fn new(store: FileStore<PackFiles>) -> Self {
        Self {
            state: State::Settled(Box::new(store)),
        }
    }

    /// The store as it was last read or written.
    #[must_use]
    pub const fn store(&self) -> &FileStore<PackFiles> {
        match &self.state {
            State::Settled(store) | State::Pending { before: store, .. } => store,
        }
    }

    /// [`Self::store`], to set files aside.
    pub const fn store_mut(&mut self) -> &mut FileStore<PackFiles> {
        match &mut self.state {
            State::Settled(store) | State::Pending { before: store, .. } => store,
        }
    }

    /// Takes in `newest`, the document as it stands now, without writing. A
    /// write refused because somebody changed the same entry is possible
    /// again once the person saw what they changed.
    ///
    /// # Errors
    ///
    /// Fails while a save is pending, when `newest` is no pack of this
    /// store, and like [`FileStore::refresh`]. The store stays as it was.
    pub fn refresh(&mut self, newest: &[u8]) -> Result<()> {
        let State::Settled(store) = &mut self.state else {
            return Err(Error::verification("a save is still pending"));
        };
        let mut united = store.clone();
        united.unite(&PackFiles::decode(newest)?)?;
        united.refresh()?;
        *store = united;
        Ok(())
    }

    /// Commits `changes` on the store united with `newest`, the document as
    /// it stands now, and answers the document to write in its place. A
    /// save that is still pending is given up.
    ///
    /// # Errors
    ///
    /// Fails when `newest` is no pack of this store, and like
    /// [`crate::opened::OpenedStore::commit`]. The store stays as it was.
    pub fn save(&mut self, newest: &[u8], changes: &Changes, adopt: &[Hash]) -> Result<Vec<u8>> {
        self.abandon();
        let State::Settled(before) = &self.state else {
            return Err(Error::verification("a save is still pending"));
        };
        let mut after = before.clone();
        after.unite(&PackFiles::decode(newest)?)?;
        let committed = after.write_version(changes, adopt)?;
        let bytes = after.files().encode()?;
        self.state = State::Pending {
            before: before.clone(),
            after,
            committed,
            document: Hash::of(&bytes),
        };
        Ok(bytes)
    }

    /// Takes over the save whose document has the hash `document`, which
    /// the caller has written.
    ///
    /// # Errors
    ///
    /// Fails when no save of that document is pending.
    pub fn written(&mut self, document: Hash) -> Result<Committed> {
        match &self.state {
            State::Pending {
                after,
                committed,
                document: pending,
                ..
            } if *pending == document => {
                let committed = committed.clone();
                self.state = State::Settled(after.clone());
                Ok(committed)
            }
            _ => Err(Error::verification(
                "the document written is not the one this store saved",
            )),
        }
    }

    /// Gives up a pending save, which was not written.
    pub fn abandon(&mut self) {
        if let State::Pending { before, .. } = &self.state {
            self.state = State::Settled(before.clone());
        }
    }
}
