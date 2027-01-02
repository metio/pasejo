// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The files of a pack, held in memory.

use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::pack::{Pack, PackError};

use super::access::{Area, Created, StoreFiles};
use super::directory::{Held, judge};
use super::limits::{MAX_BYTES, size_limit};
use super::refusal::Refusal;
use crate::error::{Error, Result};

/// A store kept as a pack. Nothing here touches a disk: the caller reads
/// the document and writes what [`Self::encode`] answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackFiles(Pack);

fn refuse(error: &PackError) -> Error {
    match error {
        PackError::TooLarge => Refusal::TooLarge {
            part: "pack".into(),
            size: u64::MAX,
            limit: MAX_BYTES,
        },
        PackError::OtherStore => Refusal::FormatChanged,
        PackError::Path(_) | PackError::CaseCollision(..) | PackError::Taken(_) => {
            Refusal::Unsafe(error.to_string())
        }
        PackError::Format | PackError::Framing | PackError::Order => Refusal::NotAStore,
    }
    .into()
}

fn check_size(bytes: u64) -> Result<()> {
    if bytes > MAX_BYTES {
        return Err(Refusal::TooLarge {
            part: "pack".into(),
            size: bytes,
            limit: MAX_BYTES,
        }
        .into());
    }
    Ok(())
}

impl PackFiles {
    /// An empty pack of the store `ids` names.
    #[must_use]
    pub const fn new(ids: StoreIds) -> Self {
        Self(Pack::new(ids))
    }

    /// Reads a pack.
    ///
    /// # Errors
    ///
    /// Fails for a document that is no pack or too large.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        check_size(bytes.len() as u64)?;
        Pack::decode(bytes)
            .map(Self)
            .map_err(|error| refuse(&error))
    }

    /// The pack as one document.
    ///
    /// # Errors
    ///
    /// Fails for a pack this release would refuse to read.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = self.0.encode().map_err(|error| refuse(&error))?;
        check_size(bytes.len() as u64)?;
        Ok(bytes)
    }

    /// The files the format knows.
    pub(super) fn files(&self) -> impl Iterator<Item = (FilePath, Vec<u8>)> {
        self.0
            .files()
            .iter()
            .filter_map(|(path, bytes)| Some((FilePath::parse(path)?, bytes.clone())))
    }

    /// This pack without its damaged files, which would meet the whole ones
    /// of another copy at the same path.
    fn sound(&self) -> Pack {
        let mut sound = self.0.clone();
        for (path, bytes) in self.0.files() {
            let damaged = FilePath::parse(path).is_some_and(|known| !self.sound_at(&known, bytes));
            if damaged {
                sound.remove(path);
            }
        }
        sound
    }

    fn sound_at(&self, path: &FilePath, bytes: &[u8]) -> bool {
        bytes.len() as u64 <= size_limit(path)
            && if *path == FilePath::Format {
                bytes == self.0.ids.format_file()
            } else {
                path.holds(bytes)
            }
    }

    /// The files of both packs.
    ///
    /// # Errors
    ///
    /// Fails for packs of different stores, and for a file this release
    /// does not know that differs between them.
    pub fn unite(&self, other: &Self) -> Result<Self> {
        match self.sound().union(&other.sound()) {
            Ok(Ok(pack)) => Ok(Self(pack)),
            Ok(Err(_)) => Err(Refusal::UnknownFormat.into()),
            Err(error) => Err(refuse(&error)),
        }
    }
}

impl StoreFiles for PackFiles {
    fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
        for (path, bytes) in self.0.under(&format!("{}/", area.directory())) {
            if let Some(path) = FilePath::parse(path) {
                each(path, bytes.len() as u64);
            }
        }
        Ok(())
    }

    fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>> {
        Ok(self
            .0
            .get(&path.to_string())
            .filter(|bytes| self.sound_at(path, bytes))
            .map(<[u8]>::to_vec))
    }

    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
        let at = path.to_string();
        let held = match self.0.files().get(&at) {
            None => Held::Absent,
            Some(held) if self.sound_at(path, held) => Held::Whole(held.clone()),
            Some(_) => Held::Damaged,
        };
        let created = judge(path, bytes, &held)?;
        if created == Created::Repaired {
            self.0.remove(&at);
        }
        self.0
            .insert(&at, bytes.to_vec())
            .map_err(|error| refuse(&error))?;
        Ok(created)
    }

    fn remove(&mut self, path: &FilePath) -> Result<()> {
        self.0.remove(&path.to_string());
        Ok(())
    }
}
