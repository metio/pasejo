// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The file access a store needs: list, read, create and remove.

use pasejo_protocol::filestore::names::FilePath;

use crate::error::Result;

/// The files of one store, in a directory or a pack.
///
/// It knows paths and bytes and nothing of what they mean. The caller holds
/// the store's lock around every call.
pub trait StoreFiles {
    /// Calls `each` with every file of `area` whose name the store's
    /// grammar knows, and its size in bytes, in no particular order.
    ///
    /// # Errors
    ///
    /// Fails when the area cannot be read, or a link or another special
    /// file stands in it.
    fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()>;

    /// The bytes at `path`. `None` for a file that is absent, larger than
    /// [`size_limit`](super::limits::size_limit) allows, or damaged, which
    /// its own name shows.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or is no regular file.
    fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>>;

    /// Writes `bytes` at `path`, whole or not at all. A damaged file there
    /// is replaced, and no other ever is.
    ///
    /// # Errors
    ///
    /// Fails for bytes the path does not name, and when the file cannot be
    /// written.
    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created>;

    /// Removes the file at `path`. An absent one is fine.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be removed or is no regular file.
    fn remove(&mut self, path: &FilePath) -> Result<()>;
}

/// The parts of a store that an opening lists. Objects and lookup objects
/// are read by the names an index version gives, so a flood of them costs an
/// opening nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Area {
    Log,
    Index,
    Chain,
    Keys,
}

impl Area {
    /// The directory that holds the area.
    #[must_use]
    pub const fn directory(self) -> &'static str {
        match self {
            Self::Log => "log",
            Self::Index => "index",
            Self::Chain => "chain",
            Self::Keys => "keys",
        }
    }
}

/// What [`StoreFiles::create`] found at the path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Created {
    /// Nothing; the file is new.
    New,
    /// The same bytes.
    Held,
    /// A damaged file, which the new one replaced.
    Repaired,
}
