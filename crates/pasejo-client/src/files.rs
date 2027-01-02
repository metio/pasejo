// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Stores kept as files without a server, in a directory or a pack.
//!
//! [`StoreFiles`] is the access to the files. [`Found`] leads through
//! [`Sealed`] to a [`FileStore`], which implements
//! [`crate::opened::OpenedStore`]. The rules are those of
//! [`pasejo_protocol::filestore`]: this module reads and writes the files
//! they judge. What keeps a store from opening or from being written is a
//! [`Refusal`].
//!
//! Anybody who can write a store's files can add others, so links are never
//! followed, sizes and counts are limited before anything is read, and the
//! device's [`Memory`] stays outside of the store.
//!
//! Only the founding of a store is offered here among the changes to who
//! has access. A store that needs another one, such as new keys after
//! somebody lost access, stays readable and refuses writes.

mod access;
mod commit;
mod directory;
#[cfg(unix)]
mod directory_unix;
#[cfg(not(unix))]
mod directory_windows;
mod found;
mod limits;
mod load;
mod memory;
mod open;
mod pack;
mod pack_store;
mod refusal;
mod store;

pub use access::{Area, Created, StoreFiles};
pub use directory::Directory;
pub use found::{Founder, found, found_pack};
pub use limits::{Filling, Limits, MAX_BYTES, size_limit};
pub use memory::{Memory, WrappingOutcome};
pub use open::{BranchEntry, Found, Identities, Locked, Opening, Sealed, Seat};
pub use pack::PackFiles;
pub use pack_store::PackStore;
pub use refusal::{Person, Refusal, Removable, UnreadEntry, remove_listed};
pub use store::{FileStore, Report};

#[cfg(test)]
mod tests;
