// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Git sync for the pasejo apps' store files, over SSH.
//!
//! The crate moves bytes: it fetches a branch into an app-private
//! repository, hands the app the store file at the head, and commits and
//! pushes the bytes the app's [`StoreMerge`] returns. Encrypting and
//! merging stay with pasejo-mobile and `pasejo-store`; git never merges the
//! encrypted file. `sync` holds that logic over a repository trait,
//! `repository` implements it with libgit2, and `ssh` gives libgit2 an SSH
//! transport built on russh.

mod error;
mod location;
mod repository;
mod ssh;
mod stores;
mod sync;

pub use error::GitError;
pub use stores::{GitRemote, GitStores, SshKeys, ssh_host_key, ssh_public_key};
pub use sync::{GitHead, MergeOutcome, StoreMerge, SyncOutcome, Unpushed};

uniffi::setup_scaffolding!();
