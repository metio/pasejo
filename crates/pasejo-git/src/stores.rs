// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use sha2::{Digest, Sha256};

use crate::error::GitError;
use crate::location::Location;
use crate::repository::GitRepository;
use crate::ssh::{self, Credentials};
use crate::sync::{self, GitHead, Repository, StoreMerge, SyncOutcome};

/// Where a store file lives in a git repository.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GitRemote {
    /// `ssh://[user@]host[:port]/path` or `[user@]host:path`; the user
    /// defaults to `git`.
    pub url: String,
    pub branch: String,
    /// The store file's path inside the repository.
    pub path: String,
}

/// How the device authenticates to the git host and recognizes it.
#[derive(Clone, uniffi::Record)]
pub struct SshKeys {
    /// The 32-byte seed of the device's Ed25519 key; [`ssh_public_key`]
    /// gives its public half.
    pub seed: Vec<u8>,
    /// The host's public key in OpenSSH form, as [`ssh_host_key`] returned
    /// it on first use or the person supplied it.
    pub host_key: String,
    /// Refuses a host without the hybrid post-quantum key exchange
    /// `mlkem768x25519-sha256`, whose sessions a recording attacker could
    /// otherwise decrypt once a quantum computer exists. Off by default,
    /// because many git hosts offer only classic key exchanges.
    #[uniffi(default = false)]
    pub post_quantum_only: bool,
}

impl std::fmt::Debug for SshKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SshKeys")
            .field("host_key", &self.host_key)
            .finish_non_exhaustive()
    }
}

type Repositories = BTreeMap<String, Box<dyn Repository>>;

/// The git repositories of the device's store files.
///
/// Each repository has its own directory under an app-private directory.
/// Every call runs alone and blocks for the network; call it off the main
/// thread and outside any async runtime.
///
/// The app opens the bytes this returns in pasejo-mobile's `FileStores`
/// and passes a [`StoreMerge`] over that store to [`Self::save`].
#[derive(uniffi::Object)]
pub struct GitStores {
    directory: PathBuf,
    author: String,
    repositories: Mutex<Repositories>,
}

impl GitStores {
    fn lock_repositories(&self) -> MutexGuard<'_, Repositories> {
        self.repositories
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The repository directory of store `id`, named by a hash so any
    /// identifier the app picks is a safe file name.
    fn directory_of(&self, id: &str) -> PathBuf {
        let digest = Sha256::digest(id.as_bytes());
        let name = digest[..16]
            .iter()
            .fold(String::with_capacity(32), |mut name, byte| {
                let _ = write!(name, "{byte:02x}");
                name
            });
        self.directory.join(name)
    }
}

/// The repository of store `id`; `Locked` when no repository is open.
fn repository<'a>(
    repositories: &'a mut Repositories,
    id: &str,
) -> Result<&'a mut Box<dyn Repository>, GitError> {
    if repositories.is_empty() {
        return Err(GitError::Locked);
    }
    repositories.get_mut(id).ok_or(GitError::NotFound)
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
impl GitStores {
    /// Keeps the repositories under `directory` and signs commits as
    /// `pasejo on <device_name>`.
    #[uniffi::constructor]
    #[must_use]
    pub fn new(directory: String, device_name: String) -> Arc<Self> {
        Arc::new(Self {
            directory: PathBuf::from(directory),
            author: format!("pasejo on {device_name}"),
            repositories: Mutex::new(BTreeMap::new()),
        })
    }

    /// Fetches `remote` into store `id`'s repository and returns the store
    /// file at the branch's head, with a commit that an earlier save, also
    /// one of another process, could not push. When the host cannot be
    /// reached, the last fetched head is returned and `offline` says so.
    ///
    /// # Errors
    ///
    /// `RemoteInvalid`, `KeyInvalid`, `AuthenticationFailed`,
    /// `HostKeyMismatch`, `BranchMissing`, `FileMissing` and
    /// `RepositoryFailed`; `Unreachable` when the host cannot be reached and
    /// nothing was fetched before.
    pub fn open(&self, id: String, remote: GitRemote, keys: SshKeys) -> Result<GitHead, GitError> {
        let credentials = Credentials::new(&keys.seed, &keys.host_key, keys.post_quantum_only)?;
        let mut opened: Box<dyn Repository> = Box::new(GitRepository::open(
            &self.directory_of(&id),
            &remote.url,
            &remote.branch,
            &remote.path,
            credentials,
            self.author.clone(),
        )?);
        let mut repositories = self.lock_repositories();
        let head = sync::open(opened.as_mut())?;
        repositories.insert(id, opened);
        Ok(head)
    }

    /// Fetches store `id`'s branch and returns the store file at its head,
    /// for `FileStores.refresh`.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and with the errors of
    /// [`Self::open`], `Unreachable` included.
    pub fn pull(&self, id: String) -> Result<Vec<u8>, GitError> {
        let mut repositories = self.lock_repositories();
        sync::pull(repository(&mut repositories, &id)?.as_mut())
    }

    /// Saves store `id`: fetches, asks `merge` for the bytes to commit on
    /// top of the head, commits and pushes. A push the remote rejects
    /// because another device pushed first is fetched, merged and retried
    /// three times. `merge` hears through [`StoreMerge::committed`] that
    /// the save is written only once the remote accepted it, so a HOTP code
    /// whose counter the save advances is released no earlier. Without a
    /// network the commit stays as `Pending`; a later save, also one of a
    /// background job without the device's key, pushes it.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, with `PushRejected` when
    /// the remote kept moving, `Merge` when `merge` failed, and the errors
    /// of [`Self::open`] other than `Unreachable`.
    pub fn save(&self, id: String, merge: Arc<dyn StoreMerge>) -> Result<SyncOutcome, GitError> {
        let mut repositories = self.lock_repositories();
        sync::save(repository(&mut repositories, &id)?.as_mut(), merge.as_ref())
    }

    /// Whether store `id` holds a commit that no push delivered yet.
    ///
    /// # Errors
    ///
    /// Fails while locked and for an unknown store.
    pub fn pending(&self, id: String) -> Result<bool, GitError> {
        let mut repositories = self.lock_repositories();
        Ok(repository(&mut repositories, &id)?.unpushed()?.is_some())
    }

    /// Forgets store `id` and its SSH key. Its repository directory, with a
    /// commit that waits for a push, stays for the next [`Self::open`].
    pub fn close(&self, id: String) {
        self.lock_repositories().remove(&id);
    }

    /// Forgets every store and the SSH keys.
    pub fn lock(&self) {
        self.lock_repositories().clear();
    }

    /// Closes store `id` and deletes its repository directory, with a
    /// commit that was never pushed.
    ///
    /// # Errors
    ///
    /// `RepositoryFailed` when the directory exists and cannot be deleted.
    pub fn remove(&self, id: String) -> Result<(), GitError> {
        let directory = self.directory_of(&id);
        self.close(id);
        match std::fs::remove_dir_all(directory) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(GitError::RepositoryFailed),
        }
    }
}

/// The OpenSSH public key of the Ed25519 `seed`, with `comment`, for the
/// person to add as a deploy key with write access to one repository.
///
/// # Errors
///
/// `KeyInvalid` when `seed` is not 32 bytes.
#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
pub fn ssh_public_key(seed: Vec<u8>, comment: String) -> Result<String, GitError> {
    ssh::public_key(&seed, &comment)
}

/// The host key the host of `url` presents, in OpenSSH form, for the
/// person to compare with the host's published key and the app to pin.
/// Nothing is authenticated or sent.
///
/// # Errors
///
/// `RemoteInvalid` for a URL of another form, and `Unreachable` when the
/// host cannot be reached.
#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
pub fn ssh_host_key(url: String) -> Result<String, GitError> {
    ssh::host_key(&Location::parse(&url)?)
}
