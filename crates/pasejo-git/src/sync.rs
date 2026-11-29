// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Pulling, saving and pushing a store file kept in a git repository, over
//! any [`Repository`].
//!
//! The crate moves bytes only. Which bytes a save commits is the app's
//! [`StoreMerge`]: it encrypts the edits, or merges them with the file at
//! the newly fetched head, and learns through [`StoreMerge::committed`]
//! when the remote holds them. That call comes only after a push the remote
//! accepted.

use crate::error::GitError;

/// How often a save fetches, merges and pushes again after the remote
/// rejected its push because another device pushed first.
pub const PUSH_RETRIES: usize = 3;

/// What the app's store answers when asked for the bytes to commit.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum MergeOutcome {
    /// Commit these bytes as the store file.
    Write { bytes: Vec<u8> },
    /// The store holds no edits.
    Unchanged,
    /// The file moved on and merging needs the device's key.
    NeedsIdentity,
    /// The file and the device changed entries differently.
    Conflicts,
    /// The store lists a recipient the device cannot encrypt to.
    Unwritable,
}

/// The app's store file, which decides the bytes a save commits. The app
/// implements it over pasejo-mobile's `FileStores`: `pending`, `save` and
/// `committed` of one store.
#[uniffi::export(with_foreign)]
pub trait StoreMerge: Send + Sync {
    /// The bytes of the store's last save that are not reported as written.
    ///
    /// # Errors
    ///
    /// Whatever the app's store refuses with.
    fn pending(&self) -> Result<Option<Vec<u8>>, GitError>;

    /// The bytes to commit on top of `current`, the store file at the
    /// fetched head.
    ///
    /// # Errors
    ///
    /// Whatever the app's store refuses with.
    fn merge(&self, current: Vec<u8>) -> Result<MergeOutcome, GitError>;

    /// The remote now holds `bytes`, the last bytes [`Self::merge`] or
    /// [`Self::pending`] returned.
    ///
    /// # Errors
    ///
    /// Whatever the app's store refuses with.
    fn committed(&self, bytes: Vec<u8>) -> Result<(), GitError>;
}

/// What a save of a git-backed store did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncOutcome {
    /// There was nothing to save.
    Unchanged,
    /// The remote accepted the save, and the store heard of it through
    /// [`StoreMerge::committed`].
    Pushed,
    /// The save is committed on the device but the host could not be
    /// reached; the next save pushes it.
    Pending,
    /// The remote moved on and merging needs the device's key; save again
    /// once the store has it.
    NeedsIdentity,
    /// The remote and the device changed entries differently. Nothing is
    /// committed or pushed.
    Conflicts,
    /// The store lists a recipient the device cannot encrypt to. Nothing is
    /// committed.
    Unwritable,
}

/// A commit of this device that the remote does not hold yet.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Unpushed {
    /// The store file at the commit's parent, which the save started from.
    pub parent: Vec<u8>,
    /// The store file the commit holds.
    pub bytes: Vec<u8>,
    /// Whether the commit's parent is still the fetched head, so a push can
    /// fast-forward.
    pub on_head: bool,
}

/// What the remote answered to a push.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Push {
    Accepted,
    /// The remote's branch moved on; fetch, merge and push again.
    Rejected,
}

/// A local repository tracking one branch of a remote, holding the store
/// file at one path. A host that cannot be reached is
/// [`GitError::Unreachable`].
pub trait Repository: Send {
    /// Fetches the remote branch as the fetched head.
    fn fetch(&mut self) -> Result<(), GitError>;
    /// The store file at the fetched head: `BranchMissing` when nothing was
    /// fetched, `FileMissing` when the head holds no such file.
    fn fetched(&self) -> Result<Vec<u8>, GitError>;
    /// The commit [`Self::commit`] made that no push delivered yet.
    fn unpushed(&self) -> Result<Option<Unpushed>, GitError>;
    /// Commits `bytes` as the store file on top of the fetched head,
    /// replacing an earlier unpushed commit.
    fn commit(&mut self, bytes: &[u8]) -> Result<(), GitError>;
    /// Pushes the unpushed commit. Accepted, it becomes the fetched head.
    fn push(&mut self) -> Result<Push, GitError>;
}

/// The store file of a repository as the app opens it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GitHead {
    /// The store file at the fetched head.
    pub bytes: Vec<u8>,
    /// A commit an earlier save could not push. The app opens the store
    /// with its parent as the base and its bytes as a pending save
    /// (`FileStores.restore`), which the next save pushes.
    pub unpushed: Option<Unpushed>,
    /// The host could not be reached, so this is the last fetched head.
    pub offline: bool,
}

/// Fetches; `false` when the host cannot be reached.
fn fetch(repository: &mut dyn Repository) -> Result<bool, GitError> {
    match repository.fetch() {
        Ok(()) => Ok(true),
        Err(GitError::Unreachable) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The head to open: fetched now, or fetched earlier when the host cannot
/// be reached.
pub fn open(repository: &mut dyn Repository) -> Result<GitHead, GitError> {
    let offline = !fetch(repository)?;
    let bytes = match repository.fetched() {
        Ok(bytes) => bytes,
        // Without an earlier fetch there is nothing to read offline.
        Err(GitError::BranchMissing) if offline => return Err(GitError::Unreachable),
        Err(error) => return Err(error),
    };
    Ok(GitHead {
        bytes,
        unpushed: repository.unpushed()?,
        offline,
    })
}

/// Fetches and returns the store file at the new head.
pub fn pull(repository: &mut dyn Repository) -> Result<Vec<u8>, GitError> {
    repository.fetch()?;
    repository.fetched()
}

/// The unpushed commit's bytes when it still holds the save the store
/// waits for and can fast-forward the remote.
fn ready(merge: &dyn StoreMerge, repository: &dyn Repository) -> Result<Option<Vec<u8>>, GitError> {
    let Some(unpushed) = repository.unpushed()? else {
        return Ok(None);
    };
    let pending = merge.pending()?;
    Ok((unpushed.on_head && pending.as_ref() == Some(&unpushed.bytes)).then_some(unpushed.bytes))
}

/// Saves the store's edits as a commit and pushes it. A rejected push is
/// fetched, merged and retried [`PUSH_RETRIES`] times. `merge` hears that
/// the save is written only after the remote accepted it; without a network
/// the commit stays and the next save pushes it.
pub fn save(
    repository: &mut dyn Repository,
    merge: &dyn StoreMerge,
) -> Result<SyncOutcome, GitError> {
    let mut online = fetch(repository)?;
    for _ in 0..=PUSH_RETRIES {
        let bytes = if let Some(bytes) = ready(merge, repository)? {
            bytes
        } else {
            match merge.merge(repository.fetched()?)? {
                MergeOutcome::Write { bytes } => {
                    repository.commit(&bytes)?;
                    bytes
                }
                MergeOutcome::Unchanged => return Ok(SyncOutcome::Unchanged),
                MergeOutcome::NeedsIdentity => return Ok(SyncOutcome::NeedsIdentity),
                MergeOutcome::Conflicts => return Ok(SyncOutcome::Conflicts),
                MergeOutcome::Unwritable => return Ok(SyncOutcome::Unwritable),
            }
        };
        if !online {
            return Ok(SyncOutcome::Pending);
        }
        match repository.push() {
            Ok(Push::Accepted) => {
                merge.committed(bytes)?;
                return Ok(SyncOutcome::Pushed);
            }
            Ok(Push::Rejected) => online = fetch(repository)?,
            Err(GitError::Unreachable) => return Ok(SyncOutcome::Pending),
            Err(error) => return Err(error),
        }
    }
    Err(GitError::PushRejected)
}

#[cfg(test)]
#[path = "../tests/common/merge.rs"]
mod merge;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::merge::{KeyValueMerge, encode};
    use super::*;

    /// A remote branch as a list of store files, newest last, and a local
    /// clone of it. Each version stands for one commit.
    #[derive(Default)]
    struct Remote {
        versions: Vec<Vec<u8>>,
        /// Files other devices push just before each of this device's
        /// pushes, which the remote then rejects.
        racing: Vec<Vec<u8>>,
        offline: bool,
        pushes: usize,
    }

    #[derive(Default)]
    struct Local {
        remote: Remote,
        /// The fetched head: an index into the remote's versions.
        head: Option<usize>,
        /// The unpushed commit: its parent's index and its file.
        commit: Option<(usize, Vec<u8>)>,
        fetches: usize,
        missing_file: bool,
    }

    impl Repository for Local {
        fn fetch(&mut self) -> Result<(), GitError> {
            if self.remote.offline {
                return Err(GitError::Unreachable);
            }
            self.fetches += 1;
            if self.remote.versions.is_empty() {
                return Err(GitError::BranchMissing);
            }
            self.head = Some(self.remote.versions.len() - 1);
            Ok(())
        }

        fn fetched(&self) -> Result<Vec<u8>, GitError> {
            let head = self.head.ok_or(GitError::BranchMissing)?;
            if self.missing_file {
                return Err(GitError::FileMissing);
            }
            Ok(self.remote.versions[head].clone())
        }

        fn unpushed(&self) -> Result<Option<Unpushed>, GitError> {
            Ok(self.commit.as_ref().map(|(parent, bytes)| Unpushed {
                parent: self.remote.versions[*parent].clone(),
                bytes: bytes.clone(),
                on_head: Some(*parent) == self.head,
            }))
        }

        fn commit(&mut self, bytes: &[u8]) -> Result<(), GitError> {
            self.commit = Some((self.head.unwrap(), bytes.to_vec()));
            Ok(())
        }

        fn push(&mut self) -> Result<Push, GitError> {
            if self.remote.offline {
                return Err(GitError::Unreachable);
            }
            self.remote.pushes += 1;
            if !self.remote.racing.is_empty() {
                let theirs = self.remote.racing.remove(0);
                self.remote.versions.push(theirs);
            }
            let (parent, bytes) = self.commit.clone().unwrap();
            if parent + 1 != self.remote.versions.len() {
                return Ok(Push::Rejected);
            }
            self.remote.versions.push(bytes);
            self.head = Some(self.remote.versions.len() - 1);
            self.commit = None;
            Ok(Push::Accepted)
        }
    }

    fn file(entries: &[(&str, &str)]) -> Vec<u8> {
        encode(
            &entries
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect(),
        )
    }

    fn clone_of(versions: Vec<Vec<u8>>) -> Local {
        Local {
            remote: Remote {
                versions,
                ..Remote::default()
            },
            ..Local::default()
        }
    }

    /// Opens the store the way the app does: restoring an unpushed commit,
    /// else reading the head.
    fn opened(repository: &mut Local) -> (KeyValueMerge, GitHead) {
        let head = open(repository).unwrap();
        let merge = head.unpushed.as_ref().map_or_else(
            || KeyValueMerge::open(&head.bytes),
            |unpushed| KeyValueMerge::restore(&unpushed.parent, &unpushed.bytes),
        );
        (merge, head)
    }

    fn head_entry(repository: &Local, key: &str) -> Option<String> {
        merge::decode(repository.remote.versions.last().unwrap())
            .get(key)
            .cloned()
    }

    #[test]
    fn a_pull_of_an_unchanged_head_saves_nothing() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        assert_eq!(pull(&mut repository).unwrap(), file(&[("mail", "x")]));
        assert_eq!(repository.fetches, 2);
        assert_eq!(
            save(&mut repository, &merge).unwrap(),
            SyncOutcome::Unchanged
        );
        assert_eq!(repository.remote.pushes, 0);
    }

    #[test]
    fn a_pull_returns_a_moved_head() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        opened(&mut repository);
        repository
            .remote
            .versions
            .push(file(&[("mail", "x"), ("bank", "y")]));
        assert_eq!(
            pull(&mut repository).unwrap(),
            file(&[("mail", "x"), ("bank", "y")])
        );
    }

    #[test]
    fn a_save_commits_and_pushes_before_it_counts_as_written() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("mail", "new");
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
        assert_eq!(repository.remote.versions.len(), 2);
        assert_eq!(head_entry(&repository, "mail").as_deref(), Some("new"));
        assert_eq!(merge.committed_count(), 1);
        assert!(!merge.edited());
        assert_eq!(repository.unpushed().unwrap(), None);
    }

    #[test]
    fn a_rejected_push_is_merged_with_the_new_head_and_retried() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        repository
            .remote
            .racing
            .push(file(&[("mail", "x"), ("bank", "laptop")]));
        merge.set("shop", "phone");
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
        assert_eq!(repository.remote.pushes, 2);
        assert_eq!(
            repository.remote.versions.last().unwrap(),
            &file(&[("bank", "laptop"), ("mail", "x"), ("shop", "phone")])
        );
        assert_eq!(merge.committed_count(), 1);
    }

    #[test]
    fn a_rejected_push_without_the_key_asks_for_it() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set_identity(false);
        repository
            .remote
            .racing
            .push(file(&[("mail", "x"), ("bank", "y")]));
        merge.set("shop", "phone");
        assert_eq!(
            save(&mut repository, &merge).unwrap(),
            SyncOutcome::NeedsIdentity
        );
        assert_eq!(repository.remote.versions.len(), 2);
        merge.set_identity(true);
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
    }

    #[test]
    fn conflicts_push_nothing() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        repository.remote.versions.push(file(&[("mail", "laptop")]));
        merge.set("mail", "phone");
        assert_eq!(
            save(&mut repository, &merge).unwrap(),
            SyncOutcome::Conflicts
        );
        assert_eq!(repository.remote.pushes, 0);
        assert_eq!(repository.commit, None);
        assert_eq!(repository.remote.versions.len(), 2);
        assert!(merge.edited());
        assert_eq!(merge.committed_count(), 0);
    }

    #[test]
    fn an_unwritable_store_commits_nothing() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set_unwritable(true);
        merge.set("mail", "y");
        assert_eq!(
            save(&mut repository, &merge).unwrap(),
            SyncOutcome::Unwritable
        );
        assert_eq!(repository.commit, None);
    }

    #[test]
    fn an_offline_save_stays_pending_and_the_next_save_pushes_it() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("mail", "new");
        repository.remote.offline = true;
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pending);
        let (_, committed) = repository.commit.clone().unwrap();
        assert_eq!(merge.pending().unwrap(), Some(committed.clone()));
        assert_eq!(merge.committed_count(), 0);
        repository.remote.offline = false;
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
        assert_eq!(repository.remote.pushes, 1);
        assert_eq!(repository.remote.versions.last(), Some(&committed));
        assert_eq!(merge.committed_count(), 1);
    }

    #[test]
    fn a_push_that_loses_the_network_stays_pending() {
        struct Flaky<'a>(&'a mut Local);
        impl Repository for Flaky<'_> {
            fn fetch(&mut self) -> Result<(), GitError> {
                self.0.fetch()
            }
            fn fetched(&self) -> Result<Vec<u8>, GitError> {
                self.0.fetched()
            }
            fn unpushed(&self) -> Result<Option<Unpushed>, GitError> {
                self.0.unpushed()
            }
            fn commit(&mut self, bytes: &[u8]) -> Result<(), GitError> {
                self.0.commit(bytes)
            }
            fn push(&mut self) -> Result<Push, GitError> {
                Err(GitError::Unreachable)
            }
        }
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("mail", "new");
        assert_eq!(
            save(&mut Flaky(&mut repository), &merge).unwrap(),
            SyncOutcome::Pending
        );
        assert!(merge.pending().unwrap().is_some());
        assert_eq!(merge.committed_count(), 0);
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
    }

    #[test]
    fn an_unpushed_commit_is_restored_by_the_next_open_and_pushed() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("mail", "new");
        repository.remote.offline = true;
        save(&mut repository, &merge).unwrap();
        drop(merge);

        // Another process opens the clone, still offline.
        let (merge, head) = opened(&mut repository);
        assert!(head.offline);
        assert_eq!(merge.get("mail").as_deref(), Some("new"));
        repository.remote.offline = false;
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
        assert_eq!(repository.remote.pushes, 1);
        assert_eq!(head_entry(&repository, "mail").as_deref(), Some("new"));
    }

    #[test]
    fn a_restored_commit_is_merged_when_the_remote_moved() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("shop", "phone");
        repository.remote.offline = true;
        save(&mut repository, &merge).unwrap();
        repository.remote.offline = false;
        repository
            .remote
            .versions
            .push(file(&[("mail", "x"), ("bank", "laptop")]));

        let (merge, head) = opened(&mut repository);
        assert!(!head.unpushed.as_ref().unwrap().on_head);
        assert_eq!(save(&mut repository, &merge).unwrap(), SyncOutcome::Pushed);
        assert_eq!(
            repository.remote.versions.last().unwrap(),
            &file(&[("bank", "laptop"), ("mail", "x"), ("shop", "phone")])
        );
    }

    #[test]
    fn a_file_missing_at_the_head_is_named() {
        let mut repository = clone_of(vec![file(&[])]);
        repository.missing_file = true;
        assert_eq!(open(&mut repository), Err(GitError::FileMissing));
        let mut empty = clone_of(Vec::new());
        assert_eq!(open(&mut empty), Err(GitError::BranchMissing));
    }

    #[test]
    fn an_unreachable_host_without_an_earlier_fetch_is_unreachable() {
        let mut repository = clone_of(vec![file(&[])]);
        repository.remote.offline = true;
        assert_eq!(open(&mut repository), Err(GitError::Unreachable));
    }

    #[test]
    fn a_remote_that_keeps_moving_is_given_up_after_the_retries() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        for index in 0..=PUSH_RETRIES {
            repository
                .remote
                .racing
                .push(file(&[("mail", "x"), (&format!("laptop-{index}"), "y")]));
        }
        merge.set("shop", "phone");
        assert_eq!(save(&mut repository, &merge), Err(GitError::PushRejected));
        assert_eq!(repository.remote.pushes, PUSH_RETRIES + 1);
        assert!(merge.edited());
        assert_eq!(merge.committed_count(), 0);
    }

    #[test]
    fn a_failing_merge_is_passed_on() {
        let mut repository = clone_of(vec![file(&[("mail", "x")])]);
        let (merge, _) = opened(&mut repository);
        merge.set("mail", "y");
        merge.set_failing(true);
        assert_eq!(save(&mut repository, &merge), Err(GitError::Merge));
        assert_eq!(repository.commit, None);
    }
}
