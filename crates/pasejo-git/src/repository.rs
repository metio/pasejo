// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A [`Repository`] in a bare libgit2 repository on the device, reaching
//! its remote over the SSH transport of [`crate::ssh`].
//!
//! The fetched head is `refs/remotes/origin/<branch>`; an unpushed commit
//! is `refs/heads/<branch>` while it differs from the fetched head. Both
//! survive the app's process, so a commit made offline is pushed by
//! whichever process syncs next.

use std::cell::Cell;
use std::path::Path;
use std::sync::Arc;

use git2::{ErrorClass, ErrorCode, ObjectType, Oid};

use crate::error::GitError;
use crate::location::Location;
use crate::ssh::{self, Context, Credentials};
use crate::sync::{Push, Repository, Unpushed};

/// The configuration key naming the remote, branch and path a repository
/// directory was set up for.
const ORIGIN_KEY: &str = "pasejo.origin";
/// libgit2 refuses an empty email; `.invalid` is reserved and never
/// resolves (RFC 2606), so the address names no one.
const AUTHOR_EMAIL: &str = "pasejo@device.invalid";
const FILE_MODE: i32 = 0o100_644;
const TREE_MODE: i32 = 0o040_000;

pub struct GitRepository {
    repository: git2::Repository,
    location: Location,
    credentials: Credentials,
    url: String,
    tracking: String,
    local: String,
    path: Vec<String>,
    author: String,
}

fn repository_failed(_: git2::Error) -> GitError {
    GitError::RepositoryFailed
}

/// The path's components; `.`, `..` and empty paths are refused.
fn components(path: &str) -> Result<Vec<String>, GitError> {
    let components: Vec<String> = path
        .split('/')
        .filter(|component| !component.is_empty())
        .map(str::to_owned)
        .collect();
    if components.is_empty()
        || components
            .iter()
            .any(|component| component == "." || component == ".." || component == ".git")
    {
        return Err(GitError::RemoteInvalid);
    }
    Ok(components)
}

/// The URL libgit2 sees. Only its `ssh://` prefix selects the transport;
/// the transport connects to the parsed [`Location`].
fn libgit2_url(location: &Location) -> String {
    let host = if location.host.contains(':') {
        format!("[{}]", location.host)
    } else {
        location.host.clone()
    };
    format!(
        "ssh://{}@{host}:{}/{}",
        location.user,
        location.port,
        location.path.trim_start_matches('/')
    )
}

impl GitRepository {
    /// Opens or creates the bare repository in `directory` for `url`,
    /// `branch` and the store file at `path`. A directory set up for
    /// another remote, branch or path drops its fetched head and unpushed
    /// commit first.
    pub fn open(
        directory: &Path,
        url: &str,
        branch: &str,
        path: &str,
        credentials: Credentials,
        author: String,
    ) -> Result<Self, GitError> {
        let location = Location::parse(url)?;
        let branch = branch.trim();
        let local = format!("refs/heads/{branch}");
        if branch.is_empty() || !git2::Reference::is_valid_name(&local) {
            return Err(GitError::RemoteInvalid);
        }
        let path = components(path)?;
        std::fs::create_dir_all(directory).map_err(|_| GitError::RepositoryFailed)?;
        let repository = git2::Repository::open_bare(directory)
            .or_else(|_| git2::Repository::init_bare(directory))
            .map_err(repository_failed)?;
        let origin = format!("{url}\n{branch}\n{}", path.join("/"));
        let mut config = repository.config().map_err(repository_failed)?;
        if config.get_string(ORIGIN_KEY).ok().as_deref() != Some(origin.as_str()) {
            for reference in [format!("refs/remotes/origin/{branch}"), local.clone()] {
                if let Ok(mut found) = repository.find_reference(&reference) {
                    found.delete().map_err(repository_failed)?;
                }
            }
            // Refs of another branch name stay harmless: they are never read.
            config
                .set_str(ORIGIN_KEY, &origin)
                .map_err(repository_failed)?;
        }
        drop(config);
        Ok(Self {
            repository,
            url: libgit2_url(&location),
            location,
            credentials,
            tracking: format!("refs/remotes/origin/{branch}"),
            local,
            path,
            author,
        })
    }

    fn context(&self) -> Arc<Context> {
        Context::new(self.location.clone(), self.credentials.clone())
    }

    fn oid(&self, reference: &str) -> Option<Oid> {
        self.repository
            .find_reference(reference)
            .ok()
            .and_then(|found| found.target())
    }

    fn file_at(&self, commit: &git2::Commit<'_>) -> Result<Vec<u8>, GitError> {
        let tree = commit.tree().map_err(repository_failed)?;
        let entry = tree
            .get_path(Path::new(&self.path.join("/")))
            .map_err(|_| GitError::FileMissing)?;
        let object = entry
            .to_object(&self.repository)
            .map_err(repository_failed)?;
        let blob = object.as_blob().ok_or(GitError::FileMissing)?;
        Ok(blob.content().to_vec())
    }
}

/// The recorded failure of the connection, else a network error for
/// libgit2's network and OS errors, such as a connection that closed
/// mid-transfer.
fn failure(context: &Context, error: &git2::Error) -> GitError {
    if let Some(failure) = context.take_failure() {
        return failure.into();
    }
    match error.class() {
        ErrorClass::Net | ErrorClass::Os | ErrorClass::Ssh => GitError::Unreachable,
        _ => GitError::RepositoryFailed,
    }
}

/// `tree` with the blob `blob` at `components`, written to the repository.
fn replace(
    repository: &git2::Repository,
    tree: Option<&git2::Tree<'_>>,
    components: &[String],
    blob: Oid,
) -> Result<Oid, git2::Error> {
    let mut builder = repository.treebuilder(tree)?;
    let Some((first, rest)) = components.split_first() else {
        return Err(git2::Error::from_str("empty path"));
    };
    if rest.is_empty() {
        builder.insert(first, blob, FILE_MODE)?;
    } else {
        let subtree = tree
            .and_then(|tree| tree.get_name(first))
            .filter(|entry| entry.kind() == Some(ObjectType::Tree))
            .map(|entry| repository.find_tree(entry.id()))
            .transpose()?;
        let written = replace(repository, subtree.as_ref(), rest, blob)?;
        builder.insert(first, written, TREE_MODE)?;
    }
    builder.write()
}

impl Repository for GitRepository {
    fn fetch(&mut self) -> Result<(), GitError> {
        let refspec = format!("+{}:{}", self.local, self.tracking);
        let context = self.context();
        let fetched = ssh::scoped(&context, || -> Result<bool, git2::Error> {
            let mut remote = self.repository.remote_anonymous(&self.url)?;
            let mut options = git2::FetchOptions::new();
            options.download_tags(git2::AutotagOption::None);
            remote.fetch(&[refspec.as_str()], Some(&mut options), None)?;
            let advertised = remote.list()?.iter().any(|head| head.name() == self.local);
            Ok(advertised)
        })?;
        match fetched {
            Ok(true) => Ok(()),
            Ok(false) => {
                if let Ok(mut tracking) = self.repository.find_reference(&self.tracking) {
                    tracking.delete().map_err(repository_failed)?;
                }
                Err(GitError::BranchMissing)
            }
            Err(error) => Err(failure(&context, &error)),
        }
    }

    fn fetched(&self) -> Result<Vec<u8>, GitError> {
        let head = self
            .repository
            .find_reference(&self.tracking)
            .and_then(|reference| reference.peel_to_commit())
            .map_err(|_| GitError::BranchMissing)?;
        self.file_at(&head)
    }

    fn unpushed(&self) -> Result<Option<Unpushed>, GitError> {
        let Some(local) = self.oid(&self.local) else {
            return Ok(None);
        };
        let tracking = self.oid(&self.tracking);
        if let Some(tracking) = tracking {
            // The remote already holds it, through this device or another.
            let delivered = tracking == local
                || self
                    .repository
                    .graph_descendant_of(tracking, local)
                    .map_err(repository_failed)?;
            if delivered {
                return Ok(None);
            }
        }
        let commit = self
            .repository
            .find_commit(local)
            .map_err(repository_failed)?;
        let Ok(parent) = commit.parent(0) else {
            return Ok(None);
        };
        let Ok(parent_bytes) = self.file_at(&parent) else {
            return Ok(None);
        };
        Ok(Some(Unpushed {
            parent: parent_bytes,
            bytes: self.file_at(&commit)?,
            on_head: tracking == Some(parent.id()),
        }))
    }

    fn commit(&mut self, bytes: &[u8]) -> Result<(), GitError> {
        let head = self
            .repository
            .find_reference(&self.tracking)
            .and_then(|reference| reference.peel_to_commit())
            .map_err(|_| GitError::BranchMissing)?;
        let blob = self.repository.blob(bytes).map_err(repository_failed)?;
        let base = head.tree().map_err(repository_failed)?;
        let tree = replace(&self.repository, Some(&base), &self.path, blob)
            .and_then(|tree| self.repository.find_tree(tree))
            .map_err(repository_failed)?;
        let signature =
            git2::Signature::now(&self.author, AUTHOR_EMAIL).map_err(repository_failed)?;
        let message = format!("Update {}", self.path.join("/"));
        let commit = self
            .repository
            .commit(None, &signature, &signature, &message, &tree, &[&head])
            .map_err(repository_failed)?;
        self.repository
            .reference(&self.local, commit, true, "pasejo: save")
            .map_err(repository_failed)?;
        Ok(())
    }

    fn push(&mut self) -> Result<Push, GitError> {
        let local = self.oid(&self.local).ok_or(GitError::RepositoryFailed)?;
        let refspec = format!("{0}:{0}", self.local);
        let context = self.context();
        let refused = Cell::new(false);
        let pushed = ssh::scoped(&context, || -> Result<(), git2::Error> {
            let mut remote = self.repository.remote_anonymous(&self.url)?;
            let mut callbacks = git2::RemoteCallbacks::new();
            callbacks.push_update_reference(|_, status| {
                if status.is_some() {
                    refused.set(true);
                }
                Ok(())
            });
            let mut options = git2::PushOptions::new();
            options.remote_callbacks(callbacks);
            remote.push(&[refspec.as_str()], Some(&mut options))
        })?;
        match pushed {
            Ok(()) if !refused.get() => {
                self.repository
                    .reference(&self.tracking, local, true, "pasejo: pushed")
                    .map_err(repository_failed)?;
                Ok(Push::Accepted)
            }
            Ok(()) => Ok(Push::Rejected),
            Err(error) if error.code() == ErrorCode::NotFastForward => Ok(Push::Rejected),
            Err(error) => Err(failure(&context, &error)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn store_paths_must_name_a_file_in_the_tree() {
        assert_eq!(
            components("/stores//team.age").unwrap(),
            vec!["stores", "team.age"]
        );
        for path in ["", "/", "../x", "a/./b", ".git/config"] {
            assert_eq!(components(path), Err(GitError::RemoteInvalid), "{path}");
        }
    }

    #[test]
    fn libgit2_sees_an_ssh_url_for_both_forms() {
        let scp = Location::parse("git@github.com:metio/stores.git").unwrap();
        assert_eq!(
            libgit2_url(&scp),
            "ssh://git@github.com:22/metio/stores.git"
        );
        let ipv6 = Location::parse("ssh://me@[::1]:2200/srv/x.git").unwrap();
        assert_eq!(libgit2_url(&ipv6), "ssh://me@[::1]:2200/srv/x.git");
    }

    #[test]
    fn nested_paths_replace_only_their_file() {
        let directory = tempfile::tempdir().unwrap();
        let repository = git2::Repository::init_bare(directory.path()).unwrap();
        let first = repository.blob(b"one").unwrap();
        let other = repository.blob(b"other").unwrap();
        let path = vec!["stores".to_owned(), "team.age".to_owned()];
        let tree = replace(&repository, None, &path, first).unwrap();
        let tree = repository.find_tree(tree).unwrap();
        let tree = replace(
            &repository,
            Some(&tree),
            &["stores".to_owned(), "other.age".to_owned()],
            other,
        )
        .unwrap();
        let second = repository.blob(b"two").unwrap();
        let tree = repository.find_tree(tree).unwrap();
        let tree = replace(&repository, Some(&tree), &path, second).unwrap();
        let tree = repository.find_tree(tree).unwrap();
        let read = |path: &str| {
            let entry = tree.get_path(Path::new(path)).unwrap();
            repository.find_blob(entry.id()).unwrap().content().to_vec()
        };
        assert_eq!(read("stores/team.age"), b"two");
        assert_eq!(read("stores/other.age"), b"other");
    }
}
