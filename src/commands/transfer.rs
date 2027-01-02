// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Copying and moving one entry from one store to another, for
//! `secret copy|move --to-store` and `otp copy|move --to-store`.
//!
//! Both stores stay locked from their pull hooks until both are written.
//! The locks are taken in the order of their lock file paths, so two
//! transfers between the same stores in opposite directions cannot each
//! hold one lock and wait for the other. The target is written first; a
//! move removes the entry from the source only once the target holds it,
//! so a failure leaves the entry in both stores, never in neither.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pasejo_protocol::Id;
use pasejo_protocol::policy::Action;
use zeroize::Zeroizing;

use crate::cli::{i18n, prompts};
use crate::commands::store_op::{
    OpenStore, Prompts, acquire_store_lock, open_locked, persist, push, require_store,
    store_lock_path,
};
use crate::models::configuration::{Configuration, StoreRegistration};
use crate::models::password_store::{OneTimePassword, PasswordStore};
use crate::remote::errors::Localize;
use crate::remote::funnel::{Fetch, Opened};

/// The kinds of entries a transfer carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Secret,
    OneTimePassword,
}

/// Whether the source keeps the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Copy,
    Move,
}

/// One transfer as the command line asked for it.
pub struct Request<'a> {
    pub entry: Entry,
    pub mode: Mode,
    pub source_path: &'a str,
    pub target_path: &'a str,
    pub force: bool,
    pub offline: bool,
}

/// The source and target registrations of a transfer between two stores,
/// or `None` when `target_store` is absent or names the source store
/// itself, which the in-store commands handle.
///
/// # Errors
///
/// Fails when either store cannot be selected.
pub fn stores<'a>(
    configuration: &'a Configuration,
    source_store: Option<&String>,
    target_store: Option<&String>,
) -> Result<Option<(&'a StoreRegistration, &'a StoreRegistration)>> {
    let Some(target_store) = target_store else {
        return Ok(None);
    };
    let source = require_store(configuration, source_store)?;
    let target = require_store(configuration, Some(target_store))?;
    if source.name == target.name {
        return Ok(None);
    }
    Ok(Some((source, target)))
}

/// Runs `request` when `target_store` names another store than the
/// selected one, and returns whether it did.
///
/// # Errors
///
/// Fails like [`stores`] and [`run`].
pub fn across(
    configuration: &Configuration,
    source_store: Option<&String>,
    target_store: Option<&String>,
    request: &Request<'_>,
) -> Result<bool> {
    let Some((source, target)) = stores(configuration, source_store, target_store)? else {
        return Ok(false);
    };
    run(configuration, source, target, request)?;
    Ok(true)
}

/// A value taken out of the source store.
enum Value {
    Secret(Zeroizing<String>),
    OneTimePassword(OneTimePassword),
}

impl Entry {
    fn fetch(self, name: &str) -> Fetch {
        match self {
            Self::Secret => Fetch::secrets([name]),
            Self::OneTimePassword => Fetch::otp([name]),
        }
    }

    fn contains(self, store: &PasswordStore, name: &str) -> bool {
        match self {
            Self::Secret => store.secrets.contains_key(name),
            Self::OneTimePassword => store.otp.contains_key(name),
        }
    }

    fn take(self, store: &PasswordStore, name: &str) -> Result<Value> {
        match self {
            Self::Secret => store
                .secrets
                .get(name)
                .map(|secret| Value::Secret(Zeroizing::new(secret.clone())))
                .ok_or_else(|| anyhow::anyhow!(i18n::error_no_secret_found(name))),
            Self::OneTimePassword => store
                .otp
                .get(name)
                .map(|otp| Value::OneTimePassword(otp.clone()))
                .ok_or_else(|| anyhow::anyhow!(i18n::error_no_one_time_password_found(name))),
        }
    }

    fn remove(self, store: &mut PasswordStore, name: &str) {
        match self {
            Self::Secret => drop(store.secrets.remove(name).map(Zeroizing::new)),
            Self::OneTimePassword => drop(store.otp.remove(name)),
        }
    }

    fn overwrite_prompt(self) -> String {
        match self {
            Self::Secret => i18n::prompt_overwrite_secret(),
            Self::OneTimePassword => i18n::prompt_overwrite_one_time_password(),
        }
    }

    fn already_exists(self, name: &str) -> String {
        match self {
            Self::Secret => i18n::error_secret_already_exists(name),
            Self::OneTimePassword => i18n::error_one_time_password_already_exists(name),
        }
    }
}

impl Value {
    fn put(self, store: &mut PasswordStore, name: &str) {
        match self {
            Self::Secret(secret) => {
                drop(
                    store
                        .secrets
                        .insert(name.to_owned(), secret.to_string())
                        .map(Zeroizing::new),
                );
            }
            Self::OneTimePassword(otp) => {
                store.otp.insert(name.to_owned(), otp);
            }
        }
    }
}

/// Copies or moves one entry from `source` to `target`, two different
/// registrations.
///
/// # Errors
///
/// Fails when the stores share a file, when either store cannot be opened
/// or written, when the source lacks the entry, and when the target holds
/// one under the name and the person declines to overwrite it. A move
/// whose target was written but whose source could not be fails with
/// `error-transfer-source-kept` above the cause.
pub fn run(
    configuration: &Configuration,
    source: &StoreRegistration,
    target: &StoreRegistration,
    request: &Request<'_>,
) -> Result<()> {
    let (source_lock, target_lock) = lock_both(source, target)?;
    // Leaving a remote store's organization is an export; a file store's
    // recipients or another organization are outside its control.
    let action =
        (source.remote.is_some() && !same_organization(source, target)).then_some(Action::Export);
    let mut from = open_locked(
        configuration,
        source,
        source_lock,
        request.offline,
        false,
        &request.entry.fetch(request.source_path),
        action,
        Prompts::Terminal,
    )?;
    let mut to = open_locked(
        configuration,
        target,
        target_lock,
        request.offline,
        false,
        &request.entry.fetch(request.target_path),
        None,
        Prompts::Terminal,
    )?;
    let value = request.entry.take(&from.store, request.source_path)?;
    if request.entry.contains(&to.store, request.target_path)
        && !request.force
        && !prompts::get_confirmation_from_user(&request.entry.overwrite_prompt())?
    {
        anyhow::bail!(request.entry.already_exists(request.target_path));
    }
    announce_readers(&from, &to)?;
    value.put(&mut to.store, request.target_path);
    persist(target, &mut to.remote, &to.store)?;
    if request.mode == Mode::Move {
        request.entry.remove(&mut from.store, request.source_path);
        persist(source, &mut from.remote, &from.store).with_context(|| {
            i18n::error_transfer_source_kept(
                request.target_path,
                &target.name,
                request.source_path,
                &source.name,
            )
        })?;
    }
    report(request, &source.name, &target.name);
    let OpenStore {
        lock: source_lock,
        hooks: source_hooks,
        ..
    } = from;
    let OpenStore {
        lock: target_lock,
        hooks: target_hooks,
        ..
    } = to;
    drop(target_lock);
    drop(source_lock);
    let pushed_target = push(target_hooks.as_ref());
    let pushed_source = if request.mode == Mode::Move {
        push(source_hooks.as_ref())
    } else {
        Ok(())
    };
    pushed_target.and(pushed_source)
}

fn report(request: &Request<'_>, source: &str, target: &str) {
    let log = match (request.entry, request.mode) {
        (Entry::Secret, Mode::Copy) => i18n::transfer_secret_copied,
        (Entry::Secret, Mode::Move) => i18n::transfer_secret_moved,
        (Entry::OneTimePassword, Mode::Copy) => i18n::transfer_one_time_password_copied,
        (Entry::OneTimePassword, Mode::Move) => i18n::transfer_one_time_password_moved,
    };
    log(request.source_path, source, request.target_path, target);
}

/// Takes the locks of both stores in the order of their lock file paths
/// and returns them as (source, target).
fn lock_both(
    source: &StoreRegistration,
    target: &StoreRegistration,
) -> Result<(fs::File, fs::File)> {
    let source_lock = canonical(&store_lock_path(source.path()));
    let target_lock = canonical(&store_lock_path(target.path()));
    if source_lock == target_lock {
        anyhow::bail!(i18n::error_transfer_same_store_file(
            &source.name,
            &target.name,
            &source.path().display().to_string(),
        ));
    }
    if source_lock < target_lock {
        let first = acquire_store_lock(source.path())?;
        let second = acquire_store_lock(target.path())?;
        Ok((first, second))
    } else {
        let first = acquire_store_lock(target.path())?;
        let second = acquire_store_lock(source.path())?;
        Ok((second, first))
    }
}

/// `path` with its directory resolved, so two registrations naming one
/// file through different paths compare equal. The lock file itself may
/// not exist yet.
fn canonical(path: &Path) -> PathBuf {
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            fs::canonicalize(parent).map_or_else(|_| path.to_path_buf(), |parent| parent.join(name))
        }
        _ => path.to_path_buf(),
    }
}

fn same_organization(source: &StoreRegistration, target: &StoreRegistration) -> bool {
    match (&source.remote, &target.remote) {
        (Some(source), Some(target)) => source.server == target.server && source.org == target.org,
        _ => false,
    }
}

/// Who can read a store's values: the recipients of a store file, or the
/// people with a grant on a remote store.
#[derive(Debug, PartialEq, Eq)]
enum Readers {
    File(BTreeSet<String>),
    Remote {
        server: String,
        org: Id,
        users: BTreeSet<Id>,
    },
}

impl Readers {
    fn differ(&self, other: &Self) -> bool {
        self != other
    }
}

fn readers(opened: &OpenStore<'_>) -> Readers {
    opened.remote.as_deref().map_or_else(
        || {
            Readers::File(
                opened
                    .store
                    .recipients
                    .iter()
                    .map(|recipient| recipient.public_key.clone())
                    .collect(),
            )
        },
        |remote| Readers::Remote {
            server: remote.remote.server.url.clone(),
            org: remote.backend.log().state().org,
            users: remote_users(remote),
        },
    )
}

fn remote_users(opened: &Opened) -> BTreeSet<Id> {
    opened
        .backend
        .log()
        .state()
        .store_users(opened.store, opened.remote.client.now())
}

/// The target's readers as the person reads them: a recipient's name and
/// public key, or a member's email address (`machine:NAME` for machines).
fn reader_labels(opened: &OpenStore<'_>) -> Result<Vec<String>> {
    let Some(remote) = opened.remote.as_deref() else {
        return Ok(opened
            .store
            .recipients
            .iter()
            .map(|recipient| {
                if recipient.name.is_empty() {
                    recipient.public_key.clone()
                } else {
                    format!("{} ({})", recipient.name, recipient.public_key)
                }
            })
            .collect());
    };
    let summaries = remote
        .remote
        .client
        .users(remote.backend.log().state().org)
        .localized()?;
    Ok(remote_users(remote)
        .into_iter()
        .map(|user| {
            summaries
                .iter()
                .find(|summary| summary.id == user)
                .map_or_else(|| user.to_string(), crate::commands::org::user_display)
        })
        .collect())
}

/// Logs the target's readers when they are not the source's, before
/// anything is written, so the person sees who gains access to the value.
fn announce_readers(from: &OpenStore<'_>, to: &OpenStore<'_>) -> Result<()> {
    if readers(from).differ(&readers(to)) {
        i18n::transfer_target_readers(
            &to.registration.name,
            &from.registration.name,
            &reader_labels(to)?.join(", "),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use assert_fs::TempDir;
    use assert_fs::prelude::*;

    use super::*;
    use crate::commands::store_op::try_acquire_store_lock;

    fn registration(name: &str, path: PathBuf) -> StoreRegistration {
        StoreRegistration {
            path,
            name: name.to_owned(),
            ..StoreRegistration::default()
        }
    }

    /// Holding `first`'s lock, a transfer from `source` to `target` must
    /// wait for `first` before it takes `second`, which stays free.
    fn assert_waits_for(
        first: &StoreRegistration,
        second: &StoreRegistration,
        source: StoreRegistration,
        target: StoreRegistration,
    ) {
        let held = acquire_store_lock(first.path()).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let locks = lock_both(&source, &target).unwrap();
            done_tx.send(()).unwrap();
            drop(locks);
        });
        std::thread::sleep(Duration::from_millis(100));
        let free = try_acquire_store_lock(second.path(), Duration::from_millis(50));
        assert!(free.is_ok(), "the transfer took the second lock first");
        drop(free);
        assert!(done_rx.try_recv().is_err());
        drop(held);
        done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn locks_are_taken_in_lock_path_order_whatever_the_direction() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let a = registration("a", temp.child("a").path().to_path_buf());
        let b = registration("b", temp.child("b").path().to_path_buf());
        assert_waits_for(&a, &b, a.clone(), b.clone());
        assert_waits_for(&a, &b, b.clone(), a.clone());
    }

    #[test]
    fn lock_both_returns_the_locks_as_source_then_target() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let a = registration("a", temp.child("a").path().to_path_buf());
        let b = registration("b", temp.child("b").path().to_path_buf());
        let (source, target) = lock_both(&b, &a).unwrap();
        drop(target);
        // The source's lock (b) is still held, the target's (a) is free.
        assert!(try_acquire_store_lock(a.path(), Duration::from_millis(50)).is_ok());
        assert!(try_acquire_store_lock(b.path(), Duration::from_millis(50)).is_err());
        drop(source);
    }

    #[test]
    fn two_registrations_of_one_file_are_refused() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        temp.child("dir").create_dir_all().unwrap();
        let a = registration("a", temp.child("dir/store").path().to_path_buf());
        let b = registration("b", temp.child("dir/../dir/store").path().to_path_buf());
        let message = lock_both(&a, &b).unwrap_err().to_string();
        assert!(message.contains("same file"), "{message}");
    }

    #[test]
    fn readers_of_store_files_differ_by_public_key_only() {
        let file =
            |keys: &[&str]| Readers::File(keys.iter().map(|key| (*key).to_owned()).collect());
        assert!(!file(&["age1a", "age1b"]).differ(&file(&["age1b", "age1a"])));
        assert!(file(&["age1a"]).differ(&file(&["age1a", "age1b"])));
    }

    #[test]
    fn readers_of_a_store_file_and_a_remote_store_always_differ() {
        let remote = Readers::Remote {
            server: "https://pasejo.example".into(),
            org: Id::random(),
            users: BTreeSet::new(),
        };
        assert!(Readers::File(BTreeSet::new()).differ(&remote));
    }

    #[test]
    fn a_secret_moves_out_of_its_store_and_into_the_other() {
        let mut source = PasswordStore::default();
        source.secrets.insert("a".into(), "value".into());
        let mut target = PasswordStore::default();
        let value = Entry::Secret.take(&source, "a").unwrap();
        value.put(&mut target, "b");
        Entry::Secret.remove(&mut source, "a");
        assert!(source.secrets.is_empty());
        assert_eq!(target.secrets.get("b").map(String::as_str), Some("value"));
    }

    #[test]
    fn a_missing_entry_names_the_path() {
        crate::cli::i18n::init_for_tests();
        let store = PasswordStore::default();
        let error = Entry::OneTimePassword.take(&store, "gone").err().unwrap();
        assert!(error.to_string().contains("gone"));
    }
}
