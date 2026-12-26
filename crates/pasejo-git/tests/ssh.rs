// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Git sync against a real repository over SSH: an in-process russh server
//! running the host's git.

#![allow(clippy::unwrap_used)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use common::merge::{KeyValueMerge, encode};
use common::{GitHost, STORE_PATH, openssh, private_key};
use pasejo_git::{
    GitError, GitHead, GitRemote, GitStores, MergeOutcome, SshKeys, StoreMerge, SyncOutcome,
    ssh_host_key,
};

const CLIENT: u8 = 1;

fn file(entries: &[(&str, &str)]) -> Vec<u8> {
    encode(
        &entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect(),
    )
}

fn remote(host: &GitHost) -> GitRemote {
    GitRemote {
        url: host.url(),
        branch: "main".into(),
        path: STORE_PATH.into(),
    }
}

fn keys(host: &GitHost, seed: u8) -> SshKeys {
    SshKeys {
        seed: vec![seed; 32],
        host_key: host.host_key.clone(),
        post_quantum_only: false,
    }
}

/// A device: its repositories under a directory of its own.
struct Device {
    stores: Arc<GitStores>,
    directory: tempfile::TempDir,
}

fn device(name: &str) -> Device {
    let directory = tempfile::tempdir().unwrap();
    Device {
        stores: GitStores::new(directory.path().display().to_string(), name.into()),
        directory,
    }
}

/// Opens the store the way the app does: restoring an unpushed commit as a
/// pending save, else reading the head.
fn open(device: &Device, host: &GitHost) -> (Arc<KeyValueMerge>, GitHead) {
    let head = device
        .stores
        .open("team".into(), remote(host), keys(host, CLIENT))
        .unwrap();
    let merge = head.unpushed.as_ref().map_or_else(
        || KeyValueMerge::open(&head.bytes),
        |unpushed| KeyValueMerge::restore(&unpushed.parent, &unpushed.bytes),
    );
    (Arc::new(merge), head)
}

#[test]
fn a_clone_reads_the_store_file_at_the_head() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let (merge, head) = open(&phone, &host);
    assert_eq!(head.bytes, file(&[("mail", "x")]));
    assert_eq!(head.unpushed, None);
    assert!(!head.offline);
    assert_eq!(merge.get("mail").as_deref(), Some("x"));
    assert_eq!(phone.stores.pull("team".into()).unwrap(), head.bytes);
}

#[test]
fn a_save_is_pushed_as_a_commit_on_the_head() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let (merge, _) = open(&phone, &host);
    merge.set("mail", "new");
    assert_eq!(
        phone.stores.save("team".into(), merge.clone()).unwrap(),
        SyncOutcome::Pushed
    );
    assert_eq!(host.store(), file(&[("mail", "new")]));
    assert_eq!(host.commits(), 2);
    assert_eq!(merge.committed_count(), 1);
    assert!(!phone.stores.pending("team".into()).unwrap());
    let bare = git2::Repository::open_bare(&host.repository).unwrap();
    let head = bare
        .find_reference("refs/heads/main")
        .unwrap()
        .peel_to_commit()
        .unwrap();
    assert_eq!(head.author().name(), Ok("pasejo on Pixel"));
    // The other files of the repository stay.
    assert!(
        head.tree()
            .unwrap()
            .get_path(std::path::Path::new("README"))
            .is_ok()
    );
}

/// A store whose first merge lets another device push first, so the push
/// that follows is rejected.
struct Racing {
    store: Arc<KeyValueMerge>,
    race: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    merges: AtomicUsize,
}

impl StoreMerge for Racing {
    fn pending(&self) -> Result<Option<Vec<u8>>, GitError> {
        self.store.pending()
    }

    fn merge(&self, current: Vec<u8>) -> Result<MergeOutcome, GitError> {
        self.merges.fetch_add(1, Ordering::SeqCst);
        let outcome = self.store.merge(current);
        let race = self.race.lock().unwrap().take();
        if let Some(race) = race {
            race();
        }
        outcome
    }

    fn committed(&self, bytes: Vec<u8>) -> Result<(), GitError> {
        self.store.committed(bytes)
    }
}

#[test]
fn a_concurrent_push_is_merged_and_retried() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let laptop = device("laptop");
    let (phone_store, _) = open(&phone, &host);
    let (laptop_store, _) = open(&laptop, &host);
    laptop_store.set("bank", "laptop");
    phone_store.set("shop", "phone");
    let racing = Arc::new(Racing {
        store: Arc::clone(&phone_store),
        race: Mutex::new(Some(Box::new(move || {
            assert_eq!(
                laptop.stores.save("team".into(), laptop_store).unwrap(),
                SyncOutcome::Pushed
            );
        }))),
        merges: AtomicUsize::new(0),
    });
    assert_eq!(
        phone.stores.save("team".into(), racing.clone()).unwrap(),
        SyncOutcome::Pushed
    );
    assert_eq!(racing.merges.load(Ordering::SeqCst), 2);
    assert_eq!(
        host.store(),
        file(&[("bank", "laptop"), ("mail", "x"), ("shop", "phone")])
    );
    assert_eq!(host.commits(), 3);
    assert_eq!(phone_store.committed_count(), 1);
}

#[test]
fn a_host_presenting_another_key_is_refused() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let pinned = openssh(private_key(99).public_key());
    let refused = phone.stores.open(
        "team".into(),
        remote(&host),
        SshKeys {
            seed: vec![CLIENT; 32],
            host_key: pinned,
            post_quantum_only: false,
        },
    );
    assert_eq!(
        refused,
        Err(GitError::HostKeyMismatch {
            presented: host.host_key.clone()
        })
    );
    assert_eq!(ssh_host_key(host.url()).unwrap(), host.host_key);
}

#[test]
fn a_client_key_the_host_does_not_know_is_refused() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    assert_eq!(
        phone
            .stores
            .open("team".into(), remote(&host), keys(&host, 2)),
        Err(GitError::AuthenticationFailed)
    );
}

#[test]
fn a_missing_branch_or_file_is_named() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let mut other = remote(&host);
    other.branch = "nope".into();
    assert_eq!(
        phone.stores.open("a".into(), other, keys(&host, CLIENT)),
        Err(GitError::BranchMissing)
    );
    let mut other = remote(&host);
    other.path = "stores/other.age".into();
    assert_eq!(
        phone.stores.open("b".into(), other, keys(&host, CLIENT)),
        Err(GitError::FileMissing)
    );
}

#[test]
fn a_commit_made_offline_is_pushed_after_a_restart() {
    let host = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let (merge, _) = open(&phone, &host);
    merge.set("mail", "new");
    host.set_down(true);
    assert_eq!(
        phone.stores.save("team".into(), merge.clone()).unwrap(),
        SyncOutcome::Pending
    );
    assert!(phone.stores.pending("team".into()).unwrap());
    assert_eq!(merge.committed_count(), 0);
    assert_eq!(host.commits(), 1);

    // A new process over the same directory, while the host is still down.
    let restarted = Device {
        stores: GitStores::new(phone.directory.path().display().to_string(), "Pixel".into()),
        directory: phone.directory,
    };
    let (merge, head) = open(&restarted, &host);
    assert!(head.offline);
    assert!(head.unpushed.as_ref().unwrap().on_head);
    assert_eq!(merge.get("mail").as_deref(), Some("new"));

    host.set_down(false);
    assert_eq!(
        restarted.stores.save("team".into(), merge.clone()).unwrap(),
        SyncOutcome::Pushed
    );
    assert_eq!(host.store(), file(&[("mail", "new")]));
    assert_eq!(host.commits(), 2);
    assert_eq!(merge.committed_count(), 1);
    assert!(!restarted.stores.pending("team".into()).unwrap());
}

#[test]
fn a_post_quantum_only_device_refuses_a_host_with_classic_key_exchange_alone() {
    let classic = GitHost::start_classic(CLIENT, &file(&[("mail", "x")]));
    let phone = device("Pixel");
    let strict = SshKeys {
        post_quantum_only: true,
        ..keys(&classic, CLIENT)
    };
    assert_eq!(
        phone.stores.open("team".into(), remote(&classic), strict),
        Err(GitError::KeyExchangeRefused)
    );
    // By default the device still connects to such a host.
    let opened = phone
        .stores
        .open("team".into(), remote(&classic), keys(&classic, CLIENT));
    assert!(opened.is_ok(), "{opened:?}");

    let hybrid = GitHost::start(CLIENT, &file(&[("mail", "x")]));
    let strict = SshKeys {
        post_quantum_only: true,
        ..keys(&hybrid, CLIENT)
    };
    let opened = phone.stores.open("hybrid".into(), remote(&hybrid), strict);
    assert!(opened.is_ok(), "{opened:?}");
}
