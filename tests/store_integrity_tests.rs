// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! File-store integrity through the CLI: every write keeps the store key and
//! advances the generation, and a store file rewritten by somebody who knows
//! only the recipients' public keys, or rolled back, is neither read nor
//! written until the person acknowledges it with `store ack`.

// Classic recipients keep working, and these stores use them.
#![allow(deprecated)]

use std::path::Path;
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use pasejo_store::{PasswordStore, Recipient};
use predicates::prelude::*;

mod common;
use common::{StoreScaffold, TEST_PRIVATE_KEY, TEST_PUBLIC_KEY, pasejo};

fn alice() -> Box<dyn age::Identity> {
    let line = TEST_PRIVATE_KEY
        .lines()
        .find(|line| line.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    Box::new(age::x25519::Identity::from_str(line).unwrap())
}

fn read_with(path: &Path, identity: Box<dyn age::Identity>) -> PasswordStore {
    pasejo_store::decrypt_store(&std::fs::read(path).unwrap(), &[identity]).unwrap()
}

fn read(path: &Path) -> PasswordStore {
    read_with(path, alice())
}

fn write(path: &Path, store: &PasswordStore) {
    let recipients = pasejo_store::recipient::encryption_recipients(&store.recipients).unwrap();
    std::fs::write(
        path,
        pasejo_store::encrypt_store(store, &recipients).unwrap(),
    )
    .unwrap();
}

/// A store `s` whose only recipient is Alice, holding `old` = `1`, written
/// by the CLI, so this device pinned it.
fn alice_store() -> StoreScaffold {
    StoreScaffold::new()
        .store("s")
        .identity()
        .recipient()
        .secret("old", "1")
}

struct Mallory {
    identity: age::x25519::Identity,
}

impl Mallory {
    fn new() -> Self {
        Self {
            identity: age::x25519::Identity::generate(),
        }
    }

    fn recipient(&self) -> Recipient {
        Recipient {
            name: String::from("mallory"),
            public_key: self.identity.to_public().to_string(),
        }
    }

    fn identity(&self) -> Box<dyn age::Identity> {
        Box::new(
            age::x25519::Identity::from_str(self.identity.to_string().expose_secret()).unwrap(),
        )
    }

    /// A store listing Alice and Mallory, built from public keys alone.
    fn forged(&self) -> PasswordStore {
        let mut forged = PasswordStore::default();
        forged.recipients = vec![
            Recipient {
                name: String::new(),
                public_key: TEST_PUBLIC_KEY.to_owned(),
            },
            self.recipient(),
        ];
        forged
    }
}

#[test]
fn a_write_keeps_the_store_key_and_advances_the_generation() {
    let scaffold = alice_store();
    let written = read(&scaffold.store_path());
    assert!(written.store_key.is_some());
    assert!(written.generation > 0);

    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("2")
        .assert()
        .success();

    let rewritten = read(&scaffold.store_path());
    assert_eq!(rewritten.secrets["new"], "2");
    assert_eq!(rewritten.store_key, written.store_key);
    assert_eq!(rewritten.generation, written.generation + 1);
}

/// The confirming test of the design: a store file replaced by one that
/// lists an extra recipient, written with public keys only, makes the next
/// write refuse instead of encrypting the new secret to that recipient.
#[test]
fn a_write_to_a_store_with_an_injected_recipient_is_refused() {
    let scaffold = alice_store();
    let mallory = Mallory::new();
    write(&scaffold.store_path(), &mallory.forged());
    let forged_bytes = std::fs::read(scaffold.store_path()).unwrap();

    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("s3cret")
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "The store 's' changed in ways this device did not make",
        ))
        .stderr(predicate::str::contains("recipient added: mallory (age1"))
        .stderr(predicate::str::contains("its store key is missing"))
        .stderr(predicate::str::contains("pasejo store ack --store s"));

    assert_eq!(std::fs::read(scaffold.store_path()).unwrap(), forged_bytes);
    let seen_by_mallory = read_with(&scaffold.store_path(), mallory.identity());
    assert!(!seen_by_mallory.secrets.contains_key("new"));
}

/// The control of the test above: without the pin the same forged store takes
/// the new secret and Mallory reads it, so it is the pin that refuses.
#[test]
fn without_its_pin_a_forged_store_hands_the_new_secret_over() {
    let scaffold = alice_store();
    let mallory = Mallory::new();
    write(&scaffold.store_path(), &mallory.forged());
    std::fs::remove_dir_all(
        common::data_dir(&scaffold.config)
            .join("pasejo")
            .join("pins"),
    )
    .unwrap();

    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("s3cret")
        .assert()
        .success();

    let seen_by_mallory = read_with(&scaffold.store_path(), mallory.identity());
    assert_eq!(seen_by_mallory.secrets["new"], "s3cret");
}

#[test]
fn a_read_of_a_forged_store_with_the_same_recipients_is_refused() {
    let scaffold = alice_store();
    let mut forged = read(&scaffold.store_path());
    forged.store_key = None;
    forged.generation = 0;
    forged.secrets.insert("old".into(), "2".into());
    write(&scaffold.store_path(), &forged);

    pasejo(&scaffold.config)
        .args(["secret", "show", "old"])
        .assert()
        .failure()
        .stdout(predicate::str::contains("2").not())
        .stderr(predicate::str::contains("its store key is missing"));
}

#[test]
fn a_rolled_back_store_is_refused_until_acknowledged() {
    let scaffold = alice_store();
    let older = std::fs::read(scaffold.store_path()).unwrap();
    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("2")
        .assert()
        .success();
    let generation = read(&scaffold.store_path()).generation;
    std::fs::write(scaffold.store_path(), older).unwrap();

    pasejo(&scaffold.config)
        .args(["secret", "show", "old"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "it went back from generation {generation} to {}",
            generation - 1
        )));

    pasejo(&scaffold.config)
        .args(["store", "ack", "--yes"])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "The store 's' changed since this device last saw it",
        ))
        .stderr(predicate::str::contains(
            "The store 's' is trusted as shown",
        ));
    pasejo(&scaffold.config)
        .args(["secret", "show", "old"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1"));
}

#[test]
fn acknowledging_a_change_needs_yes_without_a_terminal() {
    let scaffold = alice_store();
    write(&scaffold.store_path(), &Mallory::new().forged());

    pasejo(&scaffold.config)
        .args(["store", "ack"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("recipient added: mallory"))
        .stderr(predicate::str::contains(
            "Without a terminal, pass --yes to trust the store 's'",
        ));
    pasejo(&scaffold.config)
        .args(["secret", "list"])
        .assert()
        .failure();
}

#[test]
fn this_devices_own_recipient_changes_need_no_acknowledgement() {
    let scaffold = alice_store();
    let before = read(&scaffold.store_path());
    let other = age::x25519::Identity::generate().to_public().to_string();
    pasejo(&scaffold.config)
        .args([
            "recipient",
            "add",
            "--allow-classic",
            "--public-key",
            &other,
        ])
        .assert()
        .success();
    let added = read(&scaffold.store_path());
    assert_eq!(added.store_key, before.store_key);

    pasejo(&scaffold.config)
        .args(["recipient", "remove", &other])
        .assert()
        .success();
    let removed = read(&scaffold.store_path());
    assert!(removed.store_key.is_some());
    assert_ne!(
        removed.store_key, before.store_key,
        "removal rotates the key"
    );

    pasejo(&scaffold.config)
        .args(["secret", "show", "old"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1"));
}

#[test]
fn a_store_added_from_an_existing_file_waits_for_its_recipients_to_be_confirmed() {
    let scaffold = alice_store();
    let copy = scaffold.path().join("copy.age");
    std::fs::copy(scaffold.store_path(), &copy).unwrap();

    pasejo(&scaffold.config)
        .args(["store", "add", "--name", "copy", "--path"])
        .arg(&copy)
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "confirm its recipients with 'pasejo store ack --store copy'",
        ));
    pasejo(&scaffold.config)
        .args(["identity", "add", "--store", "copy", "--file"])
        .arg(scaffold.path().join("identity"))
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["secret", "show", "old", "--store", "copy"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "nobody confirmed its recipients on this device yet",
        ));

    pasejo(&scaffold.config)
        .args(["store", "ack", "--yes", "--store", "copy"])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "The store 'copy' is encrypted to:",
        ))
        .stderr(predicate::str::contains("age1fdalwkzzv0vz"));
    pasejo(&scaffold.config)
        .args(["secret", "show", "old", "--store", "copy"])
        .assert()
        .success()
        .stdout(predicate::str::contains("1"));
}

#[test]
fn a_store_this_device_never_pinned_is_pinned_as_found() {
    let scaffold = alice_store();
    std::fs::remove_dir_all(
        common::data_dir(&scaffold.config)
            .join("pasejo")
            .join("pins"),
    )
    .unwrap();
    let mut changed = read(&scaffold.store_path());
    changed.recipients.push(Mallory::new().recipient());
    write(&scaffold.store_path(), &changed);

    pasejo(&scaffold.config)
        .args(["secret", "show", "old"])
        .assert()
        .success();
}

fn merge(scaffold: &StoreScaffold, other: &Path) -> assert_cmd::assert::Assert {
    let dir = scaffold.path();
    pasejo(&scaffold.config)
        .args(["store", "merge", "--common-ancestor"])
        .arg(dir.join("base.age"))
        .arg("--current-version")
        .arg(dir.join("current.age"))
        .arg("--other-version")
        .arg(other)
        .assert()
}

#[test]
fn the_merge_driver_keeps_the_store_key_and_writes_the_next_generation() {
    let scaffold = alice_store();
    let base = read(&scaffold.store_path());
    let mut current = base.clone();
    current.secrets.insert("mine".into(), "2".into());
    current.generation = base.generation + 1;
    let mut other = base.clone();
    other.secrets.insert("theirs".into(), "3".into());
    other.generation = base.generation + 3;
    let dir = scaffold.path();
    write(&dir.join("base.age"), &base);
    write(&dir.join("current.age"), &current);
    write(&dir.join("other.age"), &other);

    merge(&scaffold, &dir.join("other.age")).success();

    let merged = read(&dir.join("current.age"));
    assert_eq!(
        merged.secrets.keys().collect::<Vec<_>>(),
        ["mine", "old", "theirs"]
    );
    assert_eq!(merged.store_key, base.store_key);
    assert_eq!(merged.generation, base.generation + 4);
}

#[test]
fn the_merge_driver_refuses_a_forged_other_version() {
    let scaffold = alice_store();
    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("s3cret")
        .assert()
        .success();
    let dir = scaffold.path();
    std::fs::copy(scaffold.store_path(), dir.join("base.age")).unwrap();
    std::fs::copy(scaffold.store_path(), dir.join("current.age")).unwrap();
    let mallory = Mallory::new();
    write(&dir.join("forged.age"), &mallory.forged());
    let current_bytes = std::fs::read(dir.join("current.age")).unwrap();

    merge(&scaffold, &dir.join("forged.age"))
        .failure()
        .stderr(predicate::str::contains(
            "The other version of the store 's' changed in ways this device did not make",
        ))
        .stderr(predicate::str::contains("recipient added: mallory"));

    assert_eq!(
        std::fs::read(dir.join("current.age")).unwrap(),
        current_bytes
    );
    assert_eq!(read(&dir.join("current.age")).recipients.len(), 1);
}

#[test]
fn an_acknowledged_other_version_merges() {
    let scaffold = alice_store();
    let dir = scaffold.path();
    std::fs::copy(scaffold.store_path(), dir.join("base.age")).unwrap();
    std::fs::copy(scaffold.store_path(), dir.join("current.age")).unwrap();
    let mut other = read(&scaffold.store_path());
    other.recipients.push(Mallory::new().recipient());
    other.generation += 1;
    write(&dir.join("other.age"), &other);

    merge(&scaffold, &dir.join("other.age")).failure();
    pasejo(&scaffold.config)
        .args(["store", "ack", "--yes"])
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "A merge refused another version of the store 's'",
        ));
    merge(&scaffold, &dir.join("other.age")).success();
    assert_eq!(read(&dir.join("current.age")).recipients.len(), 2);
}

#[test]
fn a_version_older_than_the_common_ancestor_is_refused() {
    let scaffold = alice_store();
    let dir = scaffold.path();
    let base = read(&scaffold.store_path());
    let mut replayed = base.clone();
    replayed.generation -= 1;
    write(&dir.join("base.age"), &base);
    write(&dir.join("current.age"), &base);
    write(&dir.join("other.age"), &replayed);

    merge(&scaffold, &dir.join("other.age"))
        .failure()
        .stderr(predicate::str::contains("it went back from generation"));
}

#[cfg(unix)]
mod git {
    use std::process::Command;

    use super::*;

    fn git(dir: &Path, args: &[&str]) {
        let output = Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.com",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_SYSTEM", "/dev/null")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A clone of the shared repository with a CLI installation of its own,
    /// whose git merges `store` through `pasejo store merge`.
    struct Device {
        scaffold: StoreScaffold,
    }

    impl Device {
        fn clone_of(remote: &Path) -> Self {
            let scaffold = StoreScaffold::new();
            let clone = scaffold.path().join("clone");
            git(
                scaffold.path(),
                &["clone", "-q", remote.to_str().unwrap(), "clone"],
            );
            let driver = format!(
                "env PASEJO_CONFIG='{}' PASEJO_DATA_DIR='{}' LANGUAGE= LC_ALL=en '{}' store merge \
                 --store s --common-ancestor %O --current-version %A --other-version %B",
                scaffold.config.display(),
                common::data_dir(&scaffold.config).display(),
                assert_cmd::cargo::cargo_bin("pasejo").display(),
            );
            git(&clone, &["config", "merge.pasejo.driver", &driver]);
            std::fs::write(
                clone.join(".git").join("info").join("attributes"),
                "store merge=pasejo\n",
            )
            .unwrap();
            pasejo(&scaffold.config)
                .args(["store", "add", "--name", "s", "--path"])
                .arg(clone.join("store"))
                .assert()
                .success();
            Self {
                scaffold: scaffold.identity(),
            }
        }

        fn clone_dir(&self) -> std::path::PathBuf {
            self.scaffold.path().join("clone")
        }

        fn store(&self) -> PasswordStore {
            read(&self.clone_dir().join("store"))
        }

        fn run(&self, args: &[&str]) {
            pasejo(&self.scaffold.config)
                .args(args)
                .write_stdin("value")
                .assert()
                .success();
            git(&self.clone_dir(), &["add", "store"]);
            git(&self.clone_dir(), &["commit", "-qm", "write"]);
        }

        fn git(&self, args: &[&str]) {
            git(&self.clone_dir(), args);
        }
    }

    /// Two devices that share a store through a bare repository, both with
    /// the first version pinned.
    fn two_devices(remote: &Path) -> (Device, Device) {
        std::fs::create_dir_all(remote).unwrap();
        git(remote, &["init", "-q", "--bare"]);
        let laptop = Device::clone_of(remote);
        laptop.run(&[
            "recipient",
            "add",
            "--allow-classic",
            "--public-key",
            TEST_PUBLIC_KEY,
        ]);
        laptop.git(&["push", "-q", "origin", "HEAD:main"]);
        let desktop = Device::clone_of(remote);
        pasejo(&desktop.scaffold.config)
            .args(["store", "ack", "--yes"])
            .assert()
            .success();
        (laptop, desktop)
    }

    /// The laptop is ahead by more writes than the desktop, and added a
    /// recipient the desktop's version lacks. Neither is a change the laptop
    /// has to acknowledge.
    fn honest_writes_of_both_devices_merge(pull: &[&str]) {
        let temp = assert_fs::TempDir::new().unwrap();
        let (laptop, desktop) = two_devices(&temp.path().join("remote.git"));
        desktop.run(&["secret", "add", "desktop"]);
        desktop.git(&["push", "-q", "origin", "HEAD:main"]);
        let added = age::x25519::Identity::generate().to_public().to_string();
        laptop.run(&["secret", "add", "first"]);
        laptop.run(&["secret", "add", "second"]);
        laptop.run(&[
            "recipient",
            "add",
            "--allow-classic",
            "--public-key",
            &added,
        ]);
        let before = laptop.store();
        assert!(desktop.store().generation < before.generation);

        laptop.git(pull);

        pasejo(&laptop.scaffold.config)
            .args(["secret", "list"])
            .assert()
            .success()
            .stdout("desktop\nfirst\nsecond\n");
        let merged = laptop.store();
        assert!(merged.generation > before.generation);
        assert_eq!(merged.store_key, before.store_key);
        assert_eq!(merged.recipients.len(), 2);
    }

    #[test]
    fn a_pull_that_merges_needs_no_acknowledgement_for_honest_writes() {
        honest_writes_of_both_devices_merge(&[
            "pull",
            "-q",
            "--no-rebase",
            "--no-edit",
            "origin",
            "main",
        ]);
    }

    #[test]
    fn a_pull_that_rebases_needs_no_acknowledgement_for_honest_writes() {
        honest_writes_of_both_devices_merge(&["pull", "-q", "--rebase", "origin", "main"]);
    }
}
