// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The store key and the generation inside a store's plaintext survive every
//! rewrite by the CLI: a write through the store funnel and the `store merge`
//! driver.

use std::path::Path;
use std::str::FromStr;

use pasejo_store::{PasswordStore, StoreKey};

mod common;
use common::{StoreScaffold, TEST_PRIVATE_KEY, pasejo};

fn identity() -> Box<dyn age::Identity> {
    let line = TEST_PRIVATE_KEY
        .lines()
        .find(|line| line.starts_with("AGE-SECRET-KEY-"))
        .unwrap();
    Box::new(age::x25519::Identity::from_str(line).unwrap())
}

fn read(path: &Path) -> PasswordStore {
    pasejo_store::decrypt_store(&std::fs::read(path).unwrap(), &[identity()]).unwrap()
}

fn write(path: &Path, store: &PasswordStore) {
    let recipients = pasejo_store::recipient::encryption_recipients(&store.recipients).unwrap();
    std::fs::write(
        path,
        pasejo_store::encrypt_store(store, &recipients).unwrap(),
    )
    .unwrap();
}

fn with_integrity_fields(mut store: PasswordStore, byte: u8, generation: u64) -> PasswordStore {
    store.store_key = Some(StoreKey::from_bytes([byte; 32]));
    store.generation = generation;
    store
}

#[test]
fn a_write_keeps_the_store_key_and_the_generation() {
    let scaffold = StoreScaffold::new()
        .store("s")
        .identity()
        .recipient()
        .secret("old", "1");
    let keyed = with_integrity_fields(read(&scaffold.store_path()), 7, 12);
    write(&scaffold.store_path(), &keyed);

    pasejo(&scaffold.config)
        .args(["secret", "add", "new"])
        .write_stdin("2")
        .assert()
        .success();

    let rewritten = read(&scaffold.store_path());
    assert_eq!(rewritten.secrets["new"], "2");
    assert_eq!(rewritten.store_key, keyed.store_key);
    assert_eq!(rewritten.generation, 12);
}

#[test]
fn the_merge_driver_keeps_the_store_key_and_the_larger_generation() {
    let scaffold = StoreScaffold::new()
        .store("s")
        .identity()
        .recipient()
        .secret("old", "1");
    let base = with_integrity_fields(read(&scaffold.store_path()), 7, 12);
    let mut current = base.clone();
    current.secrets.insert("mine".into(), "2".into());
    current.generation = 13;
    let mut other = base.clone();
    other.secrets.insert("theirs".into(), "3".into());
    other.generation = 15;
    let dir = scaffold.path();
    write(&dir.join("base.age"), &base);
    write(&dir.join("current.age"), &current);
    write(&dir.join("other.age"), &other);

    pasejo(&scaffold.config)
        .args(["store", "merge", "--common-ancestor"])
        .arg(dir.join("base.age"))
        .arg("--current-version")
        .arg(dir.join("current.age"))
        .arg("--other-version")
        .arg(dir.join("other.age"))
        .assert()
        .success();

    let merged = read(&dir.join("current.age"));
    assert_eq!(
        merged.secrets.keys().collect::<Vec<_>>(),
        ["mine", "old", "theirs"]
    );
    assert_eq!(merged.store_key, base.store_key);
    assert_eq!(merged.generation, 15);
}
