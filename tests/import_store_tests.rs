// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo import passage` and `pasejo import gopass` against store
//! directories whose files are encrypted here with the `age` crate, the way
//! passage and gopass's age backend write them.

// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use std::fs;
use std::path::Path;
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use common::{StoreScaffold, TEST_PUBLIC_KEY, pasejo};
use predicates::prelude::*;

fn write_secret(directory: &Path, name: &str, plaintext: &str) {
    let path = directory.join(format!("{name}.age"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let recipient = age::x25519::Recipient::from_str(TEST_PUBLIC_KEY).unwrap();
    fs::write(
        path,
        age::encrypt(&recipient, plaintext.as_bytes()).unwrap(),
    )
    .unwrap();
}

/// A secret name with quotes, spaces and a leading dash in its last
/// component. Windows forbids `"` in file names, so a store there cannot hold
/// a file of that name and the case uses single quotes only.
#[cfg(not(windows))]
const ODD_NAME: &str = "work/it's \"quoted\" -now";
#[cfg(windows)]
const ODD_NAME: &str = "work/it's 'quoted' -now";

fn scaffold() -> StoreScaffold {
    StoreScaffold::new().store("target").identity().recipient()
}

#[test]
fn imports_a_passage_store_with_its_recipients() {
    let world = scaffold();
    let source = world.path().join("passage");
    let other = age::x25519::Identity::generate().to_public().to_string();
    fs::create_dir_all(&source).unwrap();
    fs::write(
        source.join(".age-recipients"),
        format!("# alice\n{TEST_PUBLIC_KEY}\n# bob\n{other}\n"),
    )
    .unwrap();
    write_secret(&source, "email", "hunter2\nlogin: alice\n");
    write_secret(&source, ODD_NAME, "pw2\n\nnotes\n");
    write_secret(&source, "team/shared", "pw3\n");
    fs::write(source.join("team/.age-recipients"), format!("{other}\n")).unwrap();
    write_secret(&source, ".git/ignored", "never\n");

    pasejo(&world.config)
        .args(["import", "passage"])
        .arg(&source)
        .arg("--identity")
        .arg(world.path().join("identity"))
        .assert()
        .success()
        .stderr(predicate::str::contains(format!(
            "Recipient for '{other}' added"
        )))
        .stderr(predicate::str::contains("Secrets imported: 3"))
        .stderr(predicate::str::contains(
            "these directories have recipients of their own, which were not carried over, so \
             every recipient of the store can read their secrets now: team",
        ));

    pasejo(&world.config)
        .args(["secret", "list"])
        .assert()
        .success()
        .stdout(format!("email\nteam/shared\n{ODD_NAME}\n"));
    pasejo(&world.config)
        .args(["secret", "show", "email"])
        .assert()
        .success()
        .stdout("hunter2\nlogin: alice\n");
    pasejo(&world.config)
        .args(["secret", "show", ODD_NAME])
        .assert()
        .success()
        .stdout("pw2\n\nnotes\n");
    pasejo(&world.config)
        .args(["recipient", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains(other).and(predicate::str::contains("bob")));
}

#[test]
fn keeps_the_recipients_with_no_recipients() {
    let world = scaffold();
    let source = world.path().join("passage");
    let other = age::x25519::Identity::generate().to_public().to_string();
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join(".age-recipients"), format!("{other}\n")).unwrap();
    write_secret(&source, "email", "hunter2\n");

    pasejo(&world.config)
        .args(["import", "passage", "--no-recipients"])
        .arg(&source)
        .arg("-i")
        .arg(world.path().join("identity"))
        .assert()
        .success();
    pasejo(&world.config)
        .args(["recipient", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains(other).not());
}

#[test]
fn refuses_the_whole_import_when_a_file_cannot_be_decrypted() {
    let world = scaffold();
    let source = world.path().join("passage");
    write_secret(&source, "a", "pw\n");
    let stranger = age::x25519::Identity::generate();
    fs::write(
        source.join("b.age"),
        age::encrypt(&stranger.to_public(), b"pw\n").unwrap(),
    )
    .unwrap();

    pasejo(&world.config)
        .args(["import", "passage"])
        .arg(&source)
        .arg("-i")
        .arg(world.path().join("identity"))
        .assert()
        .failure()
        .stderr(predicate::str::contains(format!(
            "Cannot decrypt '{}'. Nothing was imported.",
            source.join("b.age").display()
        )));
    pasejo(&world.config)
        .args(["secret", "list"])
        .assert()
        .success()
        .stdout("");

    let stranger_file = world.path().join("stranger");
    fs::write(&stranger_file, stranger.to_string().expose_secret()).unwrap();
    pasejo(&world.config)
        .args(["import", "passage"])
        .arg(&source)
        .arg("-i")
        .arg(&stranger_file)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Cannot decrypt"));
}

#[test]
fn refuses_a_directory_without_age_files() {
    let world = scaffold();
    let source = world.path().join("empty");
    fs::create_dir_all(&source).unwrap();
    pasejo(&world.config)
        .args(["import", "passage"])
        .arg(&source)
        .arg("-i")
        .arg(world.path().join("identity"))
        .assert()
        .failure()
        .stderr(predicate::str::contains("holds no .age files"));
}

#[test]
fn refuses_secrets_without_a_password_by_name() {
    let world = scaffold();
    let source = world.path().join("passage");
    write_secret(&source, "fine", "pw\n");
    write_secret(&source, "notes/only", "\nsome notes\n");
    pasejo(&world.config)
        .args(["import", "passage"])
        .arg(&source)
        .arg("-i")
        .arg(world.path().join("identity"))
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "These entries have no password: notes/only. Nothing was imported.",
        ));
}

#[test]
fn imports_a_gopass_store_using_the_age_backend() {
    let world = scaffold();
    let source = world.path().join("gopass");
    write_secret(
        &source,
        "legacy",
        "GOPASS-SECRET-1.0\nPassword: hunter2\nUsername: alice\n\nbody\n",
    );
    write_secret(&source, "plain", "pw\nurl: https://example.com/\n");
    pasejo(&world.config)
        .args(["import", "gopass"])
        .arg(&source)
        .arg("-i")
        .arg(world.path().join("identity"))
        .assert()
        .success()
        .stderr(predicate::str::contains("Secrets imported: 2"));
    pasejo(&world.config)
        .args(["secret", "show", "legacy"])
        .assert()
        .success()
        .stdout("hunter2\nusername: alice\nbody\n");
    pasejo(&world.config)
        .args(["secret", "show", "plain"])
        .assert()
        .success()
        .stdout("pw\nurl: https://example.com/\n");
}
