// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo import pass` and the gpg backend of `pasejo import gopass`,
//! against a shell script standing in for gpg. The script records the
//! arguments of every run and "decrypts" a file by dropping its first line,
//! or fails when that line is `FAIL`.

#![cfg(unix)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use common::{StoreScaffold, pasejo};
use predicates::prelude::*;

const FAKE_GPG: &str = r#"#!/bin/sh
for arg in "$@"; do printf '%s\n' "$arg" >> "$FAKE_GPG_LOG"; done
printf '%s\n' '--end--' >> "$FAKE_GPG_LOG"
for file; do :; done
if [ "$(head -n 1 "$file")" = FAIL ]; then
    echo "gpg: decryption failed: No secret key" >&2
    exit 2
fi
tail -n +2 "$file"
"#;

struct World {
    scaffold: StoreScaffold,
    gpg: PathBuf,
    log: PathBuf,
}

impl World {
    fn new() -> Self {
        let scaffold = StoreScaffold::new().store("target").identity().recipient();
        let gpg = scaffold.path().join("fake-gpg");
        fs::write(&gpg, FAKE_GPG).unwrap();
        fs::set_permissions(&gpg, fs::Permissions::from_mode(0o700)).unwrap();
        let log = scaffold.path().join("gpg.log");
        Self { scaffold, gpg, log }
    }

    fn import(&self, command: &str, directory: &Path) -> assert_cmd::assert::Assert {
        pasejo(&self.scaffold.config)
            .args(["import", command])
            .arg(directory)
            .arg("--gpg")
            .arg(&self.gpg)
            .env("FAKE_GPG_LOG", &self.log)
            .assert()
    }

    fn show(&self, name: &str) -> assert_cmd::assert::Assert {
        pasejo(&self.scaffold.config)
            .args(["secret", "show", name])
            .assert()
    }

    /// The argument lists of the gpg runs, in order.
    fn runs(&self) -> Vec<Vec<String>> {
        fs::read_to_string(&self.log)
            .unwrap_or_default()
            .split("--end--\n")
            .filter(|run| !run.is_empty())
            .map(|run| run.lines().map(str::to_owned).collect())
            .collect()
    }
}

fn write_secret(directory: &Path, name: &str, plaintext: &str) -> PathBuf {
    let path = directory.join(format!("{name}.gpg"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("encrypted\n{plaintext}")).unwrap();
    path
}

#[test]
fn imports_a_pass_store_passing_each_path_to_gpg_as_one_argument() {
    let world = World::new();
    let source = world.scaffold.path().join("pass");
    fs::create_dir_all(&source).unwrap();
    fs::write(source.join(".gpg-id"), "alice@example.com\n").unwrap();
    write_secret(&source, "email", "hunter2\nlogin: alice\n");
    let quoted = write_secret(
        &source,
        "work/it's \"quoted\" $(true) -now",
        "pw2\n\nnotes\n",
    );
    write_secret(&source, ".git/ignored", "never\n");

    world
        .import("pass", &source)
        .success()
        .stderr(predicate::str::contains("Secrets imported: 2"));

    world
        .show("email")
        .success()
        .stdout("hunter2\nlogin: alice\n");
    world
        .show("work/it's \"quoted\" $(true) -now")
        .success()
        .stdout("pw2\n\nnotes\n");
    let runs = world.runs();
    assert_eq!(runs.len(), 2);
    assert_eq!(
        runs[1],
        [
            "--decrypt",
            "--quiet",
            "--yes",
            "--batch",
            "--compress-algo=none",
            "--no-encrypt-to",
            "--",
            quoted.to_str().unwrap(),
        ]
    );
}

#[test]
fn refuses_the_whole_import_when_gpg_fails_for_a_file() {
    let world = World::new();
    let source = world.scaffold.path().join("pass");
    write_secret(&source, "a", "pw\n");
    let failing = source.join("b.gpg");
    fs::write(&failing, "FAIL\n").unwrap();

    world
        .import("pass", &source)
        .failure()
        .stderr(predicate::str::contains(
            "gpg: decryption failed: No secret key",
        ))
        .stderr(predicate::str::contains(format!(
            "gpg could not decrypt '{}' (exit code 2). Nothing was imported.",
            failing.display()
        )));
    pasejo(&world.scaffold.config)
        .args(["secret", "list"])
        .assert()
        .success()
        .stdout("");
}

#[test]
fn refuses_a_plaintext_that_is_not_text() {
    let world = World::new();
    let source = world.scaffold.path().join("pass");
    let binary = source.join("binary.gpg");
    fs::create_dir_all(&source).unwrap();
    fs::write(&binary, b"encrypted\n\xff\xfe\n").unwrap();

    world
        .import("pass", &source)
        .failure()
        .stderr(predicate::str::contains(format!(
            "The decrypted content of '{}' is not UTF-8 text. Nothing was imported.",
            binary.display()
        )));
}

#[test]
fn names_a_gpg_program_that_cannot_be_started() {
    let world = World::new();
    let source = world.scaffold.path().join("pass");
    write_secret(&source, "a", "pw\n");

    pasejo(&world.scaffold.config)
        .args(["import", "pass"])
        .arg(&source)
        .args(["--gpg", "/nonexistent/gpg"])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "Cannot run '/nonexistent/gpg'. Install GnuPG or name its program with --gpg.",
        ));
}

#[test]
fn refuses_a_directory_without_gpg_files() {
    let world = World::new();
    let source = world.scaffold.path().join("empty");
    fs::create_dir_all(&source).unwrap();
    world
        .import("pass", &source)
        .failure()
        .stderr(predicate::str::contains("holds no .gpg files"));
    assert!(world.runs().is_empty());
}

#[test]
fn imports_a_gopass_store_using_the_gpg_backend() {
    let world = World::new();
    let source = world.scaffold.path().join("gopass");
    write_secret(
        &source,
        "legacy",
        "GOPASS-SECRET-1.0\nPassword: hunter2\nUsername: alice\n\nbody\n",
    );
    write_secret(&source, "plain", "pw\n");

    world
        .import("gopass", &source)
        .success()
        .stderr(predicate::str::contains("Secrets imported: 2"));
    world
        .show("legacy")
        .success()
        .stdout("hunter2\nusername: alice\nbody\n");
    world.show("plain").success().stdout("pw\n");
}
