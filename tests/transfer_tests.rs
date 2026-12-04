// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Moves between two store files where one store cannot be written. A
//! directory without write permission makes the store's atomic write fail
//! while its lock file, which already exists, still opens. The tests skip
//! themselves where the permission is not enforced, such as for root.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use assert_fs::TempDir;
use common::{TEST_PRIVATE_KEY, TEST_PUBLIC_KEY, pasejo};

struct World {
    temp: TempDir,
    config: PathBuf,
}

impl World {
    /// Stores `first` and `second` in their own directories, both readable
    /// by the test identity, with the secret `a` in `first`.
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let config = temp.path().join("config.toml");
        let identity = temp.path().join("identity");
        fs::write(&identity, TEST_PRIVATE_KEY).unwrap();
        fs::set_permissions(&identity, fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["first", "second"] {
            fs::create_dir(temp.path().join(name)).unwrap();
            pasejo(&config)
                .args(["store", "add", "--name", name, "--path"])
                .arg(temp.path().join(name).join("store"))
                .assert()
                .success();
        }
        pasejo(&config)
            .args(["identity", "add", "--global", "--file"])
            .arg(&identity)
            .assert()
            .success();
        for name in ["first", "second"] {
            pasejo(&config)
                .args([
                    "recipient",
                    "add",
                    "--allow-classic",
                    "--store",
                    name,
                    "--public-key",
                ])
                .arg(TEST_PUBLIC_KEY)
                .assert()
                .success();
        }
        pasejo(&config)
            .args(["secret", "add", "--store", "first", "a"])
            .write_stdin("value")
            .assert()
            .success();
        Self { temp, config }
    }

    fn dir(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    fn secrets(&self, store: &str) -> String {
        let output = pasejo(&self.config)
            .args(["secret", "list", "--store", store])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }
}

/// Removes write permission from `dir`, returning `false` when writing
/// there still works.
fn read_only(dir: &Path) -> bool {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o555)).unwrap();
    let probe = dir.join("probe");
    if fs::write(&probe, b"").is_ok() {
        fs::remove_file(&probe).unwrap();
        writable(dir);
        return false;
    }
    true
}

fn writable(dir: &Path) {
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn a_move_whose_target_cannot_be_written_leaves_the_source_untouched() {
    let world = World::new();
    if !read_only(&world.dir("second")) {
        return;
    }
    let output = pasejo(&world.config)
        .args([
            "secret",
            "move",
            "--store",
            "first",
            "--to-store",
            "second",
            "a",
            "b",
        ])
        .output()
        .unwrap();
    writable(&world.dir("second"));
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!stderr.contains("both stores"), "{stderr}");
    assert_eq!(world.secrets("first"), "a\n");
    assert_eq!(world.secrets("second"), "");
}

#[test]
fn a_move_whose_source_cannot_be_written_leaves_the_entry_in_both_stores() {
    let world = World::new();
    if !read_only(&world.dir("first")) {
        return;
    }
    let english = pasejo(&world.config)
        .args([
            "secret",
            "move",
            "--store",
            "first",
            "--to-store",
            "second",
            "a",
            "b",
        ])
        .output()
        .unwrap();
    let german = pasejo(&world.config)
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .args([
            "secret",
            "move",
            "--force",
            "--store",
            "first",
            "--to-store",
            "second",
            "a",
            "b",
        ])
        .output()
        .unwrap();
    writable(&world.dir("first"));

    assert_eq!(english.status.code(), Some(1));
    let stderr = String::from_utf8(english.stderr).unwrap();
    assert!(
        stderr.contains(
            "Wrote 'b' to store 'second', but could not remove 'a' from store 'first': the entry \
             now exists in both stores."
        ),
        "{stderr}"
    );
    assert_eq!(german.status.code(), Some(1));
    let stderr = String::from_utf8(german.stderr).unwrap();
    assert!(
        stderr.contains("Der Eintrag existiert jetzt in beiden Speichern."),
        "{stderr}"
    );
    assert_eq!(world.secrets("first"), "a\n");
    assert_eq!(world.secrets("second"), "b\n");
}
