// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Decrypting through an `age-plugin-yubikey` identity file with
//! `ignore_missing_identities` (the default), against the `--identity`
//! listing of each plugin version. pasejo reads that listing to leave out
//! identity files whose YubiKey is not plugged in, so a listing it cannot
//! match leaves no identity to decrypt with. A shell script stands in for
//! the plugin: it prints a listing on `--identity` and speaks the identity
//! side of the age plugin protocol otherwise.

#![cfg(unix)]

use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use age_core::format::{FileKey, Stanza};
use assert_fs::TempDir;

mod common;
use common::{TEST_PRIVATE_KEY, TEST_PUBLIC_KEY, pasejo};

const SERIAL: u32 = 12_345_678;
const OTHER_SERIAL: u32 = 87_654_321;
const SLOT: u8 = 0x82;
const STANZA_TAG: &str = "piv-p256";

/// Prints the file `PASEJO_TEST_LISTING` names on `--identity`. On
/// `--age-plugin=identity-v1`, returns the file key a `piv-p256` stanza
/// carries in clear (written by [`PlainStanzaRecipient`]) and logs each
/// unwrap to `PASEJO_TEST_PLUGIN_LOG`. Every stanza body it handles is a
/// single base64 line shorter than 64 characters.
const FAKE_PLUGIN: &str = r#"#!/bin/sh
if [ "$1" = "--identity" ]; then
  while IFS= read -r line; do printf '%s\n' "$line"; done < "$PASEJO_TEST_LISTING"
  exit 0
fi
[ "$1" = "--age-plugin=identity-v1" ] || exit 1

read_stanza() {
  IFS= read -r header || exit 1
  body=
  while IFS= read -r line; do
    body=$body$line
    [ ${#line} -lt 64 ] && break
  done
}

send() {
  printf '%s\n%s\n' "$1" "$2"
}

key=
while read_stanza; do
  set -- $header
  case "$2" in
    done) break ;;
    recipient-stanza) [ "$4" = piv-p256 ] && key=$body ;;
  esac
done

echo unwrap >> "$PASEJO_TEST_PLUGIN_LOG"
if [ -z "$key" ]; then
  send '-> done' ''
  exit 0
fi
send '-> file-key 0' "$key"
read_stanza
send '-> done' ''
"#;

/// An `AGE-PLUGIN-YUBIKEY-1…` stub for `serial`, followed by `binding`.
fn stub(serial: u32, binding: &[u8]) -> String {
    let mut bytes = serial.to_le_bytes().to_vec();
    bytes.push(SLOT);
    bytes.extend_from_slice(binding);
    let hrp = bech32::Hrp::parse("AGE-PLUGIN-YUBIKEY-").unwrap();
    bech32::encode::<bech32::Bech32>(hrp, &bytes)
        .unwrap()
        .to_uppercase()
}

/// The stub age-plugin-yubikey 0.5.0 writes: a four-byte tag.
fn legacy_stub(serial: u32) -> String {
    stub(serial, &[0xde, 0xad, 0xbe, 0xef])
}

/// The stub age-plugin-yubikey 0.6.0 lists for the same key: binding
/// version 1 and a 32-byte digest.
fn typed_stub(serial: u32) -> String {
    let mut binding = vec![1];
    binding.extend_from_slice(&[0x5a; 32]);
    stub(serial, &binding)
}

/// Wraps the file key in a `piv-p256` stanza the fake plugin reads back
/// verbatim.
struct PlainStanzaRecipient;

impl age::Recipient for PlainStanzaRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        Ok((
            vec![Stanza {
                tag: String::from(STANZA_TAG),
                args: vec![],
                body: file_key.expose_secret().to_vec(),
            }],
            HashSet::new(),
        ))
    }
}

/// A store holding the secret `alice`, encrypted so that only the fake
/// plugin unwraps it, whose one identity file holds a 0.5.0 stub for
/// [`SERIAL`].
struct World {
    temp: TempDir,
    config: PathBuf,
}

impl World {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let config = temp.path().join("config.toml");
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        let plugin = bin.join("age-plugin-yubikey");
        std::fs::write(&plugin, FAKE_PLUGIN).unwrap();
        std::fs::set_permissions(&plugin, std::fs::Permissions::from_mode(0o700)).unwrap();

        let world = Self { temp, config };
        let store = world.path("store");
        let identity = world.path("identity");
        std::fs::write(&identity, TEST_PRIVATE_KEY).unwrap();
        std::fs::set_permissions(&identity, std::fs::Permissions::from_mode(0o600)).unwrap();
        pasejo(&world.config)
            .args(["store", "add", "--name", "yubikey", "--path"])
            .arg(&store)
            .assert()
            .success();
        pasejo(&world.config)
            .args(["identity", "add", "--file"])
            .arg(&identity)
            .assert()
            .success();
        pasejo(&world.config)
            .args([
                "recipient",
                "add",
                "--allow-classic",
                "--public-key",
                TEST_PUBLIC_KEY,
            ])
            .assert()
            .success();
        pasejo(&world.config)
            .args(["secret", "add", "alice"])
            .write_stdin("hunter2\n")
            .assert()
            .success();
        reencrypt_for_plugin(&store);
        std::fs::write(
            &identity,
            format!(
                "#       Serial: {SERIAL}, Slot: 1\n#    Recipient: age1yubikey1qexample\n{}\n",
                legacy_stub(SERIAL)
            ),
        )
        .unwrap();
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// Runs `secret show alice` with the fake plugin listing `stubs` on
    /// `--identity`, one identity each.
    fn show(&self, stubs: &[String]) -> assert_cmd::assert::Assert {
        let listing = stubs.iter().fold(String::new(), |mut listing, stub| {
            listing.push_str("#       Serial: …, Slot: 1\n#         Name: present\n");
            listing.push_str(stub);
            listing.push_str("\n\n");
            listing
        });
        std::fs::write(self.path("listing"), listing).unwrap();
        pasejo(&self.config)
            .args(["secret", "show", "alice"])
            .env("PATH", self.path("bin"))
            .env("HOME", self.temp.path())
            .env("PASEJO_DATA_DIR", self.temp.path())
            .env("PASEJO_TEST_LISTING", self.path("listing"))
            .env("PASEJO_TEST_PLUGIN_LOG", self.path("plugin.log"))
            .assert()
    }

    /// How many times the plugin was asked to unwrap a file key.
    fn plugin_runs(&self) -> usize {
        std::fs::read_to_string(self.path("plugin.log")).map_or(0, |log| log.lines().count())
    }
}

fn reencrypt_for_plugin(store: &Path) {
    let identity: age::x25519::Identity = TEST_PRIVATE_KEY
        .lines()
        .find(|line| line.starts_with("AGE-SECRET-KEY-"))
        .unwrap()
        .parse()
        .unwrap();
    let plaintext = age::decrypt(&identity, &std::fs::read(store).unwrap()).unwrap();
    let encryptor = age::Encryptor::with_recipients(std::iter::once(
        &PlainStanzaRecipient as &dyn age::Recipient,
    ))
    .unwrap();
    let mut ciphertext = vec![];
    let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
    writer.write_all(&plaintext).unwrap();
    writer.finish().unwrap();
    std::fs::write(store, ciphertext).unwrap();
}

#[test]
fn decrypts_when_the_listing_repeats_the_stub_as_age_plugin_yubikey_0_5_does() {
    let world = World::new();
    world
        .show(&[legacy_stub(SERIAL)])
        .success()
        .stdout("hunter2\n\n");
    assert_eq!(world.plugin_runs(), 1);
}

#[test]
fn decrypts_when_the_listing_holds_the_longer_stub_age_plugin_yubikey_0_6_prints() {
    let world = World::new();
    world
        .show(&[typed_stub(OTHER_SERIAL), typed_stub(SERIAL)])
        .success()
        .stdout("hunter2\n\n");
    assert_eq!(world.plugin_runs(), 1);
}

#[test]
fn leaves_out_the_identity_when_its_yubikey_is_not_listed() {
    let world = World::new();
    world.show(&[typed_stub(OTHER_SERIAL)]).failure();
    assert_eq!(world.plugin_runs(), 0);
}
