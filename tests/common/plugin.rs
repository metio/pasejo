// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A fake age plugin for tests that decrypt through a plugin identity, the
//! way a hardware key is used through `age-plugin-yubikey`. A shell script
//! stands in for the plugin binary: it speaks the identity side of the age
//! plugin protocol and can wait for a "touch" (a file appearing), ask for a
//! PIN or a confirmation, or report an error, as `age-plugin-yubikey` does.
//! Environment variables of the process running the plugin choose the
//! behaviour: `PASEJO_TEST_PLUGIN_LOG` (append a line per unwrap),
//! `PASEJO_TEST_PLUGIN_FAIL`, `PASEJO_TEST_PLUGIN_CONFIRM`,
//! `PASEJO_TEST_PLUGIN_PIN` (the expected PIN, base64) and
//! `PASEJO_TEST_PLUGIN_TOUCH` (the file to wait for).

use std::collections::HashSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use age::secrecy::ExposeSecret;
use age_core::format::{FileKey, Stanza};

use super::TEST_PRIVATE_KEY;

pub const PLUGIN_IDENTITY: &str = "AGE-PLUGIN-PASEJOTEST-1WPSHXET2DUKHGETNWSKKKETE0JLNWH";
pub const PLUGIN_STANZA_TAG: &str = "pasejo-test";

/// The base64 encoding (unpadded) of the PIN `123456` the fake pinentry
/// answers with.
pub const PIN_BASE64: &str = "MTIzNDU2";

/// The identity side of the age plugin protocol. Every stanza body it sends
/// is a single base64 line shorter than 64 characters, the only shape this
/// script needs. The file key travels in clear inside the `pasejo-test`
/// stanza, which [`PlainStanzaRecipient`] writes.
pub const FAKE_PLUGIN: &str = r#"#!/bin/sh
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

fail() {
  send '-> error identity 0' "$1"
  read_stanza
  send '-> done' ''
  exit 0
}

key=
while read_stanza; do
  set -- $header
  case "$2" in
    done) break ;;
    recipient-stanza) [ "$4" = pasejo-test ] && key=$body ;;
  esac
done

if [ -n "$PASEJO_TEST_PLUGIN_LOG" ]; then
  echo unwrap >> "$PASEJO_TEST_PLUGIN_LOG"
fi
if [ -z "$key" ]; then
  send '-> done' ''
  exit 0
fi
if [ -n "$PASEJO_TEST_PLUGIN_FAIL" ]; then
  fail dG91Y2ggdGltZWQgb3V0IQ
fi
if [ -n "$PASEJO_TEST_PLUGIN_CONFIRM" ]; then
  send '-> confirm Q29udGludWU U2tpcA' SW5zZXJ0IHRoZSBrZXk
  read_stanza
  [ "$header" = '-> ok yes' ] || fail S2V5IG5vdCBmb3VuZA
fi
if [ -n "$PASEJO_TEST_PLUGIN_PIN" ]; then
  send '-> request-secret' UElO
  read_stanza
  [ "$header" = '-> ok' ] && [ "$body" = "$PASEJO_TEST_PLUGIN_PIN" ] || fail UElOIHJlamVjdGVk
fi
if [ -n "$PASEJO_TEST_PLUGIN_TOUCH" ]; then
  send '-> msg' VG91Y2ggeW91ciBrZXk
  read_stanza
  while [ ! -e "$PASEJO_TEST_PLUGIN_TOUCH" ]; do
    /bin/sleep 0.05
  done
fi
send '-> file-key 0' "$key"
read_stanza
send '-> done' ''
"#;

/// A pinentry that answers every request with `OK`, `GETPIN` with the PIN
/// `123456`, and appends each request line to `log`.
pub fn fake_pinentry(dir: &Path, log: &Path) -> PathBuf {
    let path = dir.join("pinentry-fake");
    write_executable(
        &path,
        &format!(
            r#"#!/bin/sh
echo OK
while IFS= read -r line; do
  printf '%s\n' "$line" >> '{}'
  set -- $line
  case "$1" in
    GETPIN) echo 'D 123456'; echo OK ;;
    BYE) echo OK; exit 0 ;;
    *) echo OK ;;
  esac
done
"#,
            log.display()
        ),
    );
    path
}

pub fn write_executable(path: &Path, contents: &str) {
    std::fs::write(path, contents).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

/// Wraps the file key in a stanza the fake plugin reads back verbatim.
pub struct PlainStanzaRecipient;

impl age::Recipient for PlainStanzaRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        Ok((
            vec![Stanza {
                tag: String::from(PLUGIN_STANZA_TAG),
                args: vec![],
                body: file_key.expose_secret().to_vec(),
            }],
            HashSet::new(),
        ))
    }
}

pub fn reencrypt_for_plugin(store: &Path) {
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
