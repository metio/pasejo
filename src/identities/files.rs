// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::cell::LazyCell;
use std::collections::HashSet;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use age::cli_common::{ReadError, StdinGuard, read_identities};
use anyhow::Context;

use super::callbacks::PinentryCallbacks;
use crate::cli::i18n;

pub fn read(
    identity_files: Vec<PathBuf>,
    ignore_missing_identities: bool,
) -> anyhow::Result<Vec<Box<dyn age::Identity>>> {
    let filenames = usable_files(identity_files, ignore_missing_identities)
        .iter()
        .map(|file| format!("{}", file.display()))
        .collect();

    Ok(read_identities(
        filenames,
        None,
        &mut StdinGuard::new(true),
    )?)
}

/// Reads identity files like [`read`], except that a plugin's requests for a
/// PIN or a confirmation, and an encrypted identity's request for its
/// passphrase, go to pinentry and never to the terminal or stdin (see
/// [`PinentryCallbacks`]). Callers that must not ask for a passphrase at all
/// filter the protected files out first with [`is_passphrase_protected`].
pub fn read_without_terminal(
    identity_files: Vec<PathBuf>,
    ignore_missing_identities: bool,
) -> anyhow::Result<Vec<Box<dyn age::Identity>>> {
    read_with_callbacks(
        identity_files,
        ignore_missing_identities,
        &PinentryCallbacks,
    )
}

/// Reads identity files like [`read_without_terminal`], with a plugin's
/// requests going to `callbacks`. An identity that asks nothing never
/// reaches them.
pub fn read_with_callbacks<C: age::Callbacks>(
    identity_files: Vec<PathBuf>,
    ignore_missing_identities: bool,
    callbacks: &C,
) -> anyhow::Result<Vec<Box<dyn age::Identity>>> {
    let mut identities: Vec<Box<dyn age::Identity>> = vec![];
    for file in usable_files(identity_files, ignore_missing_identities) {
        let path_display = file.display().to_string();
        let bytes =
            std::fs::read(&file).with_context(|| i18n::error_cannot_read_file(&path_display))?;
        identities.extend(parse_with_callbacks(&bytes, &path_display, callbacks)?);
    }
    Ok(identities)
}

/// Parses one identity file as a passphrase-encrypted age identity file, an
/// SSH private key or, failing those, as a list of age identities, in the
/// order age's own reader tries them. An encrypted file asks `callbacks` for
/// its passphrase the first time it unwraps a file key, so reading it asks
/// nothing yet.
fn parse_with_callbacks<C: age::Callbacks>(
    bytes: &[u8],
    filename: &str,
    callbacks: &C,
) -> anyhow::Result<Vec<Box<dyn age::Identity>>> {
    if let Ok(Some(encrypted)) = age::encrypted::Identity::from_buffer(
        age::armor::ArmoredReader::new(io::Cursor::new(bytes.to_vec())),
        Some(filename.to_owned()),
        callbacks.clone(),
        None,
    ) {
        return Ok(vec![Box::new(encrypted)]);
    }
    match age::ssh::Identity::from_buffer(bytes, Some(filename.to_owned())) {
        Ok(age::ssh::Identity::Unsupported(key)) => {
            return Err(ReadError::UnsupportedKey(filename.to_owned(), key).into());
        }
        Ok(identity) => return Ok(vec![Box::new(identity.with_callbacks(callbacks.clone()))]),
        Err(_) => {}
    }
    let identities = age::IdentityFile::from_buffer(bytes)?
        .with_callbacks(callbacks.clone())
        .into_identities()?;
    Ok(identities
        .into_iter()
        .map(|identity| identity as Box<dyn age::Identity>)
        .collect())
}

/// The identity files worth reading. With `ignore_missing_identities`,
/// missing files and `age-plugin-yubikey` identity files whose device is not
/// plugged in are left out; otherwise every file is kept, so the reader
/// reports them.
fn usable_files(identity_files: Vec<PathBuf>, ignore_missing_identities: bool) -> Vec<PathBuf> {
    if ignore_missing_identities {
        let age_plugin_yubikey_output: LazyCell<io::Result<String>> = LazyCell::new(|| {
            let Some(plugin_binary) = find_in_path("age-plugin-yubikey") else {
                return Ok(String::new());
            };
            let output = Command::new(&plugin_binary)
                .arg("--identity")
                .stderr(Stdio::null())
                .output()?;
            if !output.status.success() {
                return Err(io::Error::other(format!(
                    "age-plugin-yubikey exited with {}",
                    output
                        .status
                        .code()
                        .map_or_else(|| String::from("signal"), |c| c.to_string())
                )));
            }
            String::from_utf8(output.stdout)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
        });

        let mut files = vec![];
        for file in identity_files {
            match std::fs::read_to_string(&file) {
                Ok(content) => {
                    if content.contains("AGE-PLUGIN-YUBIKEY-") {
                        // A YubiKey identity file is only usable if the device
                        // it names is currently plugged in — keep it when the
                        // plugin's `--identity` output lists that device's
                        // serial, otherwise skip it so the plugin does not ask
                        // to insert an absent key before trying the others.
                        let connected = (*age_plugin_yubikey_output)
                            .as_ref()
                            .is_ok_and(|output| file_has_matching_device(&content, output));
                        if connected {
                            files.push(file);
                        } else {
                            log::debug!(
                                "Skipping yubikey identity file with no matching device: {}",
                                file.display()
                            );
                        }
                    } else {
                        files.push(file);
                    }
                }
                Err(error) => {
                    log::debug!("Skipping missing identity file {}: {error}", file.display());
                }
            }
        }
        files
    } else {
        identity_files
    }
}

/// Whether the identity file at `path` is passphrase-protected: an age file
/// encrypted to a passphrase, or an encrypted SSH private key. Decrypting
/// with such an identity asks for its passphrase. Unreadable files and every
/// other format count as unprotected and are left to [`read`] to report.
pub fn is_passphrase_protected(path: &Path) -> bool {
    let Ok(bytes) = std::fs::read(path) else {
        return false;
    };
    let encrypted_age = age::Decryptor::new(age::armor::ArmoredReader::new(bytes.as_slice()))
        .is_ok_and(|decryptor| decryptor.is_scrypt());
    encrypted_age
        || matches!(
            age::ssh::Identity::from_buffer(bytes.as_slice(), None),
            Ok(age::ssh::Identity::Encrypted(_))
        )
}

/// The human-readable part of `age-plugin-yubikey`'s identity stubs.
const YUBIKEY_STUB_PREFIX: &str = "AGE-PLUGIN-YUBIKEY-";

/// The serial number of the YubiKey an `AGE-PLUGIN-YUBIKEY-1…` identity line
/// names. `None` for any line that is not such a stub.
///
/// The stub's payload starts with the serial as four little-endian bytes and
/// the PIV slot as one byte. What follows binds the stub to the slot's key
/// and differs between plugin versions: 0.5.0 writes a four-byte tag, while
/// 0.6.0 writes a versioned binding for its typed identities and prints that
/// longer form for every identity it lists, including those an earlier
/// version generated. Only the serial and slot are therefore the same in a
/// stub file and in the plugin's `--identity` output for the same key.
fn yubikey_stub_serial(line: &str) -> Option<u32> {
    let line = line.trim();
    if !line
        .get(..YUBIKEY_STUB_PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(YUBIKEY_STUB_PREFIX))
    {
        return None;
    }
    let (hrp, bytes) = bech32::decode(line).ok()?;
    if !hrp.as_str().eq_ignore_ascii_case(YUBIKEY_STUB_PREFIX) || bytes.len() < 5 {
        return None;
    }
    Some(u32::from_le_bytes(bytes[..4].try_into().ok()?))
}

/// Whether any `AGE-PLUGIN-YUBIKEY-1…` line in `content` names a YubiKey
/// whose serial the plugin's `--identity` `output` lists, i.e. the YubiKey
/// backing this identity file is plugged in. `--identity` lists only the
/// identities of connected YubiKeys.
fn file_has_matching_device(content: &str, output: &str) -> bool {
    let connected: HashSet<u32> = output.lines().filter_map(yubikey_stub_serial).collect();
    content
        .lines()
        .filter_map(yubikey_stub_serial)
        .any(|serial| connected.contains(&serial))
}

/// Find an executable by name on `PATH`. Replacement for `which::which`
/// scoped to the one place we need it (the `age-plugin-yubikey` lookup
/// above). Returns the first match, or `None` if `PATH` is unset or no
/// executable file with that name exists in any entry.
fn find_in_path(name: &str) -> Option<PathBuf> {
    find_in_paths(name, &std::env::var_os("PATH")?)
}

/// The pure core of [`find_in_path`], taking the search path explicitly so
/// the lookup can be unit-tested against a constructed directory list
/// without mutating the process-global `PATH`.
fn find_in_paths(name: &str, path_var: &OsStr) -> Option<PathBuf> {
    for dir in std::env::split_paths(path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
        // On Windows the binary may carry one of the PATHEXT extensions.
        // Try the common ones; we don't parse PATHEXT itself because the
        // binary we look up (`age-plugin-yubikey`) is shipped as `.exe`.
        #[cfg(windows)]
        for ext in ["exe", "cmd", "bat", "com"] {
            let with_ext = dir.join(format!("{name}.{ext}"));
            if with_ext.is_file() {
                return Some(with_ext);
            }
        }
    }
    None
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use age::secrecy::SecretString;
    use assert_fs::TempDir;

    use super::*;

    fn passphrase_recipient() -> age::scrypt::Recipient {
        let mut recipient =
            age::scrypt::Recipient::new(SecretString::from(String::from("correct horse")));
        recipient.set_work_factor(10);
        recipient
    }

    fn write(temp: &TempDir, name: &str, contents: &[u8]) -> PathBuf {
        let path = temp.path().join(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    fn decrypts(identities: &[Box<dyn age::Identity>], recipient: &impl age::Recipient) -> bool {
        let ciphertext = age::encrypt(recipient, b"plaintext").unwrap();
        pasejo_store::decrypt_bytes(&ciphertext, identities)
            .is_ok_and(|plaintext| plaintext.as_str() == "plaintext")
    }

    #[test]
    fn read_without_terminal_reads_an_age_identity_file() {
        let temp = TempDir::new().unwrap();
        let identity = age::x25519::Identity::generate();
        let file = write(
            &temp,
            "identity",
            age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).as_bytes(),
        );

        let identities = read_without_terminal(vec![file], false).unwrap();

        assert_eq!(identities.len(), 1);
        assert!(decrypts(&identities, &identity.to_public()));
    }

    /// Answers a passphrase request with `passphrase` and counts the
    /// requests.
    #[derive(Clone)]
    struct PassphraseCallbacks {
        passphrase: Option<&'static str>,
        requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl age::Callbacks for PassphraseCallbacks {
        fn display_message(&self, _message: &str) {}

        fn confirm(&self, _message: &str, _yes: &str, _no: Option<&str>) -> Option<bool> {
            None
        }

        fn request_public_string(&self, _description: &str) -> Option<String> {
            None
        }

        fn request_passphrase(&self, _description: &str) -> Option<SecretString> {
            self.requests
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.passphrase
                .map(|passphrase| SecretString::from(String::from(passphrase)))
        }
    }

    fn encrypted_identity_file(temp: &TempDir) -> (PathBuf, age::x25519::Identity) {
        let identity = age::x25519::Identity::generate();
        let plaintext = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
        let armored =
            age::encrypt_and_armor(&passphrase_recipient(), plaintext.as_bytes()).unwrap();
        (write(temp, "identity.age", armored.as_bytes()), identity)
    }

    #[test]
    fn read_with_callbacks_asks_for_the_passphrase_of_an_encrypted_identity_once() {
        let temp = TempDir::new().unwrap();
        let (file, identity) = encrypted_identity_file(&temp);
        let callbacks = PassphraseCallbacks {
            passphrase: Some("correct horse"),
            requests: std::sync::Arc::default(),
        };

        let identities = read_with_callbacks(vec![file], false, &callbacks).unwrap();
        assert_eq!(
            callbacks.requests.load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        assert!(decrypts(&identities, &identity.to_public()));
        assert!(decrypts(&identities, &identity.to_public()));
        assert_eq!(
            callbacks.requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn read_with_callbacks_fails_to_decrypt_when_the_passphrase_request_is_refused() {
        let temp = TempDir::new().unwrap();
        let (file, identity) = encrypted_identity_file(&temp);
        let callbacks = PassphraseCallbacks {
            passphrase: None,
            requests: std::sync::Arc::default(),
        };

        let identities = read_with_callbacks(vec![file], false, &callbacks).unwrap();

        assert!(!decrypts(&identities, &identity.to_public()));
        assert_eq!(
            callbacks.requests.load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[test]
    fn read_without_terminal_reads_an_unencrypted_ssh_key() {
        use ssh_key::rand_core::OsRng;
        use ssh_key::{Algorithm, LineEnding, PrivateKey};

        let temp = TempDir::new().unwrap();
        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let file = write(
            &temp,
            "id_ed25519",
            key.to_openssh(LineEnding::default()).unwrap().as_bytes(),
        );
        let recipient: age::ssh::Recipient =
            key.public_key().to_openssh().unwrap().parse().unwrap();

        let identities = read_without_terminal(vec![file], false).unwrap();

        assert_eq!(identities.len(), 1);
        assert!(decrypts(&identities, &recipient));
    }

    #[test]
    fn read_without_terminal_reports_a_plugin_that_is_not_installed() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let file = write(
            &temp,
            "identity",
            b"AGE-PLUGIN-PASEJOTEST-1WPSHXET2DUKHGETNWSKKKETE0JLNWH\n",
        );

        let error = read_without_terminal(vec![file], false).err().unwrap();

        assert!(
            format!("{error:#}").contains("age-plugin-pasejotest"),
            "error was: {error:#}"
        );
    }

    #[test]
    fn read_without_terminal_rejects_a_file_that_holds_no_identity() {
        crate::cli::i18n::init_for_tests();
        let temp = TempDir::new().unwrap();
        let file = write(&temp, "identity", b"not an identity\n");

        assert!(read_without_terminal(vec![file], false).is_err());
    }

    #[test]
    fn read_without_terminal_skips_a_missing_file_when_told_to() {
        let temp = TempDir::new().unwrap();
        let identity = age::x25519::Identity::generate();
        let present = write(
            &temp,
            "identity",
            age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).as_bytes(),
        );
        let missing = temp.path().join("missing");

        let identities = read_without_terminal(vec![missing, present], true).unwrap();

        assert_eq!(identities.len(), 1);
    }

    #[test]
    fn is_passphrase_protected_detects_an_armored_passphrase_encrypted_age_identity() {
        let temp = TempDir::new().unwrap();
        let identity = age::x25519::Identity::generate();
        let armored = age::encrypt_and_armor(
            &passphrase_recipient(),
            age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).as_bytes(),
        )
        .unwrap();
        assert!(is_passphrase_protected(&write(
            &temp,
            "identity.age",
            armored.as_bytes()
        )));
    }

    #[test]
    fn is_passphrase_protected_detects_a_binary_passphrase_encrypted_age_identity() {
        let temp = TempDir::new().unwrap();
        let binary = age::encrypt(&passphrase_recipient(), b"AGE-SECRET-KEY-1").unwrap();
        assert!(is_passphrase_protected(&write(
            &temp,
            "identity.age",
            &binary
        )));
    }

    #[test]
    fn is_passphrase_protected_detects_an_encrypted_ssh_key() {
        let temp = TempDir::new().unwrap();
        let key = include_str!("../../tests/fixtures/passphrase-protected-ed25519");
        assert!(is_passphrase_protected(&write(
            &temp,
            "id_ed25519",
            key.as_bytes()
        )));
    }

    #[test]
    fn is_passphrase_protected_accepts_an_unencrypted_age_identity() {
        let temp = TempDir::new().unwrap();
        let identity = age::x25519::Identity::generate();
        let text = age::secrecy::ExposeSecret::expose_secret(&identity.to_string()).to_owned();
        assert!(!is_passphrase_protected(&write(
            &temp,
            "identity",
            text.as_bytes()
        )));
    }

    #[test]
    fn is_passphrase_protected_accepts_an_age_file_encrypted_to_a_recipient() {
        let temp = TempDir::new().unwrap();
        let recipient = age::x25519::Identity::generate().to_public();
        let ciphertext = age::encrypt(&recipient, b"AGE-SECRET-KEY-1").unwrap();
        assert!(!is_passphrase_protected(&write(
            &temp,
            "identity.age",
            &ciphertext
        )));
    }

    #[test]
    fn is_passphrase_protected_accepts_a_missing_file() {
        let temp = TempDir::new().unwrap();
        assert!(!is_passphrase_protected(&temp.path().join("missing")));
    }

    /// An `AGE-PLUGIN-YUBIKEY-1…` stub for `serial` and `slot`, followed by
    /// `binding`, encoded the way the plugin writes it.
    fn stub(serial: u32, slot: u8, binding: &[u8]) -> String {
        let mut bytes = serial.to_le_bytes().to_vec();
        bytes.push(slot);
        bytes.extend_from_slice(binding);
        let hrp = bech32::Hrp::parse(YUBIKEY_STUB_PREFIX).unwrap();
        bech32::encode::<bech32::Bech32>(hrp, &bytes)
            .unwrap()
            .to_uppercase()
    }

    /// The binding of an age-plugin-yubikey 0.5.0 stub: a four-byte tag.
    const LEGACY: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];

    /// The binding 0.6.0 writes for a `p256tag` identity: version 1 and a
    /// 32-byte digest.
    fn typed() -> Vec<u8> {
        let mut binding = vec![1];
        binding.extend_from_slice(&[0x5a; 32]);
        binding
    }

    /// The binding 0.6.0 writes for a `mlkem768p256tag` identity: version 2,
    /// a 32-byte digest and the four-byte P-256 tag.
    fn hybrid() -> Vec<u8> {
        let mut binding = vec![2];
        binding.extend_from_slice(&[0xa5; 32]);
        binding.extend_from_slice(&LEGACY);
        binding
    }

    /// `--identity` output of the shape the plugin prints for one identity.
    fn listing(serial: u32, slot: u8, stub: &str) -> String {
        format!(
            "#       Serial: {serial}, Slot: {slot}\n#         Name: present\n#    Recipient: age1tag1qexample\n{stub}\n\n"
        )
    }

    #[test]
    fn yubikey_stub_serial_reads_every_binding() {
        assert_eq!(
            yubikey_stub_serial(&stub(20_681_708, 0x82, &LEGACY)),
            Some(20_681_708)
        );
        assert_eq!(
            yubikey_stub_serial(&stub(20_681_708, 0x82, &typed())),
            Some(20_681_708)
        );
        assert_eq!(
            yubikey_stub_serial(&stub(20_681_708, 0x82, &hybrid())),
            Some(20_681_708)
        );
    }

    #[test]
    fn yubikey_stub_serial_accepts_lower_case_and_surrounding_whitespace() {
        let line = format!("  {}\r", stub(7, 0x82, &LEGACY).to_lowercase());
        assert_eq!(yubikey_stub_serial(&line), Some(7));
    }

    #[test]
    fn yubikey_stub_serial_ignores_other_lines() {
        assert_eq!(yubikey_stub_serial("AGE-SECRET-KEY-1XYZ"), None);
        assert_eq!(yubikey_stub_serial("# Serial: 20681708, Slot: 1"), None);
        assert_eq!(yubikey_stub_serial(""), None);
        assert_eq!(yubikey_stub_serial("AGE-PLUGIN-YUBIKEY-ABC123"), None);
    }

    #[test]
    fn yubikey_stub_serial_rejects_a_bad_checksum_or_a_short_payload() {
        let mut corrupted = stub(7, 0x82, &LEGACY);
        let last = corrupted.pop().unwrap();
        corrupted.push(if last == 'Q' { 'P' } else { 'Q' });
        assert_eq!(yubikey_stub_serial(&corrupted), None);
        let hrp = bech32::Hrp::parse(YUBIKEY_STUB_PREFIX).unwrap();
        let short = bech32::encode::<bech32::Bech32>(hrp, &[1, 2, 3, 4]).unwrap();
        assert_eq!(yubikey_stub_serial(&short), None);
    }

    #[test]
    fn a_legacy_stub_matches_the_listing_of_either_plugin_version() {
        let content = format!(
            "# created by age-plugin-yubikey\n{}\n",
            stub(42, 0x82, &LEGACY)
        );
        assert!(file_has_matching_device(
            &content,
            &listing(42, 1, &stub(42, 0x82, &LEGACY))
        ));
        assert!(file_has_matching_device(
            &content,
            &listing(42, 1, &stub(42, 0x82, &typed()))
        ));
    }

    #[test]
    fn a_typed_stub_matches_the_listing_of_its_yubikey() {
        let content = stub(42, 0x83, &hybrid());
        let output =
            listing(42, 1, &stub(42, 0x82, &LEGACY)) + &listing(42, 2, &stub(42, 0x83, &hybrid()));
        assert!(file_has_matching_device(&content, &output));
    }

    #[test]
    fn a_stub_of_another_yubikey_does_not_match() {
        let content = stub(42, 0x82, &LEGACY);
        assert!(!file_has_matching_device(
            &content,
            &listing(43, 1, &stub(43, 0x82, &LEGACY))
        ));
        assert!(!file_has_matching_device(&content, ""));
    }

    #[test]
    fn the_serial_in_a_listing_comment_does_not_count_as_a_connected_yubikey() {
        let content = stub(42, 0x82, &LEGACY);
        assert!(!file_has_matching_device(
            &content,
            "#       Serial: 42, Slot: 1\n"
        ));
    }

    #[test]
    fn file_has_matching_device_is_false_for_content_without_a_yubikey_line() {
        assert!(!file_has_matching_device(
            "age1abc\n",
            &listing(42, 1, &stub(42, 0x82, &LEGACY))
        ));
    }

    #[cfg(unix)]
    mod executable_lookup {
        use std::os::unix::fs::PermissionsExt;

        use assert_fs::TempDir;
        use assert_fs::prelude::*;

        use super::super::{find_in_paths, is_executable_file};

        fn write_mode(temp: &TempDir, name: &str, mode: u32) -> std::path::PathBuf {
            let file = temp.child(name);
            file.write_str("#!/bin/sh\n").unwrap();
            std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(mode)).unwrap();
            file.path().to_path_buf()
        }

        #[test]
        fn is_executable_file_requires_an_execute_bit() {
            let temp = TempDir::new().unwrap();
            assert!(is_executable_file(&write_mode(&temp, "runnable", 0o755)));
            assert!(!is_executable_file(&write_mode(&temp, "plain", 0o644)));
        }

        #[test]
        fn is_executable_file_rejects_directories_and_missing_paths() {
            let temp = TempDir::new().unwrap();
            assert!(!is_executable_file(temp.path())); // a directory, not a file
            assert!(!is_executable_file(&temp.path().join("absent")));
        }

        #[test]
        fn find_in_paths_returns_the_first_executable_match() {
            let temp = TempDir::new().unwrap();
            write_mode(&temp, "tool", 0o755);
            let path = std::env::join_paths([temp.path()]).unwrap();
            assert_eq!(find_in_paths("tool", &path), Some(temp.path().join("tool")));
        }

        #[test]
        fn find_in_paths_returns_none_for_non_executable_or_absent_name() {
            let temp = TempDir::new().unwrap();
            write_mode(&temp, "data", 0o644);
            let path = std::env::join_paths([temp.path()]).unwrap();
            assert!(find_in_paths("data", &path).is_none()); // present but not executable
            assert!(find_in_paths("ghost", &path).is_none()); // absent
        }
    }
}
