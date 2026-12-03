// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::fs;
use std::path::Path;

use age::Recipient;
use anyhow::Context;

use crate::cli::atomic_write;
use crate::cli::i18n;
use crate::models::password_store::localize;

/// Encrypts `secret` to every recipient and writes the age file atomically.
pub fn encrypt(
    secret: &str,
    path: &Path,
    recipients: &[Box<dyn Recipient + Send>],
) -> anyhow::Result<()> {
    let encrypted = pasejo_store::encrypt(secret, recipients).map_err(localize)?;
    atomic_write::write(path, &encrypted)?;
    Ok(())
}

/// Reads an encrypted file into memory, so that it can be decrypted with
/// [`pasejo_store::decrypt_bytes`] after whatever guards the file has been
/// released.
pub fn read_encrypted(path: &Path) -> anyhow::Result<Vec<u8>> {
    let path_display = path.display().to_string();
    fs::read(path).with_context(|| i18n::error_cannot_read_file(&path_display))
}

#[cfg(test)]
mod tests {
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use age::x25519;
    use assert_fs::TempDir;

    use super::*;

    fn fresh_identity_pair() -> (x25519::Identity, x25519::Recipient) {
        let identity = x25519::Identity::generate();
        let recipient = identity.to_public();
        (identity, recipient)
    }

    #[test]
    fn encrypt_decrypt_round_trip_with_x25519_identity() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("store.age");
        let (identity, recipient) = fresh_identity_pair();
        let plaintext = "top secret payload\nwith two lines";

        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        encrypt(plaintext, &path, &recipients).unwrap();

        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        let decrypted =
            pasejo_store::decrypt_bytes(&read_encrypted(&path).unwrap(), &identities).unwrap();
        assert_eq!(decrypted.as_str(), plaintext);
    }

    #[test]
    fn encrypt_overwrites_existing_store_file_atomically() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("store.age");
        let (identity, recipient) = fresh_identity_pair();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];

        encrypt("first", &path, &recipients).unwrap();
        encrypt("second", &path, &recipients).unwrap();

        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
        let decrypted =
            pasejo_store::decrypt_bytes(&read_encrypted(&path).unwrap(), &identities).unwrap();
        assert_eq!(decrypted.as_str(), "second");
    }

    #[cfg(unix)]
    #[test]
    fn encrypted_store_file_is_0600_on_unix() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("store.age");
        let (_identity, recipient) = fresh_identity_pair();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        encrypt("payload", &path, &recipients).unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
