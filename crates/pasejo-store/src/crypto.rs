// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::{Read, Write};

use age::{Decryptor, Encryptor, Identity, Recipient};
use zeroize::Zeroizing;

use crate::{Error, PasswordStore};

/// Encrypts `plaintext` to every recipient and returns the binary age file.
/// The recipients may be of any kind the caller can build, plugin recipients
/// included.
///
/// # Errors
///
/// Returns [`Error::Encrypt`] when the recipients cannot be combined (none,
/// or a mix age refuses) or one of them fails to wrap the file key.
pub fn encrypt(
    plaintext: &str,
    recipients: &[Box<dyn Recipient + Send>],
) -> Result<Vec<u8>, Error> {
    let encryptor =
        Encryptor::with_recipients(recipients.iter().map(|r| r.as_ref() as &dyn Recipient))?;
    let mut encrypted = vec![];
    let mut writer = encryptor.wrap_output(&mut encrypted)?;
    writer.write_all(plaintext.as_bytes())?;
    writer.finish()?;
    Ok(encrypted)
}

/// Encrypts the TOML form of `store` to every recipient and returns the
/// bytes of the store file.
///
/// # Errors
///
/// Returns [`Error::Serialize`] when the store cannot be serialized, and the
/// errors of [`encrypt`].
pub fn encrypt_store(
    store: &PasswordStore,
    recipients: &[Box<dyn Recipient + Send>],
) -> Result<Vec<u8>, Error> {
    encrypt(&store.to_toml()?, recipients)
}

/// Decrypts an age file with the given identities.
///
/// Returns the decrypted store body wrapped in `Zeroizing` so the
/// plaintext — the entire store: every secret, recipient, and OTP seed —
/// is scrubbed from memory when the caller is done with it rather than
/// lingering in a freed heap page. `String::from_utf8` reuses the
/// `decrypted` buffer's allocation in place, so the bytes the caller
/// reads are exactly the bytes the `Zeroizing<String>` owns and clears;
/// on invalid UTF-8 the recovered buffer is scrubbed before returning.
///
/// # Errors
///
/// Returns [`Error::Decrypt`] when `encrypted` is not an age file or no
/// identity unwraps its file key, [`Error::Io`] when the payload is
/// damaged, and [`Error::Utf8`] when the plaintext is not UTF-8.
pub fn decrypt_bytes(
    encrypted: &[u8],
    identities: &[Box<dyn Identity>],
) -> Result<Zeroizing<String>, Error> {
    let decryptor = Decryptor::new_buffered(encrypted)?;
    let reader = decryptor.decrypt(identities.iter().map(std::ops::Deref::deref))?;
    let mut decrypted = read_plaintext(reader, encrypted.len())?;
    match String::from_utf8(std::mem::take(&mut *decrypted)) {
        Ok(text) => Ok(Zeroizing::new(text)),
        Err(error) => {
            let utf8_error = error.utf8_error();
            drop(Zeroizing::new(error.into_bytes()));
            Err(utf8_error.into())
        }
    }
}

/// Decrypts the bytes of a store file and reads the store.
///
/// # Errors
///
/// Returns the errors of [`decrypt_bytes`], and [`Error::Deserialize`] when
/// the plaintext is not a store.
pub fn decrypt_store(
    encrypted: &[u8],
    identities: &[Box<dyn Identity>],
) -> Result<PasswordStore, Error> {
    PasswordStore::from_toml(&decrypt_bytes(encrypted, identities)?)
}

/// Reads the whole plaintext into a buffer of `capacity` bytes. Passing the
/// ciphertext length keeps `read_to_end` from ever reallocating, because an
/// age plaintext is always shorter than its ciphertext, so no freed
/// intermediate buffer is left holding a prefix of the store.
fn read_plaintext(mut reader: impl Read, capacity: usize) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut plaintext = Zeroizing::new(Vec::with_capacity(capacity));
    reader.read_to_end(&mut plaintext)?;
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use age::x25519;

    use super::*;
    use crate::recipient::{ParsedRecipient, parse_recipient};

    fn fresh_identity_pair() -> (x25519::Identity, x25519::Recipient) {
        let identity = x25519::Identity::generate();
        let recipient = identity.to_public();
        (identity, recipient)
    }

    fn store() -> PasswordStore {
        let mut store = PasswordStore::default();
        store
            .secrets
            .insert(String::from("mail"), String::from("hunter2\nuser: alice"));
        store
    }

    #[test]
    fn encrypt_decrypt_round_trip_with_x25519_identity() {
        let (identity, recipient) = fresh_identity_pair();
        let plaintext = "top secret payload\nwith two lines";

        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        let encrypted = encrypt(plaintext, &recipients).unwrap();

        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        let decrypted = decrypt_bytes(&encrypted, &identities).unwrap();
        assert_eq!(decrypted.as_str(), plaintext);
    }

    #[test]
    fn store_round_trips_through_encryption() {
        let (identity, recipient) = fresh_identity_pair();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        let encrypted = encrypt_store(&store(), &recipients).unwrap();

        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        let decrypted = decrypt_store(&encrypted, &identities).unwrap();
        assert_eq!(decrypted.secrets, store().secrets);
        assert_eq!(
            decrypt_bytes(&encrypted, &identities).unwrap().as_str(),
            store().to_toml().unwrap().as_str()
        );
    }

    #[test]
    fn store_encrypted_to_an_ssh_recipient_decrypts_with_its_key() {
        use ssh_key::rand_core::OsRng;
        use ssh_key::{Algorithm, LineEnding, PrivateKey};

        let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let public = key.public_key().to_openssh().unwrap();
        let key = key.to_openssh(LineEnding::default()).unwrap();
        let ParsedRecipient::Supported(recipient) = parse_recipient(&public).unwrap() else {
            panic!("an ssh-ed25519 key is a supported recipient");
        };
        let encrypted = encrypt_store(&store(), &[recipient]).unwrap();

        let identity = age::ssh::Identity::from_buffer(key.as_bytes(), None).unwrap();
        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        assert_eq!(
            decrypt_store(&encrypted, &identities).unwrap().secrets,
            store().secrets
        );
    }

    #[test]
    fn decrypt_with_a_foreign_identity_reports_no_matching_keys() {
        let (_, recipient) = fresh_identity_pair();
        let (stranger, _) = fresh_identity_pair();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        let encrypted = encrypt_store(&store(), &recipients).unwrap();

        let identities: Vec<Box<dyn Identity>> = vec![Box::new(stranger)];
        assert!(matches!(
            decrypt_store(&encrypted, &identities),
            Err(Error::Decrypt(age::DecryptError::NoMatchingKeys))
        ));
    }

    #[test]
    fn encrypt_without_recipients_fails() {
        assert!(matches!(encrypt("payload", &[]), Err(Error::Encrypt(_))));
    }

    #[test]
    fn read_plaintext_fills_the_ciphertext_sized_buffer_without_reallocating() {
        let (identity, recipient) = fresh_identity_pair();
        let recipients: Vec<Box<dyn Recipient + Send>> = vec![Box::new(recipient)];
        let plaintext = "x".repeat(100 * 1024);
        let encrypted = encrypt(&plaintext, &recipients).unwrap();

        let decryptor = Decryptor::new_buffered(&encrypted[..]).unwrap();
        let identities: Vec<Box<dyn Identity>> = vec![Box::new(identity)];
        let reader = decryptor
            .decrypt(identities.iter().map(std::ops::Deref::deref))
            .unwrap();
        let decrypted = read_plaintext(reader, encrypted.len()).unwrap();

        assert_eq!(decrypted.as_slice(), plaintext.as_bytes());
        assert_eq!(decrypted.capacity(), encrypted.len());
    }
}
