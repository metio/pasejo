// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Encryption to `age-plugin-yubikey` recipients (`age1yubikey1…`) without
//! the plugin.
//!
//! The plugin's `piv-p256` stanza wraps the file key with an
//! ephemeral P-256 key agreement against the recipient's public key, so
//! writing needs neither the plugin binary nor the token; only unwrapping
//! does. The format follows `src/format.rs` and `src/p256.rs` of
//! age-plugin-yubikey 0.5.0.

use std::collections::HashSet;

use age::{EncryptError, Recipient};
use age_core::format::{FileKey, Stanza};
use age_core::primitives::{aead_encrypt, hkdf};
use age_core::secrecy::ExposeSecret;
use base64::Engine;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::rand_core::OsRng;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey};
use sha2::{Digest, Sha256};

/// The human-readable part of the plugin's recipients.
pub const RECIPIENT_PREFIX: &str = "age1yubikey";

/// The stanza type, also the HKDF label.
const STANZA_TAG: &str = "piv-p256";

const TAG_BYTES: usize = 4;

/// The P-256 public key of a token slot, as `age-plugin-yubikey` encodes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YubiKeyRecipient(PublicKey);

impl YubiKeyRecipient {
    /// Parses an `age1yubikey1…` recipient. Returns `None` for another
    /// prefix, a bad checksum, or bytes that are not a compressed point on
    /// the curve.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let (hrp, bytes) = bech32::decode(text).ok()?;
        if !hrp.as_str().eq_ignore_ascii_case(RECIPIENT_PREFIX) {
            return None;
        }
        let encoded = EncodedPoint::from_bytes(&bytes).ok()?;
        if !encoded.is_compressed() {
            return None;
        }
        Option::from(PublicKey::from_encoded_point(&encoded)).map(Self)
    }

    /// The recipient for a P-256 public key.
    #[must_use]
    pub const fn from_public_key(key: PublicKey) -> Self {
        Self(key)
    }

    fn compressed(&self) -> EncodedPoint {
        self.0.to_encoded_point(true)
    }

    /// The first bytes of the SHA-256 of the compressed key, which lets the
    /// plugin pick the matching slot without trying each one.
    fn tag(&self) -> [u8; TAG_BYTES] {
        let digest = Sha256::digest(self.compressed().as_bytes());
        let mut tag = [0; TAG_BYTES];
        tag.copy_from_slice(&digest[..TAG_BYTES]);
        tag
    }
}

impl std::fmt::Display for YubiKeyRecipient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let hrp = bech32::Hrp::parse(RECIPIENT_PREFIX).map_err(|_| std::fmt::Error)?;
        let text = bech32::encode::<bech32::Bech32>(hrp, self.compressed().as_bytes())
            .map_err(|_| std::fmt::Error)?;
        formatter.write_str(&text)
    }
}

impl Recipient for YubiKeyRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let ephemeral = EphemeralSecret::random(&mut OsRng);
        let ephemeral_public = ephemeral.public_key().to_encoded_point(true);
        let shared = ephemeral.diffie_hellman(&self.0);
        let mut salt = ephemeral_public.as_bytes().to_vec();
        salt.extend_from_slice(self.compressed().as_bytes());
        let key = hkdf(
            &salt,
            STANZA_TAG.as_bytes(),
            shared.raw_secret_bytes().as_slice(),
        );
        let stanza = Stanza {
            tag: STANZA_TAG.to_owned(),
            args: vec![
                BASE64_STANDARD_NO_PAD.encode(self.tag()),
                BASE64_STANDARD_NO_PAD.encode(ephemeral_public.as_bytes()),
            ],
            body: aead_encrypt(&key, file_key.expose_secret()),
        };
        Ok((vec![stanza], HashSet::new()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Write};

    use age::{DecryptError, Identity};
    use age_core::primitives::aead_decrypt;
    use p256::SecretKey;

    use super::*;

    /// Unwraps `piv-p256` stanzas with a P-256 secret key, as the plugin
    /// does with the key in the token's slot.
    struct Slot(SecretKey);

    impl Identity for Slot {
        fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
            if stanza.tag != STANZA_TAG {
                return None;
            }
            let recipient = YubiKeyRecipient(self.0.public_key());
            let tag = BASE64_STANDARD_NO_PAD.decode(&stanza.args[0]).ok()?;
            if tag != recipient.tag() {
                return None;
            }
            let ephemeral_bytes = BASE64_STANDARD_NO_PAD.decode(&stanza.args[1]).ok()?;
            let ephemeral = PublicKey::from_sec1_bytes(&ephemeral_bytes).ok()?;
            let shared =
                p256::ecdh::diffie_hellman(self.0.to_nonzero_scalar(), ephemeral.as_affine());
            let mut salt = ephemeral_bytes;
            salt.extend_from_slice(recipient.compressed().as_bytes());
            let key = hkdf(
                &salt,
                STANZA_TAG.as_bytes(),
                shared.raw_secret_bytes().as_slice(),
            );
            Some(
                aead_decrypt(&key, 16, &stanza.body)
                    .map(|plain| {
                        FileKey::init_with_mut(|file_key| {
                            file_key.copy_from_slice(plain.expose_secret())
                        })
                    })
                    .map_err(|_| DecryptError::DecryptionFailed),
            )
        }
    }

    fn encrypt(recipient: &YubiKeyRecipient, plain: &[u8]) -> Vec<u8> {
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(recipient as &dyn Recipient)).unwrap();
        let mut out = vec![];
        let mut writer = encryptor.wrap_output(&mut out).unwrap();
        writer.write_all(plain).unwrap();
        writer.finish().unwrap();
        out
    }

    fn decrypt(identity: &dyn Identity, encrypted: &[u8]) -> Result<Vec<u8>, DecryptError> {
        let decryptor = age::Decryptor::new_buffered(encrypted)?;
        let mut reader = decryptor.decrypt(std::iter::once(identity))?;
        let mut plain = vec![];
        reader.read_to_end(&mut plain).unwrap();
        Ok(plain)
    }

    #[test]
    fn a_wrapped_file_key_opens_with_the_slot_key() {
        let slot = Slot(SecretKey::random(&mut OsRng));
        let recipient = YubiKeyRecipient::from_public_key(slot.0.public_key());
        let encrypted = encrypt(&recipient, b"hunter2");
        assert_eq!(decrypt(&slot, &encrypted).unwrap(), b"hunter2");
    }

    #[test]
    fn another_slot_cannot_open_it() {
        let recipient =
            YubiKeyRecipient::from_public_key(SecretKey::random(&mut OsRng).public_key());
        let encrypted = encrypt(&recipient, b"hunter2");
        let other = Slot(SecretKey::random(&mut OsRng));
        assert!(decrypt(&other, &encrypted).is_err());
    }

    #[test]
    fn the_stanza_has_the_plugins_shape() {
        let recipient =
            YubiKeyRecipient::from_public_key(SecretKey::random(&mut OsRng).public_key());
        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
        assert!(labels.is_empty());
        let [stanza] = stanzas.as_slice() else {
            panic!("one stanza")
        };
        assert_eq!(stanza.tag, "piv-p256");
        assert_eq!(stanza.args[0].len(), 6, "4 bytes, unpadded base64");
        assert_eq!(
            stanza.args[1].len(),
            44,
            "a 33-byte compressed point, unpadded base64"
        );
        assert_eq!(stanza.body.len(), 32, "16-byte file key and 16-byte tag");
    }

    #[test]
    fn recipients_round_trip_through_their_text() {
        let recipient =
            YubiKeyRecipient::from_public_key(SecretKey::random(&mut OsRng).public_key());
        let text = recipient.to_string();
        assert!(text.starts_with("age1yubikey1"), "{text}");
        assert_eq!(YubiKeyRecipient::parse(&text), Some(recipient));
    }

    #[test]
    fn other_recipients_are_not_yubikeys() {
        assert_eq!(
            YubiKeyRecipient::parse(
                "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
            ),
            None
        );
        assert_eq!(YubiKeyRecipient::parse("not a recipient"), None);
    }
}
