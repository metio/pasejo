// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Encryption to age's tagged recipients (`age1tag1…`, `age1tagpq1…`) with
//! the first version of their stanzas, `p256tag` and `mlkem768p256tag`.
//!
//! Tagged recipients belong to hardware plugins (age-plugin-tpm,
//! age-plugin-se, age-plugin-yubikey), and only the plugin decrypts. The age
//! crate writes the second version of the stanzas (`p256tagv2`,
//! `mlkem768p256tagv2`), which a plugin built before that version ignores,
//! so a store written with it would no longer open with such a plugin.
//! Every plugin that reads tagged stanzas at all reads the first version, so
//! we write that one. The stanzas follow `src/native/tag.rs` and
//! `src/native/tagpq.rs` of age 0.12.1, the C2SP age specification's
//! `p256tag` and `mlkem768p256tag` recipient types.

use std::collections::HashSet;

use age::{EncryptError, Recipient};
use age_core::format::{FileKey, Stanza};
use age_core::primitives::hpke_seal;
use age_core::secrecy::ExposeSecret;
use base64::Engine;
use base64::prelude::BASE64_STANDARD_NO_PAD;
use hkdf::Hkdf;
use hpke::{Deserializable, Serializable};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rand::rand_core::UnwrapErr;
use rand::rngs::SysRng;
use sha2::{Digest, Sha256};

/// The human-readable part of non-hybrid tagged recipients.
pub const TAG_RECIPIENT_PREFIX: &str = "age1tag";
/// The human-readable part of hybrid post-quantum tagged recipients.
pub const TAGPQ_RECIPIENT_PREFIX: &str = "age1tagpq";

const P256TAG_STANZA: &str = "p256tag";
const P256TAG_SALT: &str = "age-encryption.org/p256tag";
const MLKEM768P256TAG_STANZA: &str = "mlkem768p256tag";
const MLKEM768P256TAG_SALT: &str = "age-encryption.org/mlkem768p256tag";

/// The length of an ML-KEM-768 encapsulation key, which the hybrid public
/// key carries before its uncompressed P-256 point.
const MLKEM768_PUBLIC_KEY_BYTES: usize = 1184;

type P256Kem = hpke::kem::DhP256HkdfSha256;
type HybridKem = hpke::kem::MlKem768P256;

/// The `postquantum` label age gives hybrid recipients, so that age refuses
/// to combine them with recipients a quantum computer could break.
fn post_quantum_label() -> HashSet<String> {
    HashSet::from([String::from("postquantum")])
}

/// The four-byte tag of a first-version stanza: HKDF-Extract with the
/// stanza's salt over the encapsulated key and the first four bytes of the
/// SHA-256 of the recipient's P-256 point.
fn stanza_tag(enc: &[u8], point: &[u8], salt: &str) -> [u8; 4] {
    let mut ikm = enc.to_vec();
    ikm.extend_from_slice(&Sha256::digest(point)[..4]);
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt.as_bytes()), &ikm);
    let mut tag = [0; 4];
    tag.copy_from_slice(&prk[..4]);
    tag
}

fn stanza(tag: &str, salt: &str, point: &[u8], enc: &[u8], body: Vec<u8>) -> Stanza {
    Stanza {
        tag: tag.to_owned(),
        args: vec![
            BASE64_STANDARD_NO_PAD.encode(stanza_tag(enc, point, salt)),
            BASE64_STANDARD_NO_PAD.encode(enc),
        ],
        body,
    }
}

/// The bytes of a Bech32 string whose human-readable part is exactly
/// `prefix`, in lowercase as age writes recipients. age's decoder is used
/// because hybrid recipients exceed the length limit of plain Bech32.
fn decode(text: &str, prefix: &str) -> Option<Vec<u8>> {
    age_core::primitives::bech32_decode(
        text,
        |_| (),
        |hrp| (hrp.as_str() == prefix).then_some(()).ok_or(()),
        |_, bytes| Ok(bytes.collect()),
    )
    .ok()
}

/// An `age1tag1…` recipient: a compressed P-256 public key.
#[derive(Clone)]
pub struct TagRecipient {
    compressed: Vec<u8>,
    public: <P256Kem as hpke::Kem>::PublicKey,
}

impl TagRecipient {
    /// Parses an `age1tag1…` recipient. Returns `None` for another prefix, a
    /// bad checksum, or bytes that are not a compressed point on the curve.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let compressed = decode(text, TAG_RECIPIENT_PREFIX)?;
        if compressed.len() != 33 {
            return None;
        }
        let point = p256::PublicKey::from_sec1_bytes(&compressed).ok()?;
        let public =
            <P256Kem as hpke::Kem>::PublicKey::from_bytes(point.to_encoded_point(false).as_bytes())
                .ok()?;
        Some(Self { compressed, public })
    }
}

impl Recipient for TagRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, body) = hpke_seal::<P256Kem, _>(
            &self.public,
            P256TAG_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );
        let stanza = stanza(
            P256TAG_STANZA,
            P256TAG_SALT,
            &self.compressed,
            &enc.to_bytes(),
            body,
        );
        Ok((vec![stanza], HashSet::new()))
    }
}

/// An `age1tagpq1…` recipient: an ML-KEM-768 encapsulation key followed by
/// an uncompressed P-256 public key.
#[derive(Clone)]
pub struct TagPqRecipient(<HybridKem as hpke::Kem>::PublicKey);

impl TagPqRecipient {
    /// Parses an `age1tagpq1…` recipient. Returns `None` for another
    /// prefix, a bad checksum, or bytes that are not a hybrid public key.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let bytes = decode(text, TAGPQ_RECIPIENT_PREFIX)?;
        <HybridKem as hpke::Kem>::PublicKey::from_bytes(&bytes)
            .ok()
            .map(Self)
    }
}

impl Recipient for TagPqRecipient {
    fn wrap_file_key(
        &self,
        file_key: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), EncryptError> {
        let (enc, body) = hpke_seal::<HybridKem, _>(
            &self.0,
            MLKEM768P256TAG_SALT.as_bytes(),
            file_key.expose_secret(),
            &mut UnwrapErr(SysRng),
        );
        let public = self.0.to_bytes();
        let stanza = stanza(
            MLKEM768P256TAG_STANZA,
            MLKEM768P256TAG_SALT,
            &public[MLKEM768_PUBLIC_KEY_BYTES..],
            &enc.to_bytes(),
            body,
        );
        Ok((vec![stanza], post_quantum_label()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Write};

    use age::{DecryptError, Identity};
    use age_core::primitives::{bech32_encode, hpke_open};
    use hmac::{Hmac, Mac};
    use hpke::Kem as _;

    use super::*;

    /// The stanza a test identity accepts and the parts of its public key.
    struct Scheme {
        stanza: &'static str,
        salt: &'static str,
        enc_bytes: usize,
    }

    const P256TAG: Scheme = Scheme {
        stanza: P256TAG_STANZA,
        salt: P256TAG_SALT,
        enc_bytes: 65,
    };

    const MLKEM768P256TAG: Scheme = Scheme {
        stanza: MLKEM768P256TAG_STANZA,
        salt: MLKEM768P256TAG_SALT,
        enc_bytes: 1153,
    };

    /// Unwraps first-version stanzas with an HPKE private key, as a
    /// hardware plugin does with the key it holds. The tag is computed as
    /// HMAC, independently of [`stanza_tag`].
    struct TestIdentity<K: hpke::Kem> {
        scheme: Scheme,
        private: K::PrivateKey,
        point: Vec<u8>,
    }

    impl<K: hpke::Kem> TestIdentity<K> {
        fn expected_tag(&self, enc: &[u8]) -> Vec<u8> {
            let mut mac = Hmac::<Sha256>::new_from_slice(self.scheme.salt.as_bytes()).unwrap();
            mac.update(enc);
            mac.update(&Sha256::digest(&self.point)[..4]);
            mac.finalize().into_bytes()[..4].to_vec()
        }
    }

    impl<K: hpke::Kem> Identity for TestIdentity<K> {
        fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, DecryptError>> {
            if stanza.tag != self.scheme.stanza {
                return None;
            }
            let tag = BASE64_STANDARD_NO_PAD.decode(&stanza.args[0]).unwrap();
            let enc = BASE64_STANDARD_NO_PAD.decode(&stanza.args[1]).unwrap();
            assert_eq!(enc.len(), self.scheme.enc_bytes);
            if tag != self.expected_tag(&enc) {
                return None;
            }
            let enc = K::EncappedKey::from_bytes(&enc).unwrap();
            Some(
                hpke_open::<K>(
                    &enc,
                    &self.private,
                    self.scheme.salt.as_bytes(),
                    &stanza.body,
                )
                .map(|plain| {
                    FileKey::init_with_mut(|key| key.copy_from_slice(plain.expose_secret()))
                })
                .map_err(|_| DecryptError::DecryptionFailed),
            )
        }
    }

    fn tag_pair() -> (TestIdentity<P256Kem>, String) {
        let (private, public) = P256Kem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        let compressed = p256::PublicKey::from_sec1_bytes(&public.to_bytes())
            .unwrap()
            .to_encoded_point(true)
            .as_bytes()
            .to_vec();
        let text = bech32_encode(
            bech32::Hrp::parse(TAG_RECIPIENT_PREFIX).unwrap(),
            &compressed,
        );
        let identity = TestIdentity {
            scheme: P256TAG,
            private,
            point: compressed,
        };
        (identity, text)
    }

    fn tagpq_pair() -> (TestIdentity<HybridKem>, String) {
        let (private, public) = HybridKem::gen_keypair_with_rng(&mut UnwrapErr(SysRng));
        let bytes = public.to_bytes().to_vec();
        let text = bech32_encode(bech32::Hrp::parse(TAGPQ_RECIPIENT_PREFIX).unwrap(), &bytes);
        let identity = TestIdentity {
            scheme: MLKEM768P256TAG,
            private,
            point: bytes[MLKEM768_PUBLIC_KEY_BYTES..].to_vec(),
        };
        (identity, text)
    }

    fn encrypt(recipient: &dyn Recipient, plain: &[u8]) -> Vec<u8> {
        let encryptor = age::Encryptor::with_recipients(std::iter::once(recipient)).unwrap();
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
    fn a_tag_recipient_writes_a_p256tag_stanza_its_key_opens() {
        let (identity, text) = tag_pair();
        let recipient = TagRecipient::parse(&text).unwrap();
        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
        assert!(labels.is_empty());
        assert_eq!(stanzas.len(), 1);
        assert_eq!(stanzas[0].tag, "p256tag");
        let encrypted = encrypt(&recipient, b"hunter2");
        assert_eq!(decrypt(&identity, &encrypted).unwrap(), b"hunter2");
    }

    #[test]
    fn a_tagpq_recipient_writes_a_post_quantum_mlkem768p256tag_stanza_its_key_opens() {
        let (identity, text) = tagpq_pair();
        let recipient = TagPqRecipient::parse(&text).unwrap();
        let file_key = FileKey::new(Box::new([7; 16]));
        let (stanzas, labels) = recipient.wrap_file_key(&file_key).unwrap();
        assert_eq!(labels, post_quantum_label());
        assert_eq!(stanzas.len(), 1);
        assert_eq!(stanzas[0].tag, "mlkem768p256tag");
        let encrypted = encrypt(&recipient, b"hunter2");
        assert_eq!(decrypt(&identity, &encrypted).unwrap(), b"hunter2");
    }

    #[test]
    fn another_key_does_not_open_it() {
        let (_, text) = tag_pair();
        let (other, _) = tag_pair();
        let encrypted = encrypt(&TagRecipient::parse(&text).unwrap(), b"hunter2");
        assert!(decrypt(&other, &encrypted).is_err());
    }

    #[test]
    fn the_age_crate_reads_the_same_recipients() {
        let (_, tag) = tag_pair();
        let (_, tagpq) = tagpq_pair();
        #[allow(deprecated)]
        let parsed = tag.parse::<age::tag::Recipient>();
        assert_eq!(parsed.unwrap().to_string(), tag);
        assert_eq!(
            tagpq.parse::<age::tagpq::Recipient>().unwrap().to_string(),
            tagpq
        );
    }

    #[test]
    fn the_c2sp_example_recipient_parses() {
        assert!(
            TagRecipient::parse(
                "age1tag1qt8lw0ual6avlwmwatk888yqnmdamm7xfd0wak53ut6elz5c4swx2yqdj4e"
            )
            .is_some()
        );
    }

    #[test]
    fn other_recipients_are_not_tagged() {
        let (_, tag) = tag_pair();
        let (_, tagpq) = tagpq_pair();
        assert!(TagRecipient::parse(&tagpq).is_none());
        assert!(TagPqRecipient::parse(&tag).is_none());
        assert!(TagRecipient::parse(&tag.to_uppercase()).is_none());
        assert!(
            TagRecipient::parse("age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p")
                .is_none()
        );
        assert!(TagRecipient::parse("not a recipient").is_none());
    }
}
