// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The device's post-quantum age identity: an X-Wing key
//! (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem) behind
//! [`KeyEncapsulation`], so the private halves stay wherever the platform
//! keeps them.
//!
//! Encryptors read only the public key `pk_M || pk_X`, so every key behind
//! the seam is an ordinary `age1pq1…` recipient to age, the CLI and the
//! server. Three keys fit behind it:
//!
//! - [`software_xwing`]: a 32-byte X-Wing seed the app seals, expanded as the
//!   draft's key generation does. Its identity is age's own
//!   `AGE-SECRET-KEY-PQ-1…`.
//! - [`split_xwing`]: the X25519 half in the platform key store, behind
//!   [`KeyAgreement`], and the ML-KEM-768 half from a 64-byte seed the app
//!   seals. Decapsulation computes the draft's combiner from the two halves;
//!   only the key generation differs, so the private key has no seed form and
//!   cannot be exported, which a key store key cannot be anyway.
//! - A platform's own X-Wing key, such as one in a secure element, which the
//!   app implements [`KeyEncapsulation`] over directly.

use std::sync::{Arc, Mutex};

use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
use age_core::primitives::hpke_open;
use age_core::secrecy::ExposeSecret;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use hpke::kem::{SharedSecret, XWingRejectNonContrib};
use hpke::{Deserializable, HpkeError, Kem, Serializable};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{Ciphertext, MlKem768, Seed};
use pasejo_protocol::attestation::requirement::xwing_challenge;
use rand_core::{OsRng, RngCore};
use sha3::{Digest, Sha3_256};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

use crate::error::MobileError;
use crate::keys::KeyAgreement;

/// The stanza age writes for `age1pq1…` recipients.
const STANZA_TAG: &str = "mlkem768x25519";
/// The HPKE info string of that stanza.
const STANZA_SALT: &[u8] = b"age-encryption.org/mlkem768x25519";
/// The X-Wing label, `\.//^\`.
const XWING_LABEL: &[u8] = b"\\.//^\\";

const PUBLIC_KEY_BYTES: usize = 1216;
const MLKEM_PUBLIC_KEY_BYTES: usize = 1184;
const CIPHERTEXT_BYTES: usize = 1120;
const MLKEM_CIPHERTEXT_BYTES: usize = 1088;
const SHARED_SECRET_BYTES: usize = 32;
const MLKEM_SEED_BYTES: usize = 64;
const XWING_SEED_BYTES: usize = 32;

/// The device's X-Wing key, the post-quantum age identity store keys are
/// wrapped to.
#[uniffi::export(with_foreign)]
pub trait KeyEncapsulation: Send + Sync {
    /// The 1216-byte X-Wing public key: the ML-KEM-768 encapsulation key
    /// followed by the X25519 public key.
    fn public_key(&self) -> Vec<u8>;

    /// The 32-byte X-Wing shared secret of a 1120-byte ciphertext: the
    /// ML-KEM-768 ciphertext followed by the X25519 share.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot decapsulate now, for example because the
    /// person has not authenticated, and for a ciphertext whose X25519
    /// share gives an all-zero secret.
    fn decapsulate(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, MobileError>;
}

/// A software X-Wing key, expanded from its seed as the draft does.
struct SoftwareXWing {
    private: <XWingRejectNonContrib as Kem>::PrivateKey,
    public: Vec<u8>,
}

impl KeyEncapsulation for SoftwareXWing {
    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }

    fn decapsulate(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, MobileError> {
        let encapped = <XWingRejectNonContrib as Kem>::EncappedKey::from_bytes(&ciphertext)
            .map_err(|_| MobileError::key("the ciphertext is not an X-Wing ciphertext"))?;
        XWingRejectNonContrib::decap(&self.private, None, &encapped)
            .map(|secret| secret.0.to_vec())
            .map_err(|_| MobileError::key("the X25519 share is not contributory"))
    }
}

/// An X-Wing key whose X25519 half sits in the platform key store and
/// whose ML-KEM-768 half is expanded from a seed.
struct SplitXWing {
    agreement: Arc<dyn KeyAgreement>,
    mlkem: ml_kem::DecapsulationKey<MlKem768>,
    public: Vec<u8>,
}

impl KeyEncapsulation for SplitXWing {
    fn public_key(&self) -> Vec<u8> {
        self.public.clone()
    }

    fn decapsulate(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, MobileError> {
        if ciphertext.len() != CIPHERTEXT_BYTES {
            return Err(MobileError::key(
                "the ciphertext is not an X-Wing ciphertext",
            ));
        }
        let (ct_m, ct_x) = ciphertext.split_at(MLKEM_CIPHERTEXT_BYTES);
        let ct_m = Ciphertext::<MlKem768>::try_from(ct_m)
            .map_err(|_| MobileError::key("the ciphertext is not an X-Wing ciphertext"))?;
        let ss_x = Zeroizing::new(self.agreement.agree(ct_x.to_vec())?);
        if ss_x.len() != SHARED_SECRET_BYTES {
            return Err(MobileError::key("the shared secret is not 32 bytes"));
        }
        // age rejects an all-zero X25519 secret (XWingRejectNonContrib), so
        // a low-order share is refused here as well.
        if ss_x.iter().all(|byte| *byte == 0) {
            return Err(MobileError::key("the X25519 share is not contributory"));
        }
        let ss_m = Zeroizing::new(self.mlkem.decapsulate(&ct_m));
        Ok(combiner(
            &ss_m,
            &ss_x,
            ct_x,
            &self.public[MLKEM_PUBLIC_KEY_BYTES..],
        ))
    }
}

/// `Combiner(ss_M, ss_X, ct_X, pk_X)` of the X-Wing draft: SHA3-256 over
/// the two secrets, the X25519 share and public key, and the label.
fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Vec<u8> {
    let mut hash = Sha3_256::new();
    hash.update(ss_m);
    hash.update(ss_x);
    hash.update(ct_x);
    hash.update(pk_x);
    hash.update(XWING_LABEL);
    hash.finalize().to_vec()
}

/// An X-Wing key over a 32-byte seed the app unsealed. The seed is copied
/// into the key and the argument wiped.
///
/// # Errors
///
/// Fails when the seed is not 32 bytes.
#[uniffi::export]
pub fn software_xwing(seed: Vec<u8>) -> Result<Arc<dyn KeyEncapsulation>, MobileError> {
    let seed = Zeroizing::new(seed);
    if seed.len() != XWING_SEED_BYTES {
        return Err(MobileError::key("the seed is not 32 bytes"));
    }
    let private = <XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(&seed)
        .map_err(|_| MobileError::key("the seed is not 32 bytes"))?;
    let public = XWingRejectNonContrib::sk_to_pk(&private)
        .to_bytes()
        .to_vec();
    Ok(Arc::new(SoftwareXWing { private, public }))
}

/// The ML-KEM-768 key of a 64-byte seed, whose argument is wiped.
fn mlkem_key(seed: Vec<u8>) -> Result<ml_kem::DecapsulationKey<MlKem768>, MobileError> {
    let seed = Zeroizing::new(seed);
    let seed = Seed::try_from(seed.as_slice())
        .map_err(|_| MobileError::key("the ML-KEM seed is not 64 bytes"))?;
    Ok(ml_kem::DecapsulationKey::<MlKem768>::from_seed(seed))
}

/// An X-Wing key from the platform's X25519 key `agreement` and a 64-byte
/// ML-KEM-768 seed the app unsealed. The seed is copied into the key and
/// the argument wiped.
///
/// # Errors
///
/// Fails when the seed is not 64 bytes or the agreement key's public key is
/// not 32 bytes.
#[uniffi::export]
pub fn split_xwing(
    agreement: Arc<dyn KeyAgreement>,
    mlkem_seed: Vec<u8>,
) -> Result<Arc<dyn KeyEncapsulation>, MobileError> {
    let mlkem = mlkem_key(mlkem_seed)?;
    let pk_x = agreement.public_key();
    if pk_x.len() != SHARED_SECRET_BYTES {
        return Err(MobileError::key("the public key is not 32 bytes"));
    }
    let mut public = mlkem.encapsulation_key().to_bytes().to_vec();
    public.extend_from_slice(&pk_x);
    Ok(Arc::new(SplitXWing {
        agreement,
        mlkem,
        public,
    }))
}

/// The attestation challenge that binds the ML-KEM-768 half of a split
/// X-Wing key to its X25519 half, from the 64-byte seed of the former.
///
/// An organization requiring an attestation accepts a [`split_xwing`] key
/// only when the key store generated its X25519 half with this challenge, so
/// generate the seed first and pass the result to
/// `setAttestationChallenge`. The argument is wiped.
///
/// # Errors
///
/// Fails when the seed is not 64 bytes.
#[uniffi::export]
pub fn xwing_attestation_challenge(mlkem_seed: Vec<u8>) -> Result<Vec<u8>, MobileError> {
    let mlkem = mlkem_key(mlkem_seed)?;
    Ok(xwing_challenge(&mlkem.encapsulation_key().to_bytes()).to_vec())
}

/// 64 random bytes from the operating system, a seed for the ML-KEM half
/// of [`split_xwing`].
#[uniffi::export]
#[must_use]
pub fn generate_mlkem_seed() -> Vec<u8> {
    let mut seed = vec![0; MLKEM_SEED_BYTES];
    OsRng.fill_bytes(&mut seed);
    seed
}

/// The age recipient (`age1pq1…`) of an X-Wing public key.
///
/// # Errors
///
/// Fails when the key is not an X-Wing public key.
// UniFFI passes arguments from the foreign side as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn pq_recipient(public_key: Vec<u8>) -> Result<String, MobileError> {
    if public_key.len() != PUBLIC_KEY_BYTES {
        return Err(MobileError::key("the public key is not 1216 bytes"));
    }
    <XWingRejectNonContrib as Kem>::PublicKey::from_bytes(&public_key)
        .map_err(|_| MobileError::key("the public key is not an X-Wing key"))?;
    let text =
        age_core::primitives::bech32_encode(bech32::Hrp::parse_unchecked("age1pq"), &public_key);
    text.parse::<age::pq::Recipient>()
        .map_err(|error| MobileError::key(error.to_string()))?;
    Ok(text)
}

/// The private-key handle of [`ForeignXWing`]: the key behind the seam and
/// the error of its last refused decapsulation, which HPKE cannot carry.
#[derive(Clone)]
struct Handle {
    key: Arc<dyn KeyEncapsulation>,
    failure: Arc<Mutex<Option<MobileError>>>,
}

impl ConstantTimeEq for Handle {
    fn ct_eq(&self, other: &Self) -> Choice {
        // A handle holds no key material; it compares by identity.
        Choice::from(u8::from(Arc::ptr_eq(&self.key, &other.key)))
    }
}

impl Serializable for Handle {
    type OutputSize = <<XWingRejectNonContrib as Kem>::PrivateKey as Serializable>::OutputSize;

    fn write_exact(&self, _: &mut [u8]) {
        unreachable!("HPKE never serializes the recipient's private key when opening")
    }
}

impl Deserializable for Handle {
    fn from_bytes(_: &[u8]) -> Result<Self, HpkeError> {
        Err(HpkeError::ValidationError)
    }
}

/// X-Wing as HPKE sees it, with decapsulation behind [`KeyEncapsulation`].
/// It only opens: age's HPKE seal never runs with this KEM.
struct ForeignXWing;

impl Kem for ForeignXWing {
    type PublicKey = <XWingRejectNonContrib as Kem>::PublicKey;
    type PrivateKey = Handle;
    type EncappedKey = <XWingRejectNonContrib as Kem>::EncappedKey;
    type NSecret = <XWingRejectNonContrib as Kem>::NSecret;
    const KEM_ID: u16 = XWingRejectNonContrib::KEM_ID;

    fn sk_to_pk(sk: &Handle) -> Self::PublicKey {
        // Public keys are checked in `XWingIdentity::new`.
        Self::PublicKey::from_bytes(&sk.key.public_key())
            .unwrap_or_else(|_| unreachable!("checked when the identity was built"))
    }

    fn derive_keypair(_: &[u8]) -> (Handle, Self::PublicKey) {
        unreachable!("keys behind the seam are never derived here")
    }

    fn decap(
        sk_recip: &Handle,
        _pk_sender_id: Option<&Self::PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        let secret = sk_recip
            .key
            .decapsulate(encapped_key.to_bytes().to_vec())
            .map_err(|error| {
                if let Ok(mut failure) = sk_recip.failure.lock() {
                    *failure = Some(error);
                }
                HpkeError::DecapError
            })?;
        let secret = Zeroizing::new(secret);
        if secret.len() != SHARED_SECRET_BYTES {
            return Err(HpkeError::DecapError);
        }
        let mut shared = SharedSecret::<Self>::default();
        shared.0.copy_from_slice(&secret);
        Ok(shared)
    }

    fn encap_with_rng(
        _: &Self::PublicKey,
        _: Option<(&Handle, &Self::PublicKey)>,
        _: &mut impl hpke::rand_core::CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        unreachable!("the device identity only opens")
    }
}

/// An age identity that unwraps `mlkem768x25519` stanzas (`age1pq1…`
/// recipients) through [`KeyEncapsulation`], exactly as age's native
/// post-quantum identity does.
pub struct XWingIdentity {
    handle: Handle,
}

impl XWingIdentity {
    /// # Errors
    ///
    /// Fails when the public key is not an X-Wing public key.
    pub fn new(key: Arc<dyn KeyEncapsulation>) -> Result<Self, MobileError> {
        pq_recipient(key.public_key())?;
        Ok(Self {
            handle: Handle {
                key,
                failure: Arc::new(Mutex::new(None)),
            },
        })
    }

    /// The `age1pq1…` recipient of this identity.
    ///
    /// # Errors
    ///
    /// Fails when the key's public key changed into something else.
    pub fn recipient(&self) -> Result<String, MobileError> {
        pq_recipient(self.handle.key.public_key())
    }

    /// The error of the last decapsulation the key refused.
    #[must_use]
    pub fn take_failure(&self) -> Option<MobileError> {
        self.handle
            .failure
            .lock()
            .ok()
            .and_then(|mut failure| failure.take())
    }
}

impl age::Identity for XWingIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        if stanza.tag != STANZA_TAG {
            return None;
        }
        // Valid and canonical stanzas only, as age's own identity accepts.
        let enc = match &stanza.args[..] {
            [arg] => match STANDARD_NO_PAD.decode(arg) {
                Ok(bytes)
                    if bytes.len() == CIPHERTEXT_BYTES
                        && STANDARD_NO_PAD.encode(&bytes) == *arg =>
                {
                    match <ForeignXWing as Kem>::EncappedKey::from_bytes(&bytes) {
                        Ok(enc) => enc,
                        Err(_) => return Some(Err(age::DecryptError::InvalidHeader)),
                    }
                }
                _ => return Some(Err(age::DecryptError::InvalidHeader)),
            },
            _ => return Some(Err(age::DecryptError::InvalidHeader)),
        };
        if stanza.body.len() != FILE_KEY_BYTES + 16 {
            return Some(Err(age::DecryptError::InvalidHeader));
        }
        match hpke_open::<ForeignXWing>(&enc, &self.handle, STANZA_SALT, &stanza.body) {
            // A refused decapsulation is this device's failure, not a
            // malformed file; the opening fails and the error is kept.
            Err(HpkeError::DecapError) => Some(Err(age::DecryptError::DecryptionFailed)),
            // The stanza belongs to another post-quantum recipient.
            Err(_) => None,
            Ok(plain) => Some(Ok(FileKey::init_with_mut(|file_key| {
                file_key.copy_from_slice(plain.expose_secret());
            }))),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::io::{Read, Write};

    use super::*;
    use crate::keys::{generate_secret, software_agreement};

    fn encrypt_to(recipient: &str, plain: &[u8]) -> Vec<u8> {
        let recipient = recipient.parse::<age::pq::Recipient>().unwrap();
        let encryptor =
            age::Encryptor::with_recipients(std::iter::once(&recipient as &dyn age::Recipient))
                .unwrap();
        let mut out = Vec::new();
        let mut writer = encryptor.wrap_output(&mut out).unwrap();
        writer.write_all(plain).unwrap();
        writer.finish().unwrap();
        out
    }

    fn decrypt_with(
        identity: &dyn age::Identity,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, age::DecryptError> {
        let decryptor = age::Decryptor::new(ciphertext)?;
        let mut reader = decryptor.decrypt(std::iter::once(identity))?;
        let mut plain = Vec::new();
        reader.read_to_end(&mut plain).unwrap();
        Ok(plain)
    }

    fn split() -> Arc<dyn KeyEncapsulation> {
        split_xwing(
            software_agreement(generate_secret()).unwrap(),
            generate_mlkem_seed(),
        )
        .unwrap()
    }

    struct Refusing(Vec<u8>);

    impl KeyAgreement for Refusing {
        fn public_key(&self) -> Vec<u8> {
            self.0.clone()
        }

        fn agree(&self, _share: Vec<u8>) -> Result<Vec<u8>, MobileError> {
            Err(MobileError::key("authentication required"))
        }
    }

    #[test]
    fn a_software_key_matches_the_identity_age_derives_from_the_same_seed() {
        let identity = age::pq::Identity::generate();
        let (_, bytes) = bech32::decode(identity.to_string().expose_secret()).unwrap();
        let key = software_xwing(bytes).unwrap();
        assert_eq!(
            pq_recipient(key.public_key()).unwrap(),
            identity.to_public().to_string()
        );
    }

    #[test]
    fn a_software_key_opens_what_age_encrypted() {
        let identity = XWingIdentity::new(software_xwing(generate_secret()).unwrap()).unwrap();
        let ciphertext = encrypt_to(&identity.recipient().unwrap(), b"epoch keys");
        assert_eq!(decrypt_with(&identity, &ciphertext).unwrap(), b"epoch keys");
    }

    #[test]
    fn a_split_key_opens_what_age_encrypted() {
        // age encrypts with its own X-Wing, so opening proves that the
        // split key's combiner is the draft's.
        let identity = XWingIdentity::new(split()).unwrap();
        let recipient = identity.recipient().unwrap();
        assert!(recipient.starts_with("age1pq1"));
        let ciphertext = encrypt_to(&recipient, b"epoch keys");
        assert_eq!(decrypt_with(&identity, &ciphertext).unwrap(), b"epoch keys");
    }

    #[test]
    fn another_key_does_not_open_it() {
        let ours = XWingIdentity::new(split()).unwrap();
        let ciphertext = encrypt_to(&ours.recipient().unwrap(), b"epoch keys");
        let theirs = XWingIdentity::new(split()).unwrap();
        assert!(decrypt_with(&theirs, &ciphertext).is_err());
    }

    #[test]
    fn a_refused_agreement_is_reported() {
        let agreement = software_agreement(generate_secret()).unwrap();
        let seed = generate_mlkem_seed();
        let working =
            XWingIdentity::new(split_xwing(Arc::clone(&agreement), seed.clone()).unwrap()).unwrap();
        let ciphertext = encrypt_to(&working.recipient().unwrap(), b"epoch keys");
        let refusing = XWingIdentity::new(
            split_xwing(Arc::new(Refusing(agreement.public_key())), seed).unwrap(),
        )
        .unwrap();
        assert!(decrypt_with(&refusing, &ciphertext).is_err());
        assert_eq!(
            refusing.take_failure(),
            Some(MobileError::key("authentication required"))
        );
        assert_eq!(refusing.take_failure(), None);
    }

    #[test]
    fn a_low_order_share_is_refused() {
        let key = split();
        let mut ciphertext = vec![0; CIPHERTEXT_BYTES];
        ciphertext[MLKEM_CIPHERTEXT_BYTES..].copy_from_slice(&[0; 32]);
        assert!(key.decapsulate(ciphertext).is_err());
    }

    #[test]
    fn malformed_stanzas_are_rejected() {
        let identity = XWingIdentity::new(split()).unwrap();
        let stanza = |args: Vec<String>, body: Vec<u8>| Stanza {
            tag: STANZA_TAG.into(),
            args,
            body,
        };
        let share = STANDARD_NO_PAD.encode([9; CIPHERTEXT_BYTES]);
        for bad in [
            stanza(vec![], vec![0; 32]),
            stanza(vec![share.clone(), share.clone()], vec![0; 32]),
            stanza(vec![STANDARD_NO_PAD.encode([9; 31])], vec![0; 32]),
            stanza(vec![format!("{share}=")], vec![0; 32]),
            stanza(vec![share], vec![0; 31]),
        ] {
            assert!(matches!(
                age::Identity::unwrap_stanza(&identity, &bad),
                Some(Err(age::DecryptError::InvalidHeader))
            ));
        }
        let x25519 = Stanza {
            tag: "X25519".into(),
            args: vec![],
            body: vec![],
        };
        assert!(age::Identity::unwrap_stanza(&identity, &x25519).is_none());
    }

    #[test]
    fn the_attestation_challenge_binds_the_ml_kem_half_of_the_split_key() {
        let seed = generate_mlkem_seed();
        let key =
            split_xwing(software_agreement(generate_secret()).unwrap(), seed.clone()).unwrap();
        assert_eq!(
            xwing_attestation_challenge(seed).unwrap(),
            xwing_challenge(&key.public_key()[..MLKEM_PUBLIC_KEY_BYTES])
        );
    }

    #[test]
    fn keys_of_the_wrong_length_are_refused() {
        assert!(xwing_attestation_challenge(vec![1; 63]).is_err());
        assert!(software_xwing(vec![1; 31]).is_err());
        assert!(split_xwing(software_agreement(generate_secret()).unwrap(), vec![1; 63]).is_err());
        assert!(pq_recipient(vec![1; 1215]).is_err());
    }
}
