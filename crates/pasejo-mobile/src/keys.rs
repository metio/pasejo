// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The device keys. Apps keep them in the platform's key store and
//! implement [`EcdsaSigner`] and [`KeyAgreement`] over them, so private keys
//! in secure hardware never enter this library. Keys the platform cannot
//! hold, such as the ML-DSA-87 half of the signing key everywhere and
//! Curve25519 keys on phones whose key store lacks them, are generated
//! here, sealed by the app and handed back as seeds: to [`DeviceSigner::new`],
//! [`software_ecdsa_signer`] and [`software_agreement`]. The device's age
//! identity is a [`DecryptionIdentity`]: post-quantum (see [`crate::xwing`])
//! or, for devices enrolled before, classic X25519.

use std::str::FromStr;
use std::sync::{Arc, Mutex};

use age_core::format::{FILE_KEY_BYTES, FileKey, Stanza};
use age_core::primitives::{aead_decrypt, hkdf};
use age_core::secrecy::ExposeSecret;
use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use p384::ecdsa::signature::Verifier as _;
use pasejo_protocol::composite::{self, ECDSA_SCALAR_LEN, EcdsaKey, ML_DSA_SEED_LEN, MlDsaKey};
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::{PublicKey, Signer};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::MobileError;
use crate::xwing::{KeyEncapsulation, XWingIdentity};

const X25519_TAG: &str = "X25519";
const X25519_LABEL: &[u8] = b"age-encryption.org/v1/X25519";

/// The ECDSA P-384 half of the device's composite signing key
/// (RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512`), kept in the platform's key
/// store. [`DeviceSigner`] joins it with the ML-DSA-87 half.
#[uniffi::export(with_foreign)]
pub trait EcdsaSigner: Send + Sync {
    /// The 97-byte uncompressed SEC 1 point (`04 ‖ x ‖ y`).
    fn public_key(&self) -> Vec<u8>;

    /// Signs `message`, the composite message representative `M'` of at
    /// most 385 bytes, with ECDSA P-384 over SHA-384 (`SHA384withECDSA`),
    /// and returns the signature DER-encoded or as the 96 raw bytes
    /// `r ‖ s`.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign now, for example because the person
    /// has not authenticated.
    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, MobileError>;
}

/// The device's X25519 key, the age identity store keys are wrapped to.
#[uniffi::export(with_foreign)]
pub trait KeyAgreement: Send + Sync {
    /// The raw 32-byte public key.
    fn public_key(&self) -> Vec<u8>;

    /// The 32-byte X25519 shared secret with `share`.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot agree now, for example because the person
    /// has not authenticated.
    fn agree(&self, share: Vec<u8>) -> Result<Vec<u8>, MobileError>;
}

fn key32(bytes: &[u8], what: &str) -> Result<[u8; 32], MobileError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| MobileError::key(format!("{what} is not 32 bytes")))
}

/// The device's composite signing key, the signer `pasejo-client` uses.
///
/// The ECDSA P-384 half is behind [`EcdsaSigner`], the ML-DSA-87 half comes
/// from a seed the app keeps sealed. Every ECDSA signature the
/// platform returns is checked against the public key before it is used,
/// so a key store that returns something else fails here instead of at
/// the server.
#[derive(uniffi::Object)]
pub struct DeviceSigner {
    ecdsa: Arc<dyn EcdsaSigner>,
    ecdsa_public: p384::ecdsa::VerifyingKey,
    ml_dsa: MlDsaKey,
    public: PublicKey,
}

#[uniffi::export]
impl DeviceSigner {
    /// Joins the platform's P-384 key with the ML-DSA-87 key of the 32-byte
    /// `ml_dsa_seed` the app keeps sealed, as it keeps the ML-KEM seed of
    /// [`crate::split_xwing`]. The seed is copied into the key and the
    /// argument wiped; [`generate_secret`] makes one.
    ///
    /// # Errors
    ///
    /// Fails when the seed is not 32 bytes or the platform's public key is
    /// not an uncompressed P-384 point.
    #[uniffi::constructor]
    pub fn new(
        ecdsa: Arc<dyn EcdsaSigner>,
        ml_dsa_seed: Vec<u8>,
    ) -> Result<Arc<Self>, MobileError> {
        let seed = Zeroizing::new(ml_dsa_seed);
        let seed: Zeroizing<[u8; ML_DSA_SEED_LEN]> = Zeroizing::new(
            seed.as_slice()
                .try_into()
                .map_err(|_| MobileError::key("the ML-DSA seed is not 32 bytes"))?,
        );
        let ml_dsa = MlDsaKey::from_seed(&seed);
        let point = ecdsa.public_key();
        let mut key = ml_dsa.public_key();
        key.extend_from_slice(&point);
        composite::check_public_key(&key)
            .map_err(|_| MobileError::key("the public key is not an uncompressed P-384 point"))?;
        let ecdsa_public = p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
            .map_err(|_| MobileError::key("the public key is not an uncompressed P-384 point"))?;
        Ok(Arc::new(Self {
            ecdsa,
            ecdsa_public,
            ml_dsa,
            public: PublicKey::MlDsa87P384(Bytes(key)),
        }))
    }

    /// The 2689-byte composite public key `mldsaPK ‖ Q`.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.public.bytes().to_vec()
    }
}

/// The application context of the probe signature. Protocol contexts start
/// with `pasejo:`, so a probe can never be taken for a protocol message.
const PROBE_CONTEXT: &[u8] = b"pasejo-probe";

impl DeviceSigner {
    /// Makes one composite signature and verifies it against the public
    /// key, so a key store that cannot sign or returns invalid signatures
    /// fails before the device enrolls.
    ///
    /// # Errors
    ///
    /// Fails when the key store refuses or the signature does not verify.
    pub fn probe(&self) -> Result<(), MobileError> {
        let failed = |error: pasejo_protocol::Error| MobileError::key(error.to_string());
        let message = composite::message(PROBE_CONTEXT, b"");
        let ml_dsa = self.sign_ml_dsa(&message).map_err(failed)?;
        let ecdsa = self.sign_ecdsa(&message).map_err(failed)?;
        let signature = composite::assemble(&ml_dsa, &ecdsa).map_err(failed)?;
        composite::verify(self.public.bytes(), PROBE_CONTEXT, b"", &signature).map_err(failed)
    }
}

impl Signer for DeviceSigner {
    fn public_key(&self) -> PublicKey {
        self.public.clone()
    }

    fn sign_ecdsa(&self, message: &[u8]) -> Result<Vec<u8>, pasejo_protocol::Error> {
        let failed = |reason: &str| pasejo_protocol::Error::Signing(reason.into());
        if message.len() > composite::MAX_MESSAGE_LEN {
            return Err(failed("the message is too long"));
        }
        let returned = self
            .ecdsa
            .sign(message.to_vec())
            .map_err(|error| pasejo_protocol::Error::Signing(error.to_string()))?;
        // A DER signature can be 96 bytes long too, so DER is tried first.
        // Raw bytes parse as DER only with negligible probability, and then
        // fail the verification below rather than pass it.
        let signature = p384::ecdsa::Signature::from_der(&returned)
            .or_else(|_| p384::ecdsa::Signature::from_slice(&returned))
            .map_err(|_| failed("the key store returned a malformed signature"))?;
        let signature = signature.normalize_s().unwrap_or(signature);
        self.ecdsa_public
            .verify(message, &signature)
            .map_err(|_| failed("the key store returned an invalid signature"))?;
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, pasejo_protocol::Error> {
        if message.len() > composite::MAX_MESSAGE_LEN {
            return Err(pasejo_protocol::Error::Signing(
                "the message is too long".into(),
            ));
        }
        Ok(self.ml_dsa.sign(message))
    }
}

/// An age identity whose X25519 agreement happens behind [`KeyAgreement`].
/// It unwraps X25519 stanzas exactly as age's native identity does, with the
/// shared secret coming from the key store.
pub struct AgreementIdentity {
    key: Arc<dyn KeyAgreement>,
    public: [u8; 32],
    failure: Mutex<Option<MobileError>>,
}

impl AgreementIdentity {
    /// # Errors
    ///
    /// Fails when the public key is not 32 bytes.
    pub fn new(key: Arc<dyn KeyAgreement>) -> Result<Self, MobileError> {
        let public = key32(&key.public_key(), "the public key")?;
        Ok(Self {
            key,
            public,
            failure: Mutex::new(None),
        })
    }

    /// The error of the last agreement the key store refused, which age's
    /// interface cannot carry.
    pub fn take_failure(&self) -> Option<MobileError> {
        self.failure
            .lock()
            .ok()
            .and_then(|mut failure| failure.take())
    }
}

impl age::Identity for AgreementIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        if stanza.tag != X25519_TAG {
            return None;
        }
        let share = match &stanza.args[..] {
            [arg] => match STANDARD_NO_PAD.decode(arg) {
                Ok(bytes) if bytes.len() == 32 && STANDARD_NO_PAD.encode(&bytes) == *arg => bytes,
                _ => return Some(Err(age::DecryptError::InvalidHeader)),
            },
            _ => return Some(Err(age::DecryptError::InvalidHeader)),
        };
        if stanza.body.len() != FILE_KEY_BYTES + 16 {
            return Some(Err(age::DecryptError::InvalidHeader));
        }
        let shared = match self.key.agree(share.clone()) {
            Ok(shared) if shared.len() == 32 => Zeroizing::new(shared),
            Ok(_) => {
                self.record(MobileError::key("the shared secret is not 32 bytes"));
                return Some(Err(age::DecryptError::DecryptionFailed));
            }
            Err(error) => {
                self.record(error);
                return Some(Err(age::DecryptError::DecryptionFailed));
            }
        };
        if shared.iter().all(|byte| *byte == 0) {
            return Some(Err(age::DecryptError::InvalidHeader));
        }
        let mut salt = [0; 64];
        salt[..32].copy_from_slice(&share);
        salt[32..].copy_from_slice(&self.public);
        let key = Zeroizing::new(hkdf(&salt, X25519_LABEL, &shared));
        aead_decrypt(&key, FILE_KEY_BYTES, &stanza.body)
            .ok()
            .map(|plain| {
                Ok(FileKey::init_with_mut(|file_key| {
                    file_key.copy_from_slice(plain.expose_secret());
                }))
            })
    }
}

impl AgreementIdentity {
    fn record(&self, error: MobileError) {
        if let Ok(mut failure) = self.failure.lock() {
            *failure = Some(error);
        }
    }
}

/// The age recipient (`age1…`) of an X25519 public key.
///
/// # Errors
///
/// Fails when the key is not 32 bytes.
// UniFFI passes arguments from the foreign side as owned values.
#[allow(clippy::needless_pass_by_value)]
// Devices enrolled with an X25519 identity keep it until they move to a
// post-quantum one.
#[allow(deprecated)]
#[uniffi::export]
pub fn recipient(public_key: Vec<u8>) -> Result<String, MobileError> {
    let public = key32(&public_key, "the public key")?;
    let hrp = bech32::Hrp::parse("age").map_err(|error| MobileError::key(error.to_string()))?;
    let text = bech32::encode::<bech32::Bech32>(hrp, &public)
        .map_err(|error| MobileError::key(error.to_string()))?;
    age::x25519::Recipient::from_str(&text).map_err(|error| MobileError::key(error.to_string()))?;
    Ok(text)
}

/// 32 random bytes from the operating system, a seed for the ML-DSA-87 half
/// of a [`DeviceSigner`] or for [`software_agreement`].
#[uniffi::export]
#[must_use]
pub fn generate_secret() -> Vec<u8> {
    let mut secret = vec![0; 32];
    OsRng.fill_bytes(&mut secret);
    secret
}

/// A new 48-byte P-384 private scalar for [`software_ecdsa_signer`], for
/// platforms whose key store holds no P-384 key.
#[uniffi::export]
#[must_use]
pub fn generate_ecdsa_scalar() -> Vec<u8> {
    EcdsaKey::generate().scalar().to_vec()
}

struct SoftwareEcdsa(EcdsaKey);

impl EcdsaSigner for SoftwareEcdsa {
    fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }

    fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, MobileError> {
        Ok(self.0.sign(&message))
    }
}

/// A P-384 signer over a 48-byte scalar the app unsealed. The scalar is
/// copied into the key and the argument wiped.
///
/// # Errors
///
/// Fails when the scalar is not 48 bytes or not a valid P-384 private key.
#[uniffi::export]
pub fn software_ecdsa_signer(scalar: Vec<u8>) -> Result<Arc<dyn EcdsaSigner>, MobileError> {
    let scalar = Zeroizing::new(scalar);
    let scalar: Zeroizing<[u8; ECDSA_SCALAR_LEN]> = Zeroizing::new(
        scalar
            .as_slice()
            .try_into()
            .map_err(|_| MobileError::key("the P-384 scalar is not 48 bytes"))?,
    );
    let key = EcdsaKey::from_scalar(&scalar)
        .map_err(|_| MobileError::key("the P-384 scalar is not a private key"))?;
    Ok(Arc::new(SoftwareEcdsa(key)))
}

struct SoftwareAgreement(x25519_dalek::StaticSecret);

impl KeyAgreement for SoftwareAgreement {
    fn public_key(&self) -> Vec<u8> {
        x25519_dalek::PublicKey::from(&self.0).to_bytes().to_vec()
    }

    fn agree(&self, share: Vec<u8>) -> Result<Vec<u8>, MobileError> {
        let share = x25519_dalek::PublicKey::from(key32(&share, "the share")?);
        Ok(self.0.diffie_hellman(&share).as_bytes().to_vec())
    }
}

/// An X25519 key over a 32-byte secret the app unsealed. The secret is
/// copied into the key and the argument wiped.
///
/// # Errors
///
/// Fails when the secret is not 32 bytes.
#[uniffi::export]
pub fn software_agreement(secret: Vec<u8>) -> Result<Arc<dyn KeyAgreement>, MobileError> {
    let secret = Zeroizing::new(secret);
    Ok(Arc::new(SoftwareAgreement(
        x25519_dalek::StaticSecret::from(key32(&secret, "the secret")?),
    )))
}

/// The device's age identity: a post-quantum X-Wing key behind
/// [`KeyEncapsulation`], or a classic X25519 key behind [`KeyAgreement`]
/// for devices enrolled before post-quantum keys.
#[derive(uniffi::Object)]
pub struct DecryptionIdentity {
    recipient: String,
    key: IdentityKey,
}

enum IdentityKey {
    PostQuantum(XWingIdentity),
    Classic(AgreementIdentity),
}

#[uniffi::export]
impl DecryptionIdentity {
    /// The post-quantum identity of an X-Wing key, whose recipient is an
    /// `age1pq1…` key.
    ///
    /// # Errors
    ///
    /// Fails when the public key is not an X-Wing public key.
    #[uniffi::constructor]
    pub fn post_quantum(key: Arc<dyn KeyEncapsulation>) -> Result<Arc<Self>, MobileError> {
        let identity = XWingIdentity::new(key)?;
        Ok(Arc::new(Self {
            recipient: identity.recipient()?,
            key: IdentityKey::PostQuantum(identity),
        }))
    }

    /// The classic identity of an X25519 key, whose recipient is an `age1…`
    /// key. Whoever breaks X25519 with a quantum computer can decrypt what
    /// is encrypted to it.
    ///
    /// # Errors
    ///
    /// Fails when the public key is not 32 bytes.
    #[uniffi::constructor]
    pub fn classic(key: Arc<dyn KeyAgreement>) -> Result<Arc<Self>, MobileError> {
        let recipient = recipient(key.public_key())?;
        Ok(Arc::new(Self {
            recipient,
            key: IdentityKey::Classic(AgreementIdentity::new(key)?),
        }))
    }

    /// The age recipient store keys and files are encrypted to.
    #[must_use]
    pub fn recipient(&self) -> String {
        self.recipient.clone()
    }

    /// Whether the identity resists a quantum computer.
    #[must_use]
    pub const fn post_quantum_protected(&self) -> bool {
        matches!(self.key, IdentityKey::PostQuantum(_))
    }
}

impl DecryptionIdentity {
    /// The error of the last operation the key store refused, which age's
    /// interface cannot carry.
    pub fn take_failure(&self) -> Option<MobileError> {
        match &self.key {
            IdentityKey::PostQuantum(identity) => identity.take_failure(),
            IdentityKey::Classic(identity) => identity.take_failure(),
        }
    }
}

impl age::Identity for DecryptionIdentity {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        match &self.key {
            IdentityKey::PostQuantum(identity) => identity.unwrap_stanza(stanza),
            IdentityKey::Classic(identity) => identity.unwrap_stanza(stanza),
        }
    }
}

/// An age identity sharing one [`DecryptionIdentity`], so the failure it
/// records can be read after age is done with it.
pub struct Shared(pub Arc<DecryptionIdentity>);

impl age::Identity for Shared {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.0.unwrap_stanza(stanza)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    // Classic keys stay supported next to post-quantum ones.
    #![allow(deprecated)]

    use std::io::{Read, Write};

    use age::secrecy::ExposeSecret;

    use super::*;

    fn encrypt_to(recipient: &str, plain: &[u8]) -> Vec<u8> {
        let recipient = age::x25519::Recipient::from_str(recipient).unwrap();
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

    struct Refusing(Vec<u8>);

    impl KeyAgreement for Refusing {
        fn public_key(&self) -> Vec<u8> {
            self.0.clone()
        }

        fn agree(&self, _share: Vec<u8>) -> Result<Vec<u8>, MobileError> {
            Err(MobileError::key("authentication required"))
        }
    }

    /// What a [`Lying`] key store does to the signatures it returns.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Lie {
        Honest,
        /// Flips a bit of the DER signature.
        Corrupt,
        /// Returns the raw `r ‖ s` form.
        Raw,
        /// Returns the same signature with the high `s`.
        HighS,
        /// Signs with another key.
        Foreign,
    }

    struct Lying {
        inner: EcdsaKey,
        other: EcdsaKey,
        lie: Lie,
    }

    impl Lying {
        fn new(lie: Lie) -> Self {
            Self {
                inner: EcdsaKey::generate(),
                other: EcdsaKey::generate(),
                lie,
            }
        }
    }

    impl EcdsaSigner for Lying {
        fn public_key(&self) -> Vec<u8> {
            self.inner.public_key()
        }

        fn sign(&self, message: Vec<u8>) -> Result<Vec<u8>, MobileError> {
            let der = self.inner.sign(&message);
            let signature = p384::ecdsa::Signature::from_der(&der).unwrap();
            Ok(match self.lie {
                Lie::Honest => der,
                Lie::Corrupt => {
                    let mut der = der;
                    let last = der.len() - 1;
                    der[last] ^= 1;
                    der
                }
                Lie::Raw => signature.to_bytes().to_vec(),
                Lie::HighS => {
                    let (r, s) = signature.split_scalars();
                    p384::ecdsa::Signature::from_scalars(r, -*s)
                        .unwrap()
                        .to_der()
                        .as_bytes()
                        .to_vec()
                }
                Lie::Foreign => self.other.sign(&message),
            })
        }
    }

    fn signer(lie: Lie) -> Arc<DeviceSigner> {
        DeviceSigner::new(Arc::new(Lying::new(lie)), generate_secret()).unwrap()
    }

    #[test]
    fn the_probe_accepts_working_signers_and_refuses_lying_ones() {
        for lie in [Lie::Honest, Lie::Raw, Lie::HighS] {
            assert!(signer(lie).probe().is_ok());
        }
        let software = DeviceSigner::new(
            software_ecdsa_signer(generate_ecdsa_scalar()).unwrap(),
            generate_secret(),
        )
        .unwrap();
        assert!(software.probe().is_ok());
        for lie in [Lie::Corrupt, Lie::Foreign] {
            assert!(matches!(signer(lie).probe(), Err(MobileError::Key { .. })));
        }
    }

    #[test]
    fn composite_signatures_verify_as_the_protocol_verifies_them() {
        use pasejo_protocol::Id;
        use pasejo_protocol::envelope::{Context, Signature, verify_signature};

        for lie in [Lie::Honest, Lie::Raw, Lie::HighS] {
            let signer = signer(lie);
            let key = Signer::public_key(&*signer);
            assert_eq!(key.bytes(), signer.public_key().as_slice());
            assert_eq!(key.bytes().len(), composite::PUBLIC_KEY_LEN);
            let signature =
                Signature::make(Context::LogEntry, b"payload", Id::random(), &*signer).unwrap();
            verify_signature(Context::LogEntry, b"payload", &key, &signature).unwrap();
            assert!(verify_signature(Context::Request, b"payload", &key, &signature).is_err());
        }
    }

    #[test]
    fn the_platform_half_is_returned_as_low_s_der() {
        let message = composite::message(b"pasejo:test", b"payload");
        for lie in [Lie::Honest, Lie::Raw, Lie::HighS] {
            let der = signer(lie).sign_ecdsa(&message).unwrap();
            let signature = p384::ecdsa::Signature::from_der(&der).unwrap();
            assert!(signature.normalize_s().is_none(), "the s is low");
            assert_eq!(signature.to_der().as_bytes(), der.as_slice());
        }
    }

    #[test]
    fn a_platform_half_that_does_not_verify_is_refused() {
        let message = composite::message(b"pasejo:test", b"payload");
        for lie in [Lie::Corrupt, Lie::Foreign] {
            assert!(matches!(
                signer(lie).sign_ecdsa(&message),
                Err(pasejo_protocol::Error::Signing(_))
            ));
        }
        assert!(
            signer(Lie::Honest)
                .sign_ecdsa(&vec![0; composite::MAX_MESSAGE_LEN + 1])
                .is_err()
        );
        assert!(
            signer(Lie::Honest)
                .sign_ml_dsa(&vec![0; composite::MAX_MESSAGE_LEN + 1])
                .is_err()
        );
    }

    #[test]
    fn malformed_platform_keys_and_seeds_are_refused() {
        struct Point(Vec<u8>);
        impl EcdsaSigner for Point {
            fn public_key(&self) -> Vec<u8> {
                self.0.clone()
            }
            fn sign(&self, _message: Vec<u8>) -> Result<Vec<u8>, MobileError> {
                Err(MobileError::key("no"))
            }
        }
        let point = EcdsaKey::generate().public_key();
        let compressed = {
            let mut key = vec![2 + (point[96] & 1)];
            key.extend_from_slice(&point[1..49]);
            key
        };
        for bad in [vec![], point[..96].to_vec(), compressed, vec![4; 97]] {
            assert!(DeviceSigner::new(Arc::new(Point(bad)), generate_secret()).is_err());
        }
        assert!(DeviceSigner::new(Arc::new(Point(point.clone())), vec![1; 31]).is_err());
        let refusing = DeviceSigner::new(Arc::new(Point(point)), generate_secret()).unwrap();
        assert!(matches!(refusing.probe(), Err(MobileError::Key { .. })));
        assert!(software_ecdsa_signer(vec![1; 47]).is_err());
        assert!(software_ecdsa_signer(vec![0; 48]).is_err());
        assert!(software_ecdsa_signer(vec![0xff; 48]).is_err());
    }

    #[test]
    fn the_recipient_matches_the_one_age_derives() {
        let identity = age::x25519::Identity::generate();
        let secret = identity.to_string();
        let native = identity.to_public().to_string();
        // The bech32 secret key decodes to the 32-byte scalar.
        let (_, bytes) = bech32::decode(secret.expose_secret()).unwrap();
        let agreement = software_agreement(bytes).unwrap();
        assert_eq!(recipient(agreement.public_key()).unwrap(), native);
    }

    #[test]
    fn a_foreign_agreement_opens_what_age_encrypted() {
        let agreement = software_agreement(generate_secret()).unwrap();
        let ciphertext = encrypt_to(&recipient(agreement.public_key()).unwrap(), b"epoch keys");
        let identity = AgreementIdentity::new(agreement).unwrap();
        assert_eq!(decrypt_with(&identity, &ciphertext).unwrap(), b"epoch keys");
    }

    #[test]
    fn another_agreement_key_does_not_open_it() {
        let ours = software_agreement(generate_secret()).unwrap();
        let ciphertext = encrypt_to(&recipient(ours.public_key()).unwrap(), b"epoch keys");
        let theirs =
            AgreementIdentity::new(software_agreement(generate_secret()).unwrap()).unwrap();
        assert!(decrypt_with(&theirs, &ciphertext).is_err());
    }

    #[test]
    fn a_refused_agreement_is_reported() {
        let ours = software_agreement(generate_secret()).unwrap();
        let ciphertext = encrypt_to(&recipient(ours.public_key()).unwrap(), b"epoch keys");
        let identity = AgreementIdentity::new(Arc::new(Refusing(ours.public_key()))).unwrap();
        assert!(decrypt_with(&identity, &ciphertext).is_err());
        assert_eq!(
            identity.take_failure(),
            Some(MobileError::key("authentication required"))
        );
        assert_eq!(identity.take_failure(), None);
    }

    #[test]
    fn malformed_stanzas_are_rejected() {
        let identity =
            AgreementIdentity::new(software_agreement(generate_secret()).unwrap()).unwrap();
        let stanza = |args: Vec<String>, body: Vec<u8>| Stanza {
            tag: X25519_TAG.into(),
            args,
            body,
        };
        let share = STANDARD_NO_PAD.encode([9; 32]);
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
        let other = Stanza {
            tag: "scrypt".into(),
            args: vec![],
            body: vec![],
        };
        assert!(age::Identity::unwrap_stanza(&identity, &other).is_none());
    }

    #[test]
    fn a_low_order_share_is_rejected() {
        let identity =
            AgreementIdentity::new(software_agreement(generate_secret()).unwrap()).unwrap();
        let stanza = Stanza {
            tag: X25519_TAG.into(),
            args: vec![STANDARD_NO_PAD.encode([0; 32])],
            body: vec![0; 32],
        };
        assert!(matches!(
            age::Identity::unwrap_stanza(&identity, &stanza),
            Some(Err(age::DecryptError::InvalidHeader))
        ));
    }

    #[test]
    fn seeds_of_the_wrong_length_are_refused() {
        assert!(software_agreement(vec![1; 33]).is_err());
        assert!(recipient(vec![1; 31]).is_err());
    }

    #[test]
    fn secrets_are_random() {
        assert_ne!(generate_secret(), generate_secret());
        assert_eq!(generate_secret().len(), 32);
    }
}
