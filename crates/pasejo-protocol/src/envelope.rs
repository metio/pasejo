// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Signed envelopes: JSON payload bytes plus signatures over them.
//!
//! A signature is classic (Ed25519) or hybrid (Ed25519 and ML-DSA-65, see
//! [`crate::hybrid`]); which one a device makes is fixed by its record, so a
//! hybrid device's signature never verifies with the ML-DSA half stripped.
//! Verifiers check the exact bytes they received before parsing them, so no
//! canonical JSON form is needed.

use ed25519_dalek::{Signature as DalekSignature, Signer as _, SigningKey, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::encoding::{Bytes, Fixed, Hash, Id};
use crate::hybrid::{self, MlDsaKey};
use crate::{Error, Millis};

/// What a signature is for. The context is part of the signed message, so a
/// signature made for one purpose never verifies for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Context {
    LogEntry,
    Index,
    Request,
    Token,
    Checkpoint,
    /// An organization archive signed by the server that exported it.
    Export,
    TreeHead,
    /// The server's endorsement of a new half of its checkpoint key.
    CheckpointKey,
}

impl Context {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LogEntry => "log-entry/v1",
            Self::Index => "index/v1",
            Self::Request => "request/v1",
            Self::Token => "token/v1",
            Self::Checkpoint => "checkpoint/v1",
            Self::Export => "export/v1",
            Self::TreeHead => "tree-head/v1",
            Self::CheckpointKey => "checkpoint-key/v1",
        }
    }

    /// The application context of a hybrid signature over this context's
    /// payloads: `"pasejo:" ‖ label`.
    #[must_use]
    pub fn hybrid_context(self) -> Vec<u8> {
        let mut ctx = b"pasejo:".to_vec();
        ctx.extend_from_slice(self.label().as_bytes());
        ctx
    }

    /// The message representative both halves of a hybrid signature cover
    /// (see [`crate::hybrid::message`]).
    #[must_use]
    pub fn hybrid_message(self, payload: &[u8]) -> Vec<u8> {
        hybrid::message(&self.hybrid_context(), payload)
    }

    /// The message a classic Ed25519 signature covers:
    /// `"pasejo:" ‖ context ‖ 0x00 ‖ SHA-256(payload)`.
    ///
    /// Signing the hash keeps every message under 64 bytes whatever the
    /// payload's size, so keys held in secure hardware can sign it: Android's
    /// key store signs at most 16 KiB with an Ed25519 key.
    #[must_use]
    pub fn message(self, payload: &[u8]) -> Vec<u8> {
        let label = self.label().as_bytes();
        let mut message = Vec::with_capacity(8 + label.len() + 32);
        message.extend_from_slice(b"pasejo:");
        message.extend_from_slice(label);
        message.push(0);
        message.extend_from_slice(&crate::encoding::sha256(payload));
        message
    }
}

/// A device key that signs the messages of [`Context::message`] and, when
/// it has an ML-DSA half, of [`Context::hybrid_message`].
///
/// In-memory keys implement it, and so can keys kept in secure hardware,
/// which sign inside the hardware and may refuse, for example until the
/// person authenticates. A phone keeps the Ed25519 half in its key store and
/// the ML-DSA half in software, sealed by the key store.
pub trait Signer: Send + Sync {
    /// The Ed25519 public key.
    fn verifying_key(&self) -> [u8; 32];

    /// Signs `message` with Ed25519. Classic messages are at most 64 bytes,
    /// hybrid ones at most [`hybrid::MAX_MESSAGE_LEN`].
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign now.
    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], Error>;

    /// The encoded ML-DSA-65 public key, for a hybrid key.
    fn ml_dsa_key(&self) -> Option<Vec<u8>> {
        None
    }

    /// Signs a hybrid message representative with ML-DSA-65, with
    /// [`hybrid::LABEL`] as context string.
    ///
    /// # Errors
    ///
    /// Fails when the key has no ML-DSA half or cannot sign now.
    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let _ = message;
        Err(Error::Signing("the key has no ML-DSA half".into()))
    }
}

impl Signer for SigningKey {
    fn verifying_key(&self) -> [u8; 32] {
        Self::verifying_key(self).to_bytes()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        Ok(self.sign(message).to_bytes())
    }
}

/// A hybrid device key held in memory: an Ed25519 key and an ML-DSA-65 key.
#[derive(Debug)]
pub struct HybridKey {
    pub ed25519: SigningKey,
    pub ml_dsa: MlDsaKey,
}

impl HybridKey {
    /// A key from fresh random seeds.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            ed25519: SigningKey::generate(&mut rand_core::OsRng),
            ml_dsa: MlDsaKey::generate(),
        }
    }

    /// The public halves as a device record carries them.
    #[must_use]
    pub fn public(&self) -> PublicKeys {
        PublicKeys {
            ed25519: Fixed(self.ed25519.verifying_key().to_bytes()),
            ml_dsa: Some(Bytes(self.ml_dsa.public_key())),
        }
    }
}

impl Signer for HybridKey {
    fn verifying_key(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        Ok(self.ed25519.sign(message).to_bytes())
    }

    fn ml_dsa_key(&self) -> Option<Vec<u8>> {
        Some(self.ml_dsa.public_key())
    }

    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.ml_dsa.sign(message))
    }
}

/// A device's public signing keys: Ed25519, plus ML-DSA-65 for a hybrid
/// device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeys {
    pub ed25519: Fixed<32>,
    pub ml_dsa: Option<Bytes>,
}

impl PublicKeys {
    /// Classic keys: Ed25519 only.
    #[must_use]
    pub const fn classic(ed25519: [u8; 32]) -> Self {
        Self {
            ed25519: Fixed(ed25519),
            ml_dsa: None,
        }
    }

    /// The public keys of `key`.
    #[must_use]
    pub fn of<S: Signer + ?Sized>(key: &S) -> Self {
        Self {
            ed25519: Fixed(key.verifying_key()),
            ml_dsa: key.ml_dsa_key().map(Bytes),
        }
    }

    #[must_use]
    pub const fn hybrid(&self) -> bool {
        self.ml_dsa.is_some()
    }
}

/// The two halves of a signature as it travels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSignature {
    pub ed25519: [u8; 64],
    pub ml_dsa: Option<Vec<u8>>,
}

/// One signature of an envelope: the Ed25519 half, and the ML-DSA-65 half
/// when the signer is a hybrid device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub device: Id,
    pub signature: Fixed<64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa: Option<Bytes>,
}

impl Signature {
    /// Signs `payload` for `context` as `device`: hybrid when the key has an
    /// ML-DSA half, classic otherwise.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign.
    pub fn make<S: Signer + ?Sized>(
        context: Context,
        payload: &[u8],
        device: Id,
        key: &S,
    ) -> Result<Self, Error> {
        let signature = try_sign(context, payload, key)?;
        Ok(Self {
            device,
            signature: Fixed(signature.ed25519),
            ml_dsa: signature.ml_dsa.map(Bytes),
        })
    }

    /// Whether the signature carries an ML-DSA half.
    #[must_use]
    pub const fn hybrid(&self) -> bool {
        self.ml_dsa.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub payload: Bytes,
    pub signatures: Vec<Signature>,
}

impl Envelope {
    /// Serializes `payload` and signs it as `device`.
    ///
    /// # Errors
    ///
    /// Fails only if the payload cannot be serialized.
    pub fn seal<T: Serialize, S: Signer + ?Sized>(
        context: Context,
        payload: &T,
        device: Id,
        key: &S,
    ) -> Result<Self, Error> {
        let bytes = serde_json::to_vec(payload)?;
        let mut envelope = Self {
            payload: Bytes(bytes),
            signatures: Vec::new(),
        };
        envelope.try_add_signature(context, device, key)?;
        Ok(envelope)
    }

    /// Adds a signature by `device` over the existing payload bytes with a
    /// key that may refuse.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign.
    pub fn try_add_signature<S: Signer + ?Sized>(
        &mut self,
        context: Context,
        device: Id,
        key: &S,
    ) -> Result<(), Error> {
        self.signatures
            .push(Signature::make(context, &self.payload.0, device, key)?);
        Ok(())
    }

    /// Adds a classic signature by `device` over the existing payload bytes.
    pub fn add_signature(&mut self, context: Context, device: Id, key: &SigningKey) {
        let signature = key.sign(&context.message(&self.payload.0));
        self.signatures.push(Signature {
            device,
            signature: Fixed(signature.to_bytes()),
            ml_dsa: None,
        });
    }

    /// Checks the classic signature made by `device` against `key`.
    ///
    /// # Errors
    ///
    /// Fails when `device` did not sign or its signature does not verify.
    pub fn verify_by(&self, context: Context, device: Id, key: &[u8; 32]) -> Result<(), Error> {
        self.verify_by_keys(context, device, &PublicKeys::classic(*key))
    }

    /// Checks the signature made by `device` against its public keys: a
    /// hybrid signature for hybrid keys, a classic one otherwise.
    ///
    /// # Errors
    ///
    /// Fails when `device` did not sign or its signature does not verify.
    pub fn verify_by_keys(
        &self,
        context: Context,
        device: Id,
        keys: &PublicKeys,
    ) -> Result<(), Error> {
        let signature = self
            .signatures
            .iter()
            .find(|signature| signature.device == device)
            .ok_or(Error::Signature)?;
        verify_signature(context, &self.payload.0, keys, signature)
    }

    /// Parses the payload. Callers verify signatures first.
    ///
    /// # Errors
    ///
    /// Fails when the payload is not the expected JSON.
    pub fn open<T: DeserializeOwned>(&self) -> Result<T, Error> {
        Ok(serde_json::from_slice(&self.payload.0)?)
    }

    /// SHA-256 of the payload bytes, which chains log entries and index
    /// versions.
    #[must_use]
    pub fn hash(&self) -> Hash {
        Hash::of(&self.payload.0)
    }

    /// The devices that signed, in order. The first is the author.
    pub fn signers(&self) -> impl Iterator<Item = Id> + '_ {
        self.signatures.iter().map(|signature| signature.device)
    }
}

/// Verifies one envelope signature against the signer's keys. Hybrid keys
/// need a hybrid signature, classic keys a classic one.
///
/// # Errors
///
/// Fails when the kinds differ or a half does not verify.
pub fn verify_signature(
    context: Context,
    payload: &[u8],
    keys: &PublicKeys,
    signature: &Signature,
) -> Result<(), Error> {
    verify_raw(
        context,
        payload,
        keys,
        &signature.signature.0,
        signature.ml_dsa.as_ref().map(|half| half.0.as_slice()),
    )
}

/// See [`verify_signature`], for signature halves that travel elsewhere.
///
/// # Errors
///
/// Fails when the kinds differ or a half does not verify.
pub fn verify_raw(
    context: Context,
    payload: &[u8],
    keys: &PublicKeys,
    ed25519: &[u8; 64],
    ml_dsa: Option<&[u8]>,
) -> Result<(), Error> {
    match (&keys.ml_dsa, ml_dsa) {
        (Some(key), Some(signature)) => hybrid::verify(
            &context.hybrid_context(),
            payload,
            &keys.ed25519.0,
            &key.0,
            ed25519,
            signature,
        ),
        (None, None) => verify(context, payload, &keys.ed25519.0, ed25519),
        _ => Err(Error::Signature),
    }
}

/// Verifies one Ed25519 signature. Strict verification rejects small-order
/// keys and non-canonical encodings, so a signature has one valid form.
///
/// # Errors
///
/// Fails when the key is not a valid point or the signature does not verify.
pub fn verify(
    context: Context,
    payload: &[u8],
    key: &[u8; 32],
    signature: &[u8; 64],
) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(key).map_err(|_| Error::Signature)?;
    let signature = DalekSignature::from_bytes(signature);
    key.verify_strict(&context.message(payload), &signature)
        .map_err(|_| Error::Signature)
}

/// Signs `payload` for `context` and returns the raw signature.
#[must_use]
pub fn sign(context: Context, payload: &[u8], key: &SigningKey) -> [u8; 64] {
    key.sign(&context.message(payload)).to_bytes()
}

/// Signs `payload` for `context` with a key that may refuse: a hybrid
/// signature when the key has an ML-DSA half, a classic one otherwise.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn try_sign<S: Signer + ?Sized>(
    context: Context,
    payload: &[u8],
    key: &S,
) -> Result<RawSignature, Error> {
    if key.ml_dsa_key().is_some() {
        let message = context.hybrid_message(payload);
        let ml_dsa = key.sign_ml_dsa(&message)?;
        let ed25519 = key.sign_message(&message)?;
        Ok(RawSignature {
            ed25519,
            ml_dsa: Some(ml_dsa),
        })
    } else {
        Ok(RawSignature {
            ed25519: key.sign_message(&context.message(payload))?,
            ml_dsa: None,
        })
    }
}

/// A session exchange: a device proves possession of its signing key when
/// it claims a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenClaim {
    /// What the claim is for: `device` for a device grant, `web` for a
    /// console session, `app` for an app sign-in, `workload`, `emergency` or
    /// `break-glass`.
    pub purpose: String,
    /// The value being claimed: the device code of a device grant, the code
    /// of an app sign-in, the SHA-256 of a workload token, or empty.
    pub value: String,
    pub signing_key: Fixed<32>,
    /// The ML-DSA-65 public key of a hybrid device. A session claimed with
    /// one accepts only hybrid request proofs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_key: Option<Bytes>,
    pub time: Millis,
}

impl TokenClaim {
    /// The keys the claim's envelope must be signed with.
    #[must_use]
    pub fn keys(&self) -> PublicKeys {
        PublicKeys {
            ed25519: self.signing_key,
            ml_dsa: self.ml_dsa_key.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use rand_core::OsRng;
    use serde_json::json;

    use super::*;

    fn key() -> SigningKey {
        SigningKey::generate(&mut OsRng)
    }

    #[test]
    fn sealed_envelopes_verify_and_open() {
        let signing = key();
        let device = Id::random();
        let envelope =
            Envelope::seal(Context::LogEntry, &json!({"a": 1}), device, &signing).expect("seal");
        envelope
            .verify_by(
                Context::LogEntry,
                device,
                signing.verifying_key().as_bytes(),
            )
            .expect("verify");
        let value: serde_json::Value = envelope.open().expect("open");
        assert_eq!(value, json!({"a": 1}));
    }

    #[test]
    fn a_signature_does_not_verify_under_another_context() {
        let signing = key();
        let device = Id::random();
        let envelope = Envelope::seal(Context::Index, &json!({}), device, &signing).unwrap();
        assert_eq!(
            envelope.verify_by(
                Context::LogEntry,
                device,
                signing.verifying_key().as_bytes()
            ),
            Err(Error::Signature)
        );
    }

    #[test]
    fn tampered_payloads_and_foreign_keys_fail() {
        let signing = key();
        let device = Id::random();
        let mut envelope =
            Envelope::seal(Context::Index, &json!({"v": 1}), device, &signing).expect("seal");
        let other = key();
        assert!(
            envelope
                .verify_by(Context::Index, device, other.verifying_key().as_bytes())
                .is_err()
        );
        envelope.payload.0[1] ^= 1;
        assert!(
            envelope
                .verify_by(Context::Index, device, signing.verifying_key().as_bytes())
                .is_err()
        );
    }

    #[test]
    fn a_missing_signer_fails() {
        let signing = key();
        let envelope = Envelope::seal(Context::Index, &json!({}), Id::random(), &signing).unwrap();
        assert!(
            envelope
                .verify_by(
                    Context::Index,
                    Id::random(),
                    signing.verifying_key().as_bytes()
                )
                .is_err()
        );
    }

    #[test]
    fn co_signatures_cover_the_same_payload() {
        let first = key();
        let second = key();
        let (a, b) = (Id::random(), Id::random());
        let mut envelope = Envelope::seal(Context::LogEntry, &json!({}), a, &first).unwrap();
        envelope.add_signature(Context::LogEntry, b, &second);
        assert_eq!(envelope.signers().collect::<Vec<_>>(), vec![a, b]);
        envelope
            .verify_by(Context::LogEntry, b, second.verifying_key().as_bytes())
            .unwrap();
    }

    #[test]
    fn the_hash_covers_the_payload_bytes() {
        let signing = key();
        let envelope =
            Envelope::seal(Context::Index, &json!({"x": "y"}), Id::random(), &signing).unwrap();
        assert_eq!(envelope.hash(), Hash::of(br#"{"x":"y"}"#));
    }

    #[test]
    fn envelopes_round_trip_through_json() {
        let signing = key();
        let envelope =
            Envelope::seal(Context::Token, &json!({"p": 1}), Id::random(), &signing).unwrap();
        let text = serde_json::to_string(&envelope).unwrap();
        assert_eq!(serde_json::from_str::<Envelope>(&text).unwrap(), envelope);
    }

    #[test]
    fn the_signed_message_names_the_context_and_hashes_the_payload() {
        let mut expected = b"pasejo:request/v1\0".to_vec();
        expected.extend_from_slice(&crate::encoding::sha256(b"x"));
        assert_eq!(Context::Request.message(b"x"), expected);
    }

    #[test]
    fn hybrid_keys_seal_hybrid_signatures_that_verify_with_both_halves() {
        let key = HybridKey::generate();
        let device = Id::random();
        let envelope = Envelope::seal(Context::LogEntry, &json!({"a": 1}), device, &key).unwrap();
        assert!(envelope.signatures[0].hybrid());
        envelope
            .verify_by_keys(Context::LogEntry, device, &key.public())
            .unwrap();
        assert_eq!(
            envelope.verify_by_keys(Context::Index, device, &key.public()),
            Err(Error::Signature)
        );
    }

    #[test]
    fn a_hybrid_signature_fails_without_either_half_or_under_classic_keys() {
        let key = HybridKey::generate();
        let device = Id::random();
        let envelope = Envelope::seal(Context::LogEntry, &json!({}), device, &key).unwrap();
        let classic = PublicKeys::classic(key.verifying_key());
        assert!(
            envelope
                .verify_by_keys(Context::LogEntry, device, &classic)
                .is_err()
        );
        let mut stripped = envelope.clone();
        stripped.signatures[0].ml_dsa = None;
        assert!(
            stripped
                .verify_by_keys(Context::LogEntry, device, &key.public())
                .is_err()
        );
        assert!(
            stripped
                .verify_by_keys(Context::LogEntry, device, &classic)
                .is_err()
        );
        let mut forged = envelope.clone();
        forged.signatures[0].signature.0[0] ^= 1;
        assert!(
            forged
                .verify_by_keys(Context::LogEntry, device, &key.public())
                .is_err()
        );
        let mut forged = envelope;
        if let Some(half) = forged.signatures[0].ml_dsa.as_mut() {
            half.0[0] ^= 1;
        }
        assert!(
            forged
                .verify_by_keys(Context::LogEntry, device, &key.public())
                .is_err()
        );
    }

    #[test]
    fn a_classic_signature_fails_under_hybrid_keys() {
        let key = HybridKey::generate();
        let device = Id::random();
        let mut envelope = Envelope {
            payload: Bytes(b"{}".to_vec()),
            signatures: Vec::new(),
        };
        envelope.add_signature(Context::LogEntry, device, &key.ed25519);
        assert!(
            envelope
                .verify_by_keys(Context::LogEntry, device, &key.public())
                .is_err()
        );
    }

    #[test]
    fn classic_signatures_omit_the_ml_dsa_field() {
        let envelope = Envelope::seal(Context::Index, &json!({}), Id::random(), &key()).unwrap();
        let text = serde_json::to_string(&envelope).unwrap();
        assert!(!text.contains("ml_dsa"), "{text}");
    }

    #[test]
    fn signed_messages_stay_short_for_large_payloads() {
        let payload = vec![b'a'; 1 << 20];
        let message = Context::Index.message(&payload);
        assert!(message.len() <= 64, "{}", message.len());
        let signing = key();
        let signature = sign(Context::Index, &payload, &signing);
        let public = signing.verifying_key().to_bytes();
        assert!(verify(Context::Index, &payload, &public, &signature).is_ok());
        let mut changed = payload;
        changed[0] = b'b';
        assert!(verify(Context::Index, &changed, &public, &signature).is_err());
    }
}
