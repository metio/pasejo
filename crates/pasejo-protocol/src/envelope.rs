// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Signed envelopes: JSON payload bytes plus signatures over them.
//!
//! Every signature is an RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` composite
//! (see [`crate::composite`]) under a key tagged with that algorithm.
//! Verifiers check the exact bytes they received before parsing them, so no
//! canonical JSON form is needed.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::composite::{self, CompositeKey};
use crate::encoding::{Bytes, Hash, Id};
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
        }
    }

    /// The application context of a composite signature over this
    /// context's payloads: `"pasejo:" ‖ label`.
    #[must_use]
    pub fn ctx(self) -> Vec<u8> {
        let mut ctx = b"pasejo:".to_vec();
        ctx.extend_from_slice(self.label().as_bytes());
        ctx
    }

    /// The message representative both halves of a composite signature
    /// cover (see [`crate::composite::message`]).
    #[must_use]
    pub fn message(self, payload: &[u8]) -> Vec<u8> {
        composite::message(&self.ctx(), payload)
    }
}

/// A public signing key, tagged with its algorithm. The tag keeps the next
/// algorithm one variant away; today there is one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "algorithm", content = "key")]
pub enum PublicKey {
    /// An RFC 10073 `id-MLDSA87-ECDSA-P384-SHA512` key: `mldsaPK ‖ Q`.
    #[serde(rename = "mldsa87-p384")]
    MlDsa87P384(Bytes),
}

impl PublicKey {
    /// The name of the key's algorithm on the wire.
    #[must_use]
    pub const fn algorithm(&self) -> &'static str {
        match self {
            Self::MlDsa87P384(_) => composite::ALGORITHM,
        }
    }

    /// The key's bytes, without the tag.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::MlDsa87P384(key) => &key.0,
        }
    }

    /// The ECDSA half's uncompressed point, which a key store attests.
    #[must_use]
    pub fn ecdsa_half(&self) -> Option<&[u8]> {
        match self {
            Self::MlDsa87P384(key) => key
                .0
                .get(composite::ML_DSA_PUBLIC_KEY_LEN..)
                .filter(|half| half.len() == composite::ECDSA_PUBLIC_KEY_LEN),
        }
    }

    /// The key of `algorithm` with `bytes`, checked.
    ///
    /// # Errors
    ///
    /// Fails for an unknown algorithm or a malformed key.
    pub fn from_parts(algorithm: &str, bytes: &[u8]) -> Result<Self, Error> {
        if algorithm != composite::ALGORITHM {
            return Err(Error::Encoding("signing key algorithm"));
        }
        let key = Self::MlDsa87P384(Bytes(bytes.to_vec()));
        key.check()?;
        Ok(key)
    }

    /// Checks the key's shape.
    ///
    /// # Errors
    ///
    /// Fails for a key that is not a valid key of its algorithm.
    pub fn check(&self) -> Result<(), Error> {
        match self {
            Self::MlDsa87P384(key) => composite::check_public_key(&key.0),
        }
    }
}

/// A device key that signs composite message representatives (see
/// [`Context::message`]).
///
/// In-memory keys implement it, and so can keys kept in secure hardware,
/// which sign inside the hardware and may refuse, for example until the
/// person authenticates. The halves may live in different key stores: a
/// phone keeps the P-384 half in its key store and the ML-DSA-87 half in
/// software, sealed by the key store.
pub trait Signer: Send + Sync {
    /// The composite public key.
    fn public_key(&self) -> PublicKey;

    /// Signs a message representative (at most
    /// [`composite::MAX_MESSAGE_LEN`] bytes) with ECDSA P-384 and SHA-384,
    /// returning the DER signature. A high `s` is normalized afterwards.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign now.
    fn sign_ecdsa(&self, message: &[u8]) -> Result<Vec<u8>, Error>;

    /// Signs a message representative with ML-DSA-87, with
    /// [`composite::LABEL`] as context string.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign now.
    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error>;
}

impl Signer for CompositeKey {
    fn public_key(&self) -> PublicKey {
        PublicKey::MlDsa87P384(Bytes(self.encoded_public_key()))
    }

    fn sign_ecdsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.ecdsa.sign(message))
    }

    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.ml_dsa.sign(message))
    }
}

/// One signature of an envelope: the signing device and its composite
/// signature `mldsaSig ‖ DER ecdsaSig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub device: Id,
    pub signature: Bytes,
}

impl Signature {
    /// Signs `payload` for `context` as `device`.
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
        Ok(Self {
            device,
            signature: Bytes(sign(context, payload, key)?),
        })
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
    /// Fails if the payload cannot be serialized or the key cannot sign.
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
        envelope.add_signature(context, device, key)?;
        Ok(envelope)
    }

    /// Adds a signature by `device` over the existing payload bytes.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot sign.
    pub fn add_signature<S: Signer + ?Sized>(
        &mut self,
        context: Context,
        device: Id,
        key: &S,
    ) -> Result<(), Error> {
        self.signatures
            .push(Signature::make(context, &self.payload.0, device, key)?);
        Ok(())
    }

    /// Checks the signature made by `device` against its public key.
    ///
    /// # Errors
    ///
    /// Fails when `device` did not sign or its signature does not verify.
    pub fn verify_by(&self, context: Context, device: Id, key: &PublicKey) -> Result<(), Error> {
        let signature = self
            .signatures
            .iter()
            .find(|signature| signature.device == device)
            .ok_or(Error::Signature)?;
        verify_signature(context, &self.payload.0, key, signature)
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

/// Verifies one envelope signature against the signer's key.
///
/// # Errors
///
/// Fails when the signature does not verify.
pub fn verify_signature(
    context: Context,
    payload: &[u8],
    key: &PublicKey,
    signature: &Signature,
) -> Result<(), Error> {
    verify(context, payload, key, &signature.signature.0)
}

/// Verifies a signature over `payload` for `context` under `key`.
///
/// # Errors
///
/// Fails for malformed keys or signatures and signatures that do not
/// verify.
pub fn verify(
    context: Context,
    payload: &[u8],
    key: &PublicKey,
    signature: &[u8],
) -> Result<(), Error> {
    match key {
        PublicKey::MlDsa87P384(key) => {
            composite::verify(&key.0, &context.ctx(), payload, signature)
        }
    }
}

/// Signs `payload` for `context` with a key that may refuse, and returns
/// the composite signature.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn sign<S: Signer + ?Sized>(
    context: Context,
    payload: &[u8],
    key: &S,
) -> Result<Vec<u8>, Error> {
    let message = context.message(payload);
    let ml_dsa = key.sign_ml_dsa(&message)?;
    let ecdsa = key.sign_ecdsa(&message)?;
    composite::assemble(&ml_dsa, &ecdsa)
        .map_err(|_| Error::Signing("the key returned a malformed signature".into()))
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
    pub signing_key: PublicKey,
    pub time: Millis,
    /// The organization whose log binds the machine's SPIFFE ID. Only a
    /// `workload` claim names one; without it, the server's configuration
    /// decides which machine the token belongs to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<Id>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn key() -> CompositeKey {
        CompositeKey::generate()
    }

    #[test]
    fn sealed_envelopes_verify_and_open() {
        let signing = key();
        let device = Id::random();
        let envelope =
            Envelope::seal(Context::LogEntry, &json!({"a": 1}), device, &signing).unwrap();
        envelope
            .verify_by(Context::LogEntry, device, &Signer::public_key(&signing))
            .unwrap();
        let value: serde_json::Value = envelope.open().unwrap();
        assert_eq!(value, json!({"a": 1}));
    }

    #[test]
    fn a_signature_does_not_verify_under_another_context() {
        let signing = key();
        let device = Id::random();
        let envelope = Envelope::seal(Context::Index, &json!({}), device, &signing).unwrap();
        assert_eq!(
            envelope.verify_by(Context::LogEntry, device, &Signer::public_key(&signing)),
            Err(Error::Signature)
        );
    }

    #[test]
    fn tampered_payloads_signatures_and_foreign_keys_fail() {
        let signing = key();
        let device = Id::random();
        let mut envelope =
            Envelope::seal(Context::Index, &json!({"v": 1}), device, &signing).unwrap();
        assert!(
            envelope
                .verify_by(Context::Index, device, &Signer::public_key(&key()))
                .is_err()
        );
        let mut forged = envelope.clone();
        forged.signatures[0].signature.0[0] ^= 1;
        assert!(
            forged
                .verify_by(Context::Index, device, &Signer::public_key(&signing))
                .is_err()
        );
        let mut stripped = envelope.clone();
        stripped.signatures[0]
            .signature
            .0
            .truncate(composite::ML_DSA_SIGNATURE_LEN);
        assert!(
            stripped
                .verify_by(Context::Index, device, &Signer::public_key(&signing))
                .is_err()
        );
        envelope.payload.0[1] ^= 1;
        assert!(
            envelope
                .verify_by(Context::Index, device, &Signer::public_key(&signing))
                .is_err()
        );
    }

    #[test]
    fn a_missing_signer_fails() {
        let signing = key();
        let envelope = Envelope::seal(Context::Index, &json!({}), Id::random(), &signing).unwrap();
        assert!(
            envelope
                .verify_by(Context::Index, Id::random(), &Signer::public_key(&signing))
                .is_err()
        );
    }

    #[test]
    fn co_signatures_cover_the_same_payload() {
        let first = key();
        let second = key();
        let (a, b) = (Id::random(), Id::random());
        let mut envelope = Envelope::seal(Context::LogEntry, &json!({}), a, &first).unwrap();
        envelope
            .add_signature(Context::LogEntry, b, &second)
            .unwrap();
        assert_eq!(envelope.signers().collect::<Vec<_>>(), vec![a, b]);
        envelope
            .verify_by(Context::LogEntry, b, &Signer::public_key(&second))
            .unwrap();
    }

    #[test]
    fn the_hash_covers_the_payload_bytes() {
        let envelope =
            Envelope::seal(Context::Index, &json!({"x": "y"}), Id::random(), &key()).unwrap();
        assert_eq!(envelope.hash(), Hash::of(br#"{"x":"y"}"#));
    }

    #[test]
    fn envelopes_round_trip_through_json() {
        let envelope =
            Envelope::seal(Context::Token, &json!({"p": 1}), Id::random(), &key()).unwrap();
        let text = serde_json::to_string(&envelope).unwrap();
        assert_eq!(serde_json::from_str::<Envelope>(&text).unwrap(), envelope);
    }

    #[test]
    fn the_message_representative_names_the_context() {
        assert_eq!(Context::Request.ctx(), b"pasejo:request/v1");
        assert_eq!(
            Context::Request.message(b"x"),
            composite::message(b"pasejo:request/v1", b"x")
        );
    }

    #[test]
    fn public_keys_carry_their_algorithm_on_the_wire() {
        let key = Signer::public_key(&key());
        let value = serde_json::to_value(&key).unwrap();
        assert_eq!(value["algorithm"], "mldsa87-p384");
        assert_eq!(serde_json::from_value::<PublicKey>(value).unwrap(), key);
        assert!(
            serde_json::from_value::<PublicKey>(json!({"algorithm": "ed25519", "key": "AAAA"}))
                .is_err()
        );
        assert!(PublicKey::from_parts("ed25519", key.bytes()).is_err());
        assert!(PublicKey::from_parts(composite::ALGORITHM, &key.bytes()[1..]).is_err());
        assert_eq!(
            PublicKey::from_parts(composite::ALGORITHM, key.bytes()).unwrap(),
            key
        );
    }

    #[test]
    fn signatures_stay_valid_for_large_payloads() {
        let payload = vec![b'a'; 1 << 20];
        let signing = key();
        let signature = sign(Context::Index, &payload, &signing).unwrap();
        assert!(signature.len() <= composite::MAX_SIGNATURE_LEN);
        let public = Signer::public_key(&signing);
        assert!(verify(Context::Index, &payload, &public, &signature).is_ok());
        let mut changed = payload;
        changed[0] = b'b';
        assert!(verify(Context::Index, &changed, &public, &signature).is_err());
    }
}
