// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Composite ML-DSA signatures: `id-MLDSA87-ECDSA-P384-SHA512` of RFC 10073
//! (sections 2.2, 3.2, 3.3, 4 and 6, OID 1.3.6.1.5.5.7.6.49).
//!
//! Both halves sign the message representative
//!
//! ```text
//! M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! where `Prefix` is `CompositeAlgorithmSignatures2025`, `Label` is
//! `COMPSIG-MLDSA87-ECDSA-P384-SHA512` and `len(ctx)` is one byte. ML-DSA-87
//! (FIPS 204, algorithm 2) signs `M'` with `Label` as its context string;
//! ECDSA on P-384 signs `M'` with SHA-384 (`ecdsa-with-SHA384`).
//!
//! The wire forms are the RFC's:
//!
//! - public key: `mldsaPK ‖ Q`, the 2592-byte ML-DSA-87 key followed by the
//!   97-byte uncompressed X9.62 point;
//! - signature: `mldsaSig ‖ Ecdsa-Sig-Value`, the 4627-byte ML-DSA-87 signature
//!   followed by the DER encoding of `(r, s)`;
//! - private key (read only, for the RFC's vectors): the 32-byte ML-DSA seed
//!   followed by a DER `ECPrivateKey`.
//!
//! Verifiers require the ECDSA half in exact DER and accept a high `s`, as
//! the RFC's own vectors carry one. Signers normalize `s` to the low half.
//! ML-DSA keys are kept as their 32-byte FIPS 204 seed, and signing is
//! hedged: each signature draws 32 fresh random bytes for `rnd`.

use ml_dsa::{EncodedVerifyingKey, MlDsa87, Seed, SigningKey as MlDsaSigningKey, VerifyingKey};
use p384::ecdsa::signature::{Signer as _, Verifier as _};
use p384::ecdsa::{
    Signature as EcdsaSignature, SigningKey as EcdsaSigningKey, VerifyingKey as EcdsaVerifyingKey,
};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::Error;

/// The prefix of every composite message representative (RFC 10073, 2.2).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The label of `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073, section 6),
/// which is also ML-DSA's context string.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";
/// The name pasejo's wire format gives this algorithm in a tagged key.
pub const ALGORITHM: &str = "mldsa87-p384";
/// Length of an ML-DSA-87 public key (FIPS 204, table 2).
pub const ML_DSA_PUBLIC_KEY_LEN: usize = 2592;
/// Length of an ML-DSA-87 signature (FIPS 204, table 2).
pub const ML_DSA_SIGNATURE_LEN: usize = 4627;
/// Length of an ML-DSA seed.
pub const ML_DSA_SEED_LEN: usize = 32;
/// Length of an uncompressed P-384 point.
pub const ECDSA_PUBLIC_KEY_LEN: usize = 97;
/// Length of a P-384 private scalar.
pub const ECDSA_SCALAR_LEN: usize = 48;
/// Longest DER `Ecdsa-Sig-Value` on P-384: a sequence of two 49-byte
/// integers.
pub const MAX_ECDSA_SIGNATURE_LEN: usize = 104;
/// Shortest DER `Ecdsa-Sig-Value`: a sequence of two one-byte integers.
pub const MIN_ECDSA_SIGNATURE_LEN: usize = 8;
/// Length of a composite public key.
pub const PUBLIC_KEY_LEN: usize = ML_DSA_PUBLIC_KEY_LEN + ECDSA_PUBLIC_KEY_LEN;
/// Longest composite signature.
pub const MAX_SIGNATURE_LEN: usize = ML_DSA_SIGNATURE_LEN + MAX_ECDSA_SIGNATURE_LEN;
/// Longest message representative [`message`] builds: the fixed parts, a
/// 255-byte context and a SHA-512 digest.
pub const MAX_MESSAGE_LEN: usize = PREFIX.len() + LABEL.len() + 1 + 255 + 64;

/// The message representative `M'` both halves sign.
///
/// A context longer than 255 bytes is cut to 255; the contexts of this crate
/// are far shorter.
#[must_use]
pub fn message(ctx: &[u8], payload: &[u8]) -> Vec<u8> {
    let length = u8::try_from(ctx.len()).unwrap_or(u8::MAX);
    let ctx = &ctx[..usize::from(length)];
    let mut message = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    message.extend_from_slice(PREFIX);
    message.extend_from_slice(LABEL);
    message.push(length);
    message.extend_from_slice(ctx);
    message.extend_from_slice(&Sha512::digest(payload));
    message
}

/// An ML-DSA-87 signing key, kept as its 32-byte seed.
///
/// The expanded key is derived for each use instead of being held. It is
/// many times the seed's size, and every value holding it (the server's
/// keys, a future awaiting across a signature) would grow by that much;
/// the Worker's wasm32 stack cannot afford several such copies.
#[derive(Clone)]
pub struct MlDsaKey(Zeroizing<[u8; ML_DSA_SEED_LEN]>);

impl MlDsaKey {
    /// The key of a 32-byte seed (FIPS 204, algorithm 6).
    #[must_use]
    pub fn from_seed(seed: &[u8; ML_DSA_SEED_LEN]) -> Self {
        Self(Zeroizing::new(*seed))
    }

    fn expanded(&self) -> MlDsaSigningKey<MlDsa87> {
        MlDsaSigningKey::from_seed(&Seed::from(*self.0))
    }

    /// A key from a fresh random seed.
    #[must_use]
    pub fn generate() -> Self {
        let seed = Zeroizing::new(crate::encoding::random::<ML_DSA_SEED_LEN>());
        Self::from_seed(&seed)
    }

    /// The seed, which is the key's only serialization.
    #[must_use]
    pub fn seed(&self) -> Zeroizing<[u8; ML_DSA_SEED_LEN]> {
        self.0.clone()
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.expanded()
            .expanded_key()
            .verifying_key()
            .encode()
            .to_vec()
    }

    /// Signs a message representative with [`LABEL`] as context string,
    /// hedged.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with(message, &crate::encoding::random::<32>())
    }

    /// Signs with the given `rnd`; all zeros is FIPS 204's deterministic
    /// variant, which test vectors use.
    #[must_use]
    pub fn sign_with(&self, message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        // ML-DSA.Sign builds 0x00 ‖ len(ctx) ‖ ctx ‖ M before
        // ML-DSA.Sign_internal (FIPS 204, algorithm 2, line 10).
        let header = [0, u8::try_from(LABEL.len()).unwrap_or(u8::MAX)];
        self.expanded()
            .expanded_key()
            .sign_internal(&[&header, LABEL, message], &(*rnd).into())
            .encode()
            .to_vec()
    }
}

impl std::fmt::Debug for MlDsaKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("MlDsaKey(..)")
    }
}

/// An ECDSA P-384 signing key.
#[derive(Clone)]
pub struct EcdsaKey(EcdsaSigningKey);

impl EcdsaKey {
    /// The key with the given big-endian scalar.
    ///
    /// # Errors
    ///
    /// Fails for zero and for scalars not below the group order.
    pub fn from_scalar(scalar: &[u8; ECDSA_SCALAR_LEN]) -> Result<Self, Error> {
        EcdsaSigningKey::from_slice(scalar)
            .map(Self)
            .map_err(|_| Error::Encoding("P-384 private key"))
    }

    /// The key of a DER `ECPrivateKey` (RFC 5915) on P-384.
    ///
    /// # Errors
    ///
    /// Fails when the structure does not parse or names another curve.
    pub fn from_sec1_der(der: &[u8]) -> Result<Self, Error> {
        let secret = p384::SecretKey::from_sec1_der(der)
            .map_err(|_| Error::Encoding("P-384 private key"))?;
        Ok(Self(EcdsaSigningKey::from(secret)))
    }

    /// A fresh random key.
    #[must_use]
    pub fn generate() -> Self {
        Self(EcdsaSigningKey::random(&mut rand_core::OsRng))
    }

    /// The big-endian scalar, which is the key's serialization.
    #[must_use]
    pub fn scalar(&self) -> Zeroizing<[u8; ECDSA_SCALAR_LEN]> {
        Zeroizing::new(self.0.to_bytes().into())
    }

    /// The uncompressed public point.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0
            .verifying_key()
            .to_encoded_point(false)
            .as_bytes()
            .to_vec()
    }

    /// Signs a message representative with SHA-384 (RFC 6979 nonces) and
    /// returns the DER signature with a low `s`.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: EcdsaSignature = self.0.sign(message);
        let signature = signature.normalize_s().unwrap_or(signature);
        signature.to_der().as_bytes().to_vec()
    }
}

impl std::fmt::Debug for EcdsaKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EcdsaKey(..)")
    }
}

/// A composite signing key held in memory: both halves.
#[derive(Debug, Clone)]
pub struct CompositeKey {
    pub ml_dsa: MlDsaKey,
    pub ecdsa: EcdsaKey,
}

/// The version tag of a composite key's text form.
const TEXT_VERSION: &str = "v1";

impl CompositeKey {
    /// The key's text form, one line:
    /// `v1:mldsa87-p384:<base64url(ML-DSA-87 seed (32 bytes) ‖ P-384 scalar
    /// (48 bytes))>`, unpadded base64url as everywhere in the protocol. The
    /// CLI's `signing.key`, paper device files and the bridge's device file
    /// hold keys in this form.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(ML_DSA_SEED_LEN + ECDSA_SCALAR_LEN));
        bytes.extend_from_slice(&*self.ml_dsa.seed());
        bytes.extend_from_slice(&*self.ecdsa.scalar());
        Zeroizing::new(format!(
            "{TEXT_VERSION}:{ALGORITHM}:{}",
            crate::encoding::b64(&bytes)
        ))
    }

    /// Parses the text form of [`CompositeKey::to_text`], surrounding
    /// whitespace allowed; `None` for anything else, including keys of
    /// other versions or algorithms.
    #[must_use]
    pub fn from_text(text: &str) -> Option<Self> {
        let rest = text
            .trim()
            .strip_prefix(TEXT_VERSION)?
            .strip_prefix(':')?
            .strip_prefix(ALGORITHM)?
            .strip_prefix(':')?;
        let bytes = Zeroizing::new(crate::encoding::unb64(rest).ok()?);
        if bytes.len() != ML_DSA_SEED_LEN + ECDSA_SCALAR_LEN {
            return None;
        }
        let (seed, scalar) = bytes.split_at(ML_DSA_SEED_LEN);
        let seed: Zeroizing<[u8; ML_DSA_SEED_LEN]> = Zeroizing::new(seed.try_into().ok()?);
        let scalar: Zeroizing<[u8; ECDSA_SCALAR_LEN]> = Zeroizing::new(scalar.try_into().ok()?);
        Some(Self {
            ml_dsa: MlDsaKey::from_seed(&seed),
            ecdsa: EcdsaKey::from_scalar(&scalar).ok()?,
        })
    }

    /// A key from fresh random halves.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            ml_dsa: MlDsaKey::generate(),
            ecdsa: EcdsaKey::generate(),
        }
    }

    /// The key of an RFC 10073 private key: the ML-DSA seed followed by a
    /// DER `ECPrivateKey`.
    ///
    /// # Errors
    ///
    /// Fails when either half does not parse.
    pub fn from_rfc_private_key(private: &[u8]) -> Result<Self, Error> {
        if private.len() <= ML_DSA_SEED_LEN {
            return Err(Error::Encoding("composite private key"));
        }
        let (seed, der) = private.split_at(ML_DSA_SEED_LEN);
        let seed: &[u8; ML_DSA_SEED_LEN] = seed
            .try_into()
            .map_err(|_| Error::Encoding("composite private key"))?;
        Ok(Self {
            ml_dsa: MlDsaKey::from_seed(seed),
            ecdsa: EcdsaKey::from_sec1_der(der)?,
        })
    }

    /// The composite public key `mldsaPK ‖ Q`.
    #[must_use]
    pub fn encoded_public_key(&self) -> Vec<u8> {
        let mut key = self.ml_dsa.public_key();
        key.extend_from_slice(&self.ecdsa.public_key());
        key
    }

    /// Signs `payload` for the application context `ctx`, hedged.
    #[must_use]
    pub fn sign(&self, ctx: &[u8], payload: &[u8]) -> Vec<u8> {
        let message = message(ctx, payload);
        let mut signature = self.ml_dsa.sign(&message);
        signature.extend_from_slice(&self.ecdsa.sign(&message));
        signature
    }
}

/// Joins the halves of a composite signature made separately, for example
/// by keys in different key stores. The ECDSA half may come with a high
/// `s`; it is normalized to the low half.
///
/// # Errors
///
/// Fails when either half has the wrong shape.
pub fn assemble(ml_dsa: &[u8], ecdsa_der: &[u8]) -> Result<Vec<u8>, Error> {
    if ml_dsa.len() != ML_DSA_SIGNATURE_LEN {
        return Err(Error::Encoding("ML-DSA-87 signature"));
    }
    let signature = parse_der(ecdsa_der)?;
    let signature = signature.normalize_s().unwrap_or(signature);
    let mut composite = ml_dsa.to_vec();
    composite.extend_from_slice(signature.to_der().as_bytes());
    Ok(composite)
}

/// Encodes a raw `r ‖ s` P-384 signature, as the Web Crypto API and some key
/// stores return it, as DER with a low `s`.
///
/// # Errors
///
/// Fails when `r` or `s` is zero or not below the group order.
pub fn der_from_raw(raw: &[u8; 2 * ECDSA_SCALAR_LEN]) -> Result<Vec<u8>, Error> {
    let signature =
        EcdsaSignature::from_slice(raw).map_err(|_| Error::Encoding("ECDSA signature"))?;
    let signature = signature.normalize_s().unwrap_or(signature);
    Ok(signature.to_der().as_bytes().to_vec())
}

/// Checks that `key` is a composite public key: the ML-DSA-87 length and a
/// point on P-384.
///
/// # Errors
///
/// Fails for any other length or an invalid point.
pub fn check_public_key(key: &[u8]) -> Result<(), Error> {
    split_public_key(key).map(|_| ())
}

fn split_public_key(key: &[u8]) -> Result<(VerifyingKey<MlDsa87>, EcdsaVerifyingKey), Error> {
    if key.len() != PUBLIC_KEY_LEN {
        return Err(Error::Encoding("composite public key"));
    }
    let (ml_dsa, ecdsa) = key.split_at(ML_DSA_PUBLIC_KEY_LEN);
    let encoded = EncodedVerifyingKey::<MlDsa87>::try_from(ml_dsa)
        .map_err(|_| Error::Encoding("composite public key"))?;
    // Only the uncompressed form is the RFC's encoding.
    if ecdsa.first() != Some(&0x04) {
        return Err(Error::Encoding("composite public key"));
    }
    let ecdsa = EcdsaVerifyingKey::from_sec1_bytes(ecdsa)
        .map_err(|_| Error::Encoding("composite public key"))?;
    Ok((VerifyingKey::<MlDsa87>::decode(&encoded), ecdsa))
}

/// Parses a DER `Ecdsa-Sig-Value`, refusing every other encoding of the
/// same values (BER lengths, padded integers, trailing bytes).
fn parse_der(der: &[u8]) -> Result<EcdsaSignature, Error> {
    let signature =
        EcdsaSignature::from_der(der).map_err(|_| Error::Encoding("ECDSA signature"))?;
    if signature.to_der().as_bytes() == der {
        Ok(signature)
    } else {
        Err(Error::Encoding("ECDSA signature"))
    }
}

/// Verifies a composite signature over `payload` for the application
/// context `ctx`. Both halves must verify.
///
/// # Errors
///
/// Fails for malformed keys or signatures and for signatures that do not
/// verify.
pub fn verify(public: &[u8], ctx: &[u8], payload: &[u8], signature: &[u8]) -> Result<(), Error> {
    let (ml_dsa_key, ecdsa_key) = split_public_key(public).map_err(|_| Error::Signature)?;
    if signature.len() < ML_DSA_SIGNATURE_LEN + MIN_ECDSA_SIGNATURE_LEN
        || signature.len() > MAX_SIGNATURE_LEN
    {
        return Err(Error::Signature);
    }
    let (ml_dsa, ecdsa) = signature.split_at(ML_DSA_SIGNATURE_LEN);
    let ml_dsa = ml_dsa::Signature::<MlDsa87>::try_from(ml_dsa).map_err(|_| Error::Signature)?;
    let ecdsa = parse_der(ecdsa).map_err(|_| Error::Signature)?;
    let message = message(ctx, payload);
    // Both halves are checked before the verdict, so the time taken does
    // not tell which half failed.
    let ml_dsa_ok = ml_dsa_key.verify_with_context(&message, LABEL, &ml_dsa);
    let ecdsa_ok = ecdsa_key.verify(&message, &ecdsa).is_ok();
    if ml_dsa_ok && ecdsa_ok {
        Ok(())
    } else {
        Err(Error::Signature)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_message_representative_follows_rfc_10073() {
        let message = message(b"ctx", b"payload");
        assert!(message.starts_with(
            b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA87-ECDSA-P384-SHA512\x03ctx"
        ));
        assert_eq!(
            &message[PREFIX.len() + LABEL.len() + 4..],
            Sha512::digest(b"payload").as_slice()
        );
        assert!(message.len() <= MAX_MESSAGE_LEN);
    }

    #[test]
    fn keys_and_signatures_have_the_rfc_sizes() {
        let key = CompositeKey::generate();
        assert_eq!(key.encoded_public_key().len(), PUBLIC_KEY_LEN);
        assert_eq!(key.ml_dsa.public_key().len(), ML_DSA_PUBLIC_KEY_LEN);
        assert_eq!(key.ecdsa.public_key().len(), ECDSA_PUBLIC_KEY_LEN);
        let signature = key.sign(b"ctx", b"m");
        assert!(signature.len() <= MAX_SIGNATURE_LEN);
        assert!(signature.len() >= ML_DSA_SIGNATURE_LEN + MIN_ECDSA_SIGNATURE_LEN);
    }

    #[test]
    fn the_seed_and_scalar_reproduce_the_key() {
        let key = CompositeKey::generate();
        let again = CompositeKey {
            ml_dsa: MlDsaKey::from_seed(&key.ml_dsa.seed()),
            ecdsa: EcdsaKey::from_scalar(&key.ecdsa.scalar()).unwrap(),
        };
        assert_eq!(again.encoded_public_key(), key.encoded_public_key());
    }

    #[test]
    fn zero_and_out_of_range_scalars_are_refused() {
        assert!(EcdsaKey::from_scalar(&[0; ECDSA_SCALAR_LEN]).is_err());
        assert!(EcdsaKey::from_scalar(&[0xff; ECDSA_SCALAR_LEN]).is_err());
    }

    #[test]
    fn the_deterministic_variant_repeats_and_the_hedged_one_does_not() {
        let key = MlDsaKey::from_seed(&[1; 32]);
        assert_eq!(key.sign_with(b"m", &[0; 32]), key.sign_with(b"m", &[0; 32]));
        assert_ne!(key.sign(b"m"), key.sign(b"m"));
    }

    #[test]
    fn the_ml_dsa_context_string_is_the_label() {
        let key = MlDsaKey::from_seed(&[2; 32]);
        let signature = key.sign(b"m");
        let encoded =
            EncodedVerifyingKey::<MlDsa87>::try_from(key.public_key().as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa87>::decode(&encoded);
        let signature = ml_dsa::Signature::<MlDsa87>::try_from(signature.as_slice()).unwrap();
        assert!(verifying.verify_with_context(b"m", LABEL, &signature));
        assert!(!verifying.verify_with_context(b"m", b"", &signature));
    }

    #[test]
    fn compressed_points_and_wrong_lengths_are_not_public_keys() {
        let key = CompositeKey::generate();
        let public = key.encoded_public_key();
        check_public_key(&public).unwrap();
        assert!(check_public_key(&public[1..]).is_err());
        let mut longer = public.clone();
        longer.push(0);
        assert!(check_public_key(&longer).is_err());
        let compressed = key.ecdsa.0.verifying_key().to_encoded_point(true);
        let mut other = public[..ML_DSA_PUBLIC_KEY_LEN].to_vec();
        other.extend_from_slice(compressed.as_bytes());
        other.resize(PUBLIC_KEY_LEN, 0);
        assert!(check_public_key(&other).is_err());
        let mut off_curve = public;
        off_curve[PUBLIC_KEY_LEN - 1] ^= 1;
        assert!(check_public_key(&off_curve).is_err());
    }

    #[test]
    fn the_text_form_round_trips_and_refuses_other_forms() {
        let key = CompositeKey::generate();
        let text = key.to_text();
        assert!(text.starts_with("v1:mldsa87-p384:"));
        let again = CompositeKey::from_text(&format!(" {}\n", *text)).unwrap();
        assert_eq!(again.encoded_public_key(), key.encoded_public_key());
        for other in [
            text.replacen("v1:", "v2:", 1),
            text.replacen("mldsa87-p384", "mldsa65-ed25519", 1),
            text[..text.len() - 2].to_owned(),
            crate::encoding::b64(&[1; 32]),
        ] {
            assert!(CompositeKey::from_text(&other).is_none(), "{other}");
        }
    }
}
