// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Hybrid signatures: Ed25519 and ML-DSA-65 over one message, both of which
//! must verify.
//!
//! The construction is the composite ML-DSA of RFC 10073 for
//! `id-MLDSA65-Ed25519-SHA512` (sections 2.2, 3.2, 3.3 and 6). Both halves
//! sign the message representative
//!
//! ```text
//! M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)
//! ```
//!
//! where `Prefix` is `CompositeAlgorithmSignatures2025`, `Label` is
//! `COMPSIG-MLDSA65-Ed25519-SHA512`, `len(ctx)` is one byte and `ctx` is
//! `"pasejo:" ‖` the label of the [`crate::envelope::Context`]. ML-DSA-65
//! (FIPS 204, algorithm 2) signs `M'` with `Label` as its context string;
//! Ed25519 (RFC 8032) signs `M'`. The halves travel as separate fields
//! instead of the RFC's concatenation `mldsaSig ‖ tradSig`, so a classic
//! verifier still finds the Ed25519 half where it always was.
//!
//! A classic signature covers `"pasejo:" ‖ label ‖ 0x00 ‖ SHA-256(M)`, which
//! never starts with `Prefix`, so the Ed25519 half of a hybrid signature does
//! not verify as a classic signature once the ML-DSA half is stripped.
//!
//! ML-DSA keys are kept as their 32-byte FIPS 204 seed (`ξ` of
//! `ML-DSA.KeyGen_internal`, algorithm 6). Signing is hedged: each signature
//! draws 32 fresh random bytes for `rnd`, as FIPS 204 recommends over the
//! deterministic variant.

use ml_dsa::{EncodedVerifyingKey, MlDsa65, Seed, SigningKey as MlDsaSigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use crate::Error;

/// The prefix of every composite message representative (RFC 10073, 2.2).
pub const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// The label of `id-MLDSA65-Ed25519-SHA512` (RFC 10073, section 6), which
/// is also ML-DSA's context string.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Length of an ML-DSA-65 public key (FIPS 204, table 2).
pub const ML_DSA_PUBLIC_KEY_LEN: usize = 1952;
/// Length of an ML-DSA-65 signature (FIPS 204, table 2).
pub const ML_DSA_SIGNATURE_LEN: usize = 3309;
/// Length of an ML-DSA seed.
pub const ML_DSA_SEED_LEN: usize = 32;
/// Longest message representative [`message`] builds: the fixed parts, a
/// 255-byte context and a SHA-512 digest.
pub const MAX_MESSAGE_LEN: usize = PREFIX.len() + LABEL.len() + 1 + 255 + 64;

/// The message representative `M'` both halves sign.
///
/// # Panics
///
/// Never for the contexts of this crate; a context longer than 255 bytes is
/// a programming error.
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

/// An ML-DSA-65 signing key, kept with its seed.
pub struct MlDsaKey(MlDsaSigningKey<MlDsa65>);

impl MlDsaKey {
    /// Derives the key from its 32-byte seed (FIPS 204, algorithm 6).
    #[must_use]
    pub fn from_seed(seed: &[u8; ML_DSA_SEED_LEN]) -> Self {
        Self(MlDsaSigningKey::from_seed(&Seed::from(*seed)))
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
        Zeroizing::new(self.0.to_seed().into())
    }

    /// The encoded public key.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        self.0.expanded_key().verifying_key().encode().to_vec()
    }

    /// Signs a message representative with `Label` as context string, hedged.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.sign_with(message, &crate::encoding::random::<32>())
    }

    /// Signs with the given `rnd`; all zeros is FIPS 204's deterministic
    /// variant, which the test vectors use.
    #[must_use]
    pub fn sign_with(&self, message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
        // ML-DSA.Sign builds 0x00 ‖ len(ctx) ‖ ctx ‖ M before
        // ML-DSA.Sign_internal (FIPS 204, algorithm 2, line 10).
        let header = [0, u8::try_from(LABEL.len()).unwrap_or(u8::MAX)];
        self.0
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

/// Checks that `key` has the length of an ML-DSA-65 public key.
///
/// # Errors
///
/// Fails for any other length.
pub const fn check_public_key(key: &[u8]) -> Result<(), Error> {
    if key.len() == ML_DSA_PUBLIC_KEY_LEN {
        Ok(())
    } else {
        Err(Error::Encoding("ML-DSA-65 public key"))
    }
}

/// Verifies an ML-DSA-65 signature over a message representative.
///
/// # Errors
///
/// Fails for malformed keys or signatures and signatures that do not
/// verify.
pub fn verify_ml_dsa(public: &[u8], message: &[u8], signature: &[u8]) -> Result<(), Error> {
    let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public).map_err(|_| Error::Signature)?;
    let key = VerifyingKey::<MlDsa65>::decode(&encoded);
    let signature =
        ml_dsa::Signature::<MlDsa65>::try_from(signature).map_err(|_| Error::Signature)?;
    if key.verify_with_context(message, LABEL, &signature) {
        Ok(())
    } else {
        Err(Error::Signature)
    }
}

/// Verifies both halves of a hybrid signature over `payload` for `ctx`.
///
/// # Errors
///
/// Fails unless both halves verify.
pub fn verify(
    ctx: &[u8],
    payload: &[u8],
    ed25519: &[u8; 32],
    ml_dsa: &[u8],
    ed25519_signature: &[u8; 64],
    ml_dsa_signature: &[u8],
) -> Result<(), Error> {
    let message = message(ctx, payload);
    verify_ml_dsa(ml_dsa, &message, ml_dsa_signature)?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(ed25519).map_err(|_| Error::Signature)?;
    key.verify_strict(
        &message,
        &ed25519_dalek::Signature::from_bytes(ed25519_signature),
    )
    .map_err(|_| Error::Signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_message_representative_follows_rfc_10073() {
        let message = message(b"ctx", b"payload");
        assert!(
            message.starts_with(
                b"CompositeAlgorithmSignatures2025COMPSIG-MLDSA65-Ed25519-SHA512\x03ctx"
            )
        );
        assert_eq!(&message[66..], Sha512::digest(b"payload").as_slice());
        assert!(message.len() <= MAX_MESSAGE_LEN);
    }

    #[test]
    fn ml_dsa_signatures_verify_only_for_their_message_and_key() {
        let key = MlDsaKey::from_seed(&[7; 32]);
        let public = key.public_key();
        assert_eq!(public.len(), ML_DSA_PUBLIC_KEY_LEN);
        let signature = key.sign(b"m");
        assert_eq!(signature.len(), ML_DSA_SIGNATURE_LEN);
        verify_ml_dsa(&public, b"m", &signature).unwrap();
        assert!(verify_ml_dsa(&public, b"n", &signature).is_err());
        let other = MlDsaKey::from_seed(&[8; 32]).public_key();
        assert!(verify_ml_dsa(&other, b"m", &signature).is_err());
        assert!(verify_ml_dsa(&public[1..], b"m", &signature).is_err());
        assert!(verify_ml_dsa(&public, b"m", &signature[1..]).is_err());
    }

    #[test]
    fn the_seed_reproduces_the_key() {
        let key = MlDsaKey::generate();
        assert_eq!(
            MlDsaKey::from_seed(&key.seed()).public_key(),
            key.public_key()
        );
    }

    #[test]
    fn the_deterministic_variant_repeats_and_the_hedged_one_does_not() {
        let key = MlDsaKey::from_seed(&[1; 32]);
        assert_eq!(key.sign_with(b"m", &[0; 32]), key.sign_with(b"m", &[0; 32]));
        assert_ne!(key.sign(b"m"), key.sign(b"m"));
    }

    #[test]
    fn the_context_string_is_the_label() {
        let key = MlDsaKey::from_seed(&[2; 32]);
        let signature = key.sign(b"m");
        let encoded =
            EncodedVerifyingKey::<MlDsa65>::try_from(key.public_key().as_slice()).unwrap();
        let verifying = VerifyingKey::<MlDsa65>::decode(&encoded);
        let signature = ml_dsa::Signature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
        assert!(verifying.verify_with_context(b"m", LABEL, &signature));
        assert!(!verifying.verify_with_context(b"m", b"", &signature));
    }
}
