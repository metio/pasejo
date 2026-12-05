// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The composite signature against RFC 10073's own test vector for
//! `id-MLDSA87-ECDSA-P384-SHA512`, and the forms of a signature or key that
//! must not verify.

#![allow(clippy::unwrap_used)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use p384::ecdsa::Signature as EcdsaSignature;
use p384::elliptic_curve::scalar::IsHigh as _;
use pasejo_protocol::composite::{
    self, CompositeKey, EcdsaKey, LABEL, ML_DSA_PUBLIC_KEY_LEN, ML_DSA_SIGNATURE_LEN, MlDsaKey,
    PREFIX,
};
use sha2::{Digest, Sha512};

struct Vector {
    message: Vec<u8>,
    ctx: Vec<u8>,
    public: Vec<u8>,
    private: Vec<u8>,
    signature: Vec<u8>,
    signature_with_context: Vec<u8>,
}

fn vector() -> Vector {
    let json: serde_json::Value =
        serde_json::from_str(include_str!("rfc10073/mldsa87-p384.json")).unwrap();
    assert_eq!(json["tcId"], "id-MLDSA87-ECDSA-P384-SHA512");
    let field = |name: &str| STANDARD.decode(json[name].as_str().unwrap()).unwrap();
    Vector {
        message: field("m"),
        ctx: field("ctx"),
        public: field("pk"),
        private: field("sk"),
        signature: field("s"),
        signature_with_context: field("sWithContext"),
    }
}

fn ecdsa_half(signature: &[u8]) -> EcdsaSignature {
    EcdsaSignature::from_der(&signature[ML_DSA_SIGNATURE_LEN..]).unwrap()
}

fn with_ecdsa_half(signature: &[u8], ecdsa: &[u8]) -> Vec<u8> {
    let mut changed = signature[..ML_DSA_SIGNATURE_LEN].to_vec();
    changed.extend_from_slice(ecdsa);
    changed
}

#[test]
fn the_rfc_signatures_verify_under_the_rfc_public_key() {
    let vector = vector();
    assert_eq!(vector.public.len(), composite::PUBLIC_KEY_LEN);
    composite::verify(&vector.public, b"", &vector.message, &vector.signature).unwrap();
    composite::verify(
        &vector.public,
        &vector.ctx,
        &vector.message,
        &vector.signature_with_context,
    )
    .unwrap();
}

#[test]
fn the_rfc_signatures_carry_a_high_s_which_verifiers_accept() {
    let vector = vector();
    assert!(bool::from(ecdsa_half(&vector.signature).s().is_high()));
    composite::verify(&vector.public, b"", &vector.message, &vector.signature).unwrap();
}

#[test]
fn the_rfc_private_key_derives_the_rfc_public_key_and_signs_for_it() {
    let vector = vector();
    let key = CompositeKey::from_rfc_private_key(&vector.private).unwrap();
    assert_eq!(key.encoded_public_key(), vector.public);
    let signature = key.sign(&vector.ctx, &vector.message);
    composite::verify(&vector.public, &vector.ctx, &vector.message, &signature).unwrap();
    assert!(!bool::from(ecdsa_half(&signature).s().is_high()));
}

#[test]
fn signatures_do_not_verify_under_another_context_or_message() {
    let vector = vector();
    assert!(
        composite::verify(
            &vector.public,
            &vector.ctx,
            &vector.message,
            &vector.signature
        )
        .is_err()
    );
    assert!(
        composite::verify(
            &vector.public,
            b"",
            &vector.message,
            &vector.signature_with_context
        )
        .is_err()
    );
    assert!(composite::verify(&vector.public, b"", b"another message", &vector.signature).is_err());
}

#[test]
fn a_signature_with_one_half_stripped_does_not_verify() {
    let vector = vector();
    let (ml_dsa, ecdsa) = vector.signature.split_at(ML_DSA_SIGNATURE_LEN);
    assert!(composite::verify(&vector.public, b"", &vector.message, ml_dsa).is_err());
    assert!(composite::verify(&vector.public, b"", &vector.message, ecdsa).is_err());
    let mut swapped = ecdsa.to_vec();
    swapped.extend_from_slice(ml_dsa);
    assert!(composite::verify(&vector.public, b"", &vector.message, &swapped).is_err());
}

#[test]
fn a_half_from_another_key_does_not_verify() {
    let vector = vector();
    let rfc = CompositeKey::from_rfc_private_key(&vector.private).unwrap();
    let other = CompositeKey::generate();
    let message = composite::message(b"", &vector.message);

    let foreign_ecdsa =
        composite::assemble(&rfc.ml_dsa.sign(&message), &other.ecdsa.sign(&message)).unwrap();
    assert!(composite::verify(&vector.public, b"", &vector.message, &foreign_ecdsa).is_err());

    let foreign_ml_dsa =
        composite::assemble(&other.ml_dsa.sign(&message), &rfc.ecdsa.sign(&message)).unwrap();
    assert!(composite::verify(&vector.public, b"", &vector.message, &foreign_ml_dsa).is_err());

    // A public key whose halves belong to different keys verifies neither.
    let mut mixed = vector.public[..ML_DSA_PUBLIC_KEY_LEN].to_vec();
    mixed.extend_from_slice(&other.ecdsa.public_key());
    assert!(composite::verify(&mixed, b"", &vector.message, &vector.signature).is_err());
}

#[test]
fn halves_over_another_label_do_not_verify() {
    let key = CompositeKey::generate();
    let public = key.encoded_public_key();
    // M' with the ML-DSA-65 composite's label in place of this one's.
    let mut message = PREFIX.to_vec();
    message.extend_from_slice(b"COMPSIG-MLDSA65-Ed25519-SHA512");
    message.push(3);
    message.extend_from_slice(b"ctx");
    message.extend_from_slice(&Sha512::digest(b"payload"));
    let signature =
        composite::assemble(&key.ml_dsa.sign(&message), &key.ecdsa.sign(&message)).unwrap();
    assert!(composite::verify(&public, b"ctx", b"payload", &signature).is_err());

    // The right M' with only the ECDSA half over the wrong one.
    let right = composite::message(b"ctx", b"payload");
    let signature =
        composite::assemble(&key.ml_dsa.sign(&right), &key.ecdsa.sign(&message)).unwrap();
    assert!(composite::verify(&public, b"ctx", b"payload", &signature).is_err());
    assert!(right.starts_with(PREFIX) && right[PREFIX.len()..].starts_with(LABEL));
}

#[test]
fn non_der_encodings_of_the_ecdsa_half_do_not_verify() {
    let vector = vector();
    let der = &vector.signature[ML_DSA_SIGNATURE_LEN..];
    assert_eq!(der[0], 0x30);
    let body = &der[2..];

    // The sequence length in BER's long form.
    let mut long_form = vec![0x30, 0x81, der[1]];
    long_form.extend_from_slice(body);
    // r with a redundant leading zero.
    let r_len = usize::from(body[1]);
    let mut padded = vec![0x30, der[1] + 1, 0x02, body[1] + 1, 0x00];
    padded.extend_from_slice(&body[2..]);
    // A trailing byte after the sequence.
    let mut trailing = der.to_vec();
    trailing.push(0);
    // A truncated sequence.
    let truncated = &der[..der.len() - 1];

    for encoding in [long_form.as_slice(), &padded, &trailing, truncated] {
        let changed = with_ecdsa_half(&vector.signature, encoding);
        assert!(
            composite::verify(&vector.public, b"", &vector.message, &changed).is_err(),
            "{encoding:02x?}"
        );
    }
    assert!(r_len >= 48);
}

#[test]
fn a_low_s_and_a_high_s_signature_both_verify() {
    let key = CompositeKey::generate();
    let public = key.encoded_public_key();
    let signature = key.sign(b"ctx", b"payload");
    let ecdsa = ecdsa_half(&signature);
    assert!(!bool::from(ecdsa.s().is_high()));
    let (r, s) = ecdsa.split_scalars();
    let high = EcdsaSignature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    assert!(bool::from(high.s().is_high()));
    let changed = with_ecdsa_half(&signature, high.to_der().as_bytes());
    composite::verify(&public, b"ctx", b"payload", &changed).unwrap();

    // Joining halves normalizes the high s.
    let joined =
        composite::assemble(&signature[..ML_DSA_SIGNATURE_LEN], high.to_der().as_bytes()).unwrap();
    assert_eq!(joined, signature);
}

#[test]
fn raw_signatures_become_low_s_der() {
    let key = EcdsaKey::generate();
    let der = key.sign(b"m");
    let raw: [u8; 96] = EcdsaSignature::from_der(&der)
        .unwrap()
        .to_bytes()
        .as_slice()
        .try_into()
        .unwrap();
    assert_eq!(composite::der_from_raw(&raw).unwrap(), der);
    assert!(composite::der_from_raw(&[0; 96]).is_err());
}

#[test]
fn malformed_halves_are_refused_when_joining() {
    let key = MlDsaKey::generate();
    let ecdsa = EcdsaKey::generate().sign(b"m");
    let ml_dsa = key.sign(b"m");
    assert!(composite::assemble(&ml_dsa[1..], &ecdsa).is_err());
    let mut trailing = ecdsa.clone();
    trailing.push(0);
    assert!(composite::assemble(&ml_dsa, &trailing).is_err());
    composite::assemble(&ml_dsa, &ecdsa).unwrap();
}

#[test]
fn malformed_rfc_private_keys_are_refused() {
    let vector = vector();
    assert!(CompositeKey::from_rfc_private_key(&vector.private[..32]).is_err());
    assert!(CompositeKey::from_rfc_private_key(&vector.private[..40]).is_err());
}
