// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Verification of JWT-SVIDs (JWT-SVID.md of the SPIFFE standards) against
//! the bundles of trust domains, without I/O.
//!
//! The key of the bundle decides the algorithm, and each key has exactly
//! one: ES256, ES384, RS256 or ML-DSA-87 (RFC 9964). The header's `alg` has
//! to name it and never selects the code that runs.

use std::collections::{BTreeMap, BTreeSet};

use ml_dsa::{EncodedVerifyingKey, MlDsa87, VerifyingKey as MlDsaVerifyingKey};
use p256::ecdsa::signature::Verifier as _;
use rsa::BoxedUint;
use serde::Deserialize;
use serde_json::{Map, Value};

use super::audience::{Origin, audience};
use super::json::{object, present};
use super::{SpiffeId, TrustDomain};
use crate::Millis;
use crate::composite::ML_DSA_PUBLIC_KEY_LEN;
use crate::encoding::{sha256, unb64};
use crate::envelope::PublicKey;

/// Longest accepted token. An ML-DSA-87 signature alone takes 6170
/// characters.
pub const MAX_TOKEN_LEN: usize = 16384;

/// How far the clocks of issuer and server may disagree.
pub const LEEWAY: Millis = 60 * 1_000;

/// Sizes of accepted RSA moduli in bits.
const RSA_BITS: std::ops::RangeInclusive<usize> = 2048..=4096;
/// Longest accepted RSA exponent in bytes; `rsa` refuses those above 33
/// bits.
const MAX_RSA_EXPONENT_LEN: usize = 8;

/// The keys of a trust domain that verify JWT-SVIDs.
#[derive(Debug, Clone)]
pub struct Bundle {
    keys: BTreeMap<String, Key>,
}

/// Why a bundle is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    #[error("the bundle is not a JWK set")]
    Malformed,
    #[error("two JWT-SVID keys of the bundle have the same key ID")]
    DuplicateKid,
    #[error("the bundle holds no usable JWT-SVID key")]
    NoUsableKey,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Map<String, Value>>,
}

impl Bundle {
    /// Reads a SPIFFE bundle, a JWK set. Only keys whose `use` is
    /// `jwt-svid` and that have a `kid` count, and of those the ones of an
    /// unsupported type, algorithm or size are left out.
    ///
    /// Which keys are usable may grow with a release, so a rule every
    /// release has to decide alike, such as one of the log's replay, must
    /// not depend on it. The caller bounds the size of `json`.
    ///
    /// # Errors
    ///
    /// Fails for anything but a JWK set, for a repeated `kid`, and when no
    /// key is usable.
    pub fn parse(json: &[u8]) -> Result<Self, BundleError> {
        let set: JwkSet = object(json).ok_or(BundleError::Malformed)?;
        let mut seen = BTreeSet::new();
        let mut keys = BTreeMap::new();
        for jwk in &set.keys {
            let Some(kid) = text(jwk, "kid").filter(|kid| !kid.is_empty()) else {
                continue;
            };
            if text(jwk, "use") != Some("jwt-svid") {
                continue;
            }
            if !seen.insert(kid) {
                return Err(BundleError::DuplicateKid);
            }
            if let Some(key) = Key::of_jwk(jwk) {
                keys.insert(kid.to_owned(), key);
            }
        }
        if keys.is_empty() {
            return Err(BundleError::NoUsableKey);
        }
        Ok(Self { keys })
    }

    /// The key a token names, or the only one when it names none.
    fn key(&self, kid: Option<&str>) -> Option<&Key> {
        match kid {
            Some(kid) => self.keys.get(kid),
            None if self.keys.len() == 1 => self.keys.values().next(),
            None => None,
        }
    }
}

fn text<'a>(jwk: &'a Map<String, Value>, member: &str) -> Option<&'a str> {
    jwk.get(member)?.as_str()
}

fn bytes(jwk: &Map<String, Value>, member: &str) -> Option<Vec<u8>> {
    unb64(text(jwk, member)?).ok()
}

/// A public key with the one algorithm it verifies.
#[derive(Debug, Clone)]
enum Key {
    Es256(p256::ecdsa::VerifyingKey),
    Es384(p384::ecdsa::VerifyingKey),
    Rs256(rsa::PublicKey),
    /// The encoded key; the expanded one is many times its size.
    MlDsa87(Box<EncodedVerifyingKey<MlDsa87>>),
}

impl Key {
    /// The key of a JWK; `None` when it is of no supported kind, is
    /// malformed, or names an algorithm its type does not have here.
    fn of_jwk(jwk: &Map<String, Value>) -> Option<Self> {
        let key = match text(jwk, "kty")? {
            "EC" => match text(jwk, "crv")? {
                "P-256" => {
                    Self::Es256(p256::ecdsa::VerifyingKey::from_sec1_bytes(&point(jwk, 32)?).ok()?)
                }
                "P-384" => {
                    Self::Es384(p384::ecdsa::VerifyingKey::from_sec1_bytes(&point(jwk, 48)?).ok()?)
                }
                _ => return None,
            },
            "RSA" => Self::Rs256(rsa_key(jwk)?),
            "AKP" => {
                let public = bytes(jwk, "pub").filter(|key| key.len() == ML_DSA_PUBLIC_KEY_LEN)?;
                Self::MlDsa87(Box::new(
                    EncodedVerifyingKey::<MlDsa87>::try_from(public.as_slice()).ok()?,
                ))
            }
            _ => return None,
        };
        match jwk.get("alg") {
            Some(alg) => (alg.as_str() == Some(key.algorithm())).then_some(key),
            // RFC 9964 requires `alg` for this key type, which other
            // algorithms share.
            None => (!matches!(key, Self::MlDsa87(_))).then_some(key),
        }
    }

    const fn algorithm(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::Es384(_) => "ES384",
            Self::Rs256(_) => "RS256",
            Self::MlDsa87(_) => "ML-DSA-87",
        }
    }

    /// Whether `signature`, in the form JWS gives it, signs `message`.
    fn verifies(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Es256(key) => p256::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::Es384(key) => p384::ecdsa::Signature::from_slice(signature)
                .is_ok_and(|signature| key.verify(message, &signature).is_ok()),
            Self::Rs256(key) => key
                .verify(
                    rsa::Pkcs1v15Sign::new::<rsa::sha2::Sha256>(),
                    &sha256(message),
                    signature,
                )
                .is_ok(),
            Self::MlDsa87(key) => {
                ml_dsa::Signature::<MlDsa87>::try_from(signature).is_ok_and(|signature| {
                    MlDsaVerifyingKey::<MlDsa87>::decode(key).verify_with_context(
                        message,
                        &[],
                        &signature,
                    )
                })
            }
        }
    }
}

/// The uncompressed point of an EC JWK whose coordinates have the curve's
/// full width, as RFC 7518 (6.2.1.2) requires.
fn point(jwk: &Map<String, Value>, width: usize) -> Option<Vec<u8>> {
    let mut point = vec![0x04];
    for coordinate in ["x", "y"] {
        point.extend(bytes(jwk, coordinate).filter(|bytes| bytes.len() == width)?);
    }
    Some(point)
}

fn rsa_key(jwk: &Map<String, Value>) -> Option<rsa::PublicKey> {
    // Checked before the bytes become numbers.
    let modulus = bytes(jwk, "n").filter(|n| n.len() <= RSA_BITS.end() / 8)?;
    let exponent = bytes(jwk, "e").filter(|e| (1..=MAX_RSA_EXPONENT_LEN).contains(&e.len()))?;
    rsa::PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(&modulus),
        BoxedUint::from_be_slice_vartime(&exponent),
        RSA_BITS,
    )
    .ok()
}

/// What a verified token says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Svid {
    pub spiffe_id: SpiffeId,
    /// The token's `exp`, without [`LEEWAY`]. It may lie up to that much in
    /// the past.
    pub expires: Millis,
}

/// The check a token failed. It carries nothing of the token, so it can be
/// logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the token is too long")]
    TooLong,
    #[error("the token is malformed")]
    Malformed,
    #[error("the token's header is not that of a JWT-SVID")]
    Header,
    #[error("the token's subject is not a SPIFFE ID")]
    Subject,
    #[error("the token's trust domain is not trusted")]
    UnknownTrustDomain,
    #[error("the trust domain's bundle has no key for the token")]
    UnknownKey,
    #[error("the token's algorithm is not that of its key")]
    Algorithm,
    #[error("the token's signature does not verify")]
    Signature,
    #[error("the token was issued for another server or device key")]
    Audience,
    #[error("the token has expired")]
    Expired,
    #[error("the token is not valid yet")]
    NotYetValid,
}

/// The header parameters JWT-SVID.md (section 2) allows.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Header {
    alg: String,
    #[serde(default, deserialize_with = "present")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "present")]
    typ: Option<String>,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    aud: Audiences,
    exp: u64,
    #[serde(default, deserialize_with = "present")]
    nbf: Option<u64>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audiences {
    One(String),
    Many(Vec<String>),
}

impl Audiences {
    /// Whether `expected` is the only audience.
    fn is_only(&self, expected: &str) -> bool {
        match self {
            Self::One(audience) => audience == expected,
            Self::Many(audiences) => matches!(audiences.as_slice(), [one] if one == expected),
        }
    }
}

/// Verifies the JWT-SVID `token` of a device that signs in with
/// `signing_key` at the server at `origin`.
///
/// `iss` is not looked at, since SPIRE omits it by default; the trust domain
/// of the subject picks the bundle.
///
/// ECDSA signatures are malleable: a second token with other bytes verifies
/// as well. The token's bytes therefore must not serve as a key against
/// replay.
///
/// # Errors
///
/// Fails with the first check the token does not pass.
pub fn verify(
    token: &str,
    bundles: &BTreeMap<TrustDomain, Bundle>,
    origin: &Origin,
    signing_key: &PublicKey,
    now: Millis,
) -> Result<Svid, Refusal> {
    if token.len() > MAX_TOKEN_LEN {
        return Err(Refusal::TooLong);
    }
    let (signed, signature) = token.rsplit_once('.').ok_or(Refusal::Malformed)?;
    // A further dot fails to decode with the claims.
    let (header, claims) = signed.split_once('.').ok_or(Refusal::Malformed)?;
    let (header, claims, signature) = (part(header)?, part(claims)?, part(signature)?);

    let header: Header = object(&header).ok_or(Refusal::Header)?;
    if !matches!(header.typ.as_deref(), None | Some("JWT" | "JOSE")) {
        return Err(Refusal::Header);
    }
    let claims: Claims = object(&claims).ok_or(Refusal::Malformed)?;
    let spiffe_id = SpiffeId::parse(&claims.sub).map_err(|_| Refusal::Subject)?;

    let key = bundles
        .get(&spiffe_id.trust_domain())
        .ok_or(Refusal::UnknownTrustDomain)?
        .key(header.kid.as_deref())
        .ok_or(Refusal::UnknownKey)?;
    if header.alg != key.algorithm() {
        return Err(Refusal::Algorithm);
    }
    if !key.verifies(signed.as_bytes(), &signature) {
        return Err(Refusal::Signature);
    }

    if !claims.aud.is_only(&audience(origin, signing_key)) {
        return Err(Refusal::Audience);
    }
    let expires = millis(claims.exp)?;
    let not_before = claims.nbf.map(millis).transpose()?;
    if now >= expires.saturating_add(LEEWAY) {
        return Err(Refusal::Expired);
    }
    if not_before.is_some_and(|not_before| now.saturating_add(LEEWAY) < not_before) {
        return Err(Refusal::NotYetValid);
    }
    Ok(Svid { spiffe_id, expires })
}

/// Decodes one part of the compact form.
fn part(text: &str) -> Result<Vec<u8>, Refusal> {
    unb64(text)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .ok_or(Refusal::Malformed)
}

fn millis(seconds: u64) -> Result<Millis, Refusal> {
    seconds.checked_mul(1_000).ok_or(Refusal::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The payload of the RFC's token is a sentence, so only the signature
    /// step applies to it.
    #[test]
    fn the_jws_of_rfc_9964_verifies_under_its_key() {
        let vector: Value =
            serde_json::from_str(include_str!("../../tests/rfc9964/ml-dsa-87.json")).unwrap();
        let key = Key::of_jwk(vector["jwk"].as_object().unwrap()).unwrap();
        assert_eq!(key.algorithm(), "ML-DSA-87");
        let (signed, signature) = vector["jws"].as_str().unwrap().rsplit_once('.').unwrap();
        let mut signature = unb64(signature).unwrap();
        assert!(key.verifies(signed.as_bytes(), &signature));
        assert!(!key.verifies(&signed.as_bytes()[1..], &signature));
        signature[0] ^= 1;
        assert!(!key.verifies(signed.as_bytes(), &signature));
    }
}
