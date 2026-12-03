// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Request proofs: every authenticated request is signed by the device the
//! session is bound to, so a session token alone authorizes nothing.
//!
//! A session bound to a hybrid key takes only hybrid proofs, whose header
//! carries the composite signature value `mldsaSig ‖ tradSig` of RFC 10073
//! (section 4.3); a classic proof carries the 64-byte Ed25519 signature.

use ed25519_dalek::SigningKey;

use crate::encoding::{b64, random, sha256, unb64};
use crate::envelope::{Context, PublicKeys, RawSignature, sign, verify_raw};
use crate::{Error, Millis};

pub const AUTHORIZATION_SCHEME: &str = "Pasejo";
pub const TIMESTAMP_HEADER: &str = "pasejo-timestamp";
pub const NONCE_HEADER: &str = "pasejo-nonce";
pub const PROOF_HEADER: &str = "pasejo-proof";

/// How far a request's timestamp may be from the server's clock.
pub const MAX_SKEW_MILLIS: Millis = 60_000;

/// The message a request proof signs:
/// `METHOD \n path-and-query \n timestamp \n nonce \n b64(SHA-256(body)) \n
/// b64(SHA-256(token))`.
#[must_use]
pub fn message(
    method: &str,
    path_and_query: &str,
    timestamp: Millis,
    nonce: &str,
    body: &[u8],
    token: &str,
) -> Vec<u8> {
    digested_message(
        method,
        path_and_query,
        timestamp,
        nonce,
        &sha256(body),
        &sha256(token.as_bytes()),
    )
}

/// The message of [`message`] from the SHA-256 digests of the body and of
/// the token, for a verifier that holds the digests instead of the bytes.
#[must_use]
pub fn digested_message(
    method: &str,
    path_and_query: &str,
    timestamp: Millis,
    nonce: &str,
    body_sha256: &[u8; 32],
    token_sha256: &[u8; 32],
) -> Vec<u8> {
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.to_ascii_uppercase(),
        path_and_query,
        timestamp,
        nonce,
        b64(body_sha256),
        b64(token_sha256),
    )
    .into_bytes()
}

/// The headers a client adds to an authenticated request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proof {
    pub authorization: String,
    pub timestamp: String,
    pub nonce: String,
    pub proof: String,
}

/// Signs a request.
#[must_use]
pub fn prove(
    method: &str,
    path_and_query: &str,
    timestamp: Millis,
    body: &[u8],
    token: &str,
    key: &SigningKey,
) -> Proof {
    let nonce = b64(&random::<16>());
    let signature = sign(
        Context::Request,
        &message(method, path_and_query, timestamp, &nonce, body, token),
        key,
    );
    proof(
        token,
        timestamp,
        nonce,
        &RawSignature {
            ed25519: signature,
            ml_dsa: None,
        },
    )
}

/// Signs a request with a key that may refuse.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn try_prove<S: crate::envelope::Signer + ?Sized>(
    method: &str,
    path_and_query: &str,
    timestamp: Millis,
    body: &[u8],
    token: &str,
    key: &S,
) -> Result<Proof, Error> {
    let nonce = b64(&random::<16>());
    let signature = crate::envelope::try_sign(
        Context::Request,
        &message(method, path_and_query, timestamp, &nonce, body, token),
        key,
    )?;
    Ok(proof(token, timestamp, nonce, &signature))
}

fn proof(token: &str, timestamp: Millis, nonce: String, signature: &RawSignature) -> Proof {
    let value = signature.ml_dsa.as_ref().map_or_else(
        || signature.ed25519.to_vec(),
        |ml_dsa| [ml_dsa.as_slice(), &signature.ed25519].concat(),
    );
    Proof {
        authorization: format!("{AUTHORIZATION_SCHEME} {token}"),
        timestamp: timestamp.to_string(),
        nonce,
        proof: b64(&value),
    }
}

/// The parts of a received request the server checks.
#[derive(Debug, Clone, Copy)]
pub struct Received<'a> {
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub proof: &'a str,
    pub body: &'a [u8],
    pub token: &'a str,
}

/// The parts of a received request the server checks, with the body and
/// the token replaced by their SHA-256 digests.
#[derive(Debug, Clone, Copy)]
pub struct Digested<'a> {
    pub method: &'a str,
    pub path_and_query: &'a str,
    pub timestamp: &'a str,
    pub nonce: &'a str,
    pub proof: &'a str,
    pub body_sha256: [u8; 32],
    pub token_sha256: [u8; 32],
}

impl<'a> Digested<'a> {
    /// The digested form of `received`.
    #[must_use]
    pub fn of(received: &Received<'a>) -> Self {
        Self {
            method: received.method,
            path_and_query: received.path_and_query,
            timestamp: received.timestamp,
            nonce: received.nonce,
            proof: received.proof,
            body_sha256: sha256(received.body),
            token_sha256: sha256(received.token.as_bytes()),
        }
    }
}

/// Checks a request proof's timestamp window, nonce shape and signature.
/// Replay protection across requests is the caller's: it must refuse a
/// nonce it already accepted within [`MAX_SKEW_MILLIS`].
///
/// # Errors
///
/// Fails for a stale timestamp, a malformed nonce, or a bad signature.
pub fn check(received: &Received<'_>, keys: &PublicKeys, now: Millis) -> Result<Millis, Error> {
    check_digested(&Digested::of(received), keys, now)
}

/// Checks a request proof as [`check`] does, from the digests of the body
/// and of the token.
///
/// # Errors
///
/// Fails for a stale timestamp, a malformed nonce, or a bad signature.
pub fn check_digested(
    received: &Digested<'_>,
    keys: &PublicKeys,
    now: Millis,
) -> Result<Millis, Error> {
    let timestamp: Millis = received
        .timestamp
        .parse()
        .map_err(|_| Error::Encoding("timestamp"))?;
    if timestamp.abs_diff(now) > MAX_SKEW_MILLIS {
        return Err(Error::Invalid(
            "request timestamp outside the allowed window",
        ));
    }
    if unb64(received.nonce).map(|nonce| nonce.len()) != Ok(16) {
        return Err(Error::Encoding("nonce"));
    }
    let value = unb64(received.proof)?;
    let split = value
        .len()
        .checked_sub(64)
        .ok_or(Error::Encoding("proof"))?;
    let (ml_dsa, ed25519) = value.split_at(split);
    let ed25519: [u8; 64] = ed25519.try_into().map_err(|_| Error::Encoding("proof"))?;
    verify_raw(
        Context::Request,
        &digested_message(
            received.method,
            received.path_and_query,
            timestamp,
            received.nonce,
            &received.body_sha256,
            &received.token_sha256,
        ),
        keys,
        &ed25519,
        (!ml_dsa.is_empty()).then_some(ml_dsa),
    )?;
    Ok(timestamp)
}

/// Extracts the token from an `Authorization: Pasejo <token>` header.
#[must_use]
pub fn token_from_header(header: &str) -> Option<&str> {
    let (scheme, token) = header.split_once(' ')?;
    (scheme == AUTHORIZATION_SCHEME && !token.is_empty()).then_some(token)
}

#[cfg(test)]
mod tests {
    use rand_core::OsRng;

    use super::*;

    fn setup() -> (SigningKey, PublicKeys) {
        let key = SigningKey::generate(&mut OsRng);
        let public = PublicKeys::classic(key.verifying_key().to_bytes());
        (key, public)
    }

    fn received<'a>(proof: &'a Proof, token: &'a str, body: &'a [u8]) -> Received<'a> {
        Received {
            method: "POST",
            path_and_query: "/v1/orgs?x=1",
            timestamp: &proof.timestamp,
            nonce: &proof.nonce,
            proof: &proof.proof,
            body,
            token,
        }
    }

    #[test]
    fn proofs_verify_for_the_signed_request() {
        let (key, public) = setup();
        let proof = prove("post", "/v1/orgs?x=1", 1_000_000, b"{}", "tok", &key);
        assert_eq!(proof.authorization, "Pasejo tok");
        assert_eq!(
            check(&received(&proof, "tok", b"{}"), &public, 1_000_500).unwrap(),
            1_000_000
        );
    }

    #[test]
    fn digested_checks_agree_with_checks_over_the_bytes() {
        let (key, public) = setup();
        let proof = prove("POST", "/v1/orgs?x=1", 1_000_000, b"{}", "tok", &key);
        let digested = Digested::of(&received(&proof, "tok", b"{}"));
        assert_eq!(digested.body_sha256, sha256(b"{}"));
        assert_eq!(digested.token_sha256, sha256(b"tok"));
        assert_eq!(
            check_digested(&digested, &public, 1_000_000).unwrap(),
            1_000_000
        );
        let other_body = Digested {
            body_sha256: sha256(b"{ }"),
            ..digested
        };
        assert!(check_digested(&other_body, &public, 1_000_000).is_err());
        let other_token = Digested {
            token_sha256: sha256(b"other"),
            ..digested
        };
        assert!(check_digested(&other_token, &public, 1_000_000).is_err());
    }

    #[test]
    fn proofs_fail_for_any_changed_part() {
        let (key, public) = setup();
        let proof = prove("POST", "/v1/orgs?x=1", 1_000_000, b"{}", "tok", &key);
        assert!(check(&received(&proof, "tok", b"{ }"), &public, 1_000_000).is_err());
        assert!(check(&received(&proof, "other", b"{}"), &public, 1_000_000).is_err());
        let mut wrong_path = received(&proof, "tok", b"{}");
        wrong_path.path_and_query = "/v1/orgs?x=2";
        assert!(check(&wrong_path, &public, 1_000_000).is_err());
        let mut wrong_method = received(&proof, "tok", b"{}");
        wrong_method.method = "GET";
        assert!(check(&wrong_method, &public, 1_000_000).is_err());
        let (_, stranger) = setup();
        assert!(check(&received(&proof, "tok", b"{}"), &stranger, 1_000_000).is_err());
    }

    #[test]
    fn stale_or_future_timestamps_are_refused() {
        let (key, public) = setup();
        let proof = prove("GET", "/v1/orgs?x=1", 1_000_000, b"", "tok", &key);
        let mut request = received(&proof, "tok", b"");
        request.method = "GET";
        assert!(check(&request, &public, 1_000_000 + MAX_SKEW_MILLIS).is_ok());
        assert!(check(&request, &public, 1_000_000 + MAX_SKEW_MILLIS + 1).is_err());
        assert!(check(&request, &public, 1_000_000 - MAX_SKEW_MILLIS - 1).is_err());
    }

    #[test]
    fn malformed_headers_are_refused() {
        let (key, public) = setup();
        let proof = prove("GET", "/", 5, b"", "tok", &key);
        let base = Received {
            method: "GET",
            path_and_query: "/",
            timestamp: &proof.timestamp,
            nonce: &proof.nonce,
            proof: &proof.proof,
            body: b"",
            token: "tok",
        };
        assert!(
            check(
                &Received {
                    timestamp: "x",
                    ..base
                },
                &public,
                5
            )
            .is_err()
        );
        assert!(
            check(
                &Received {
                    nonce: "AAAA",
                    ..base
                },
                &public,
                5
            )
            .is_err()
        );
        assert!(
            check(
                &Received {
                    proof: "AAAA",
                    ..base
                },
                &public,
                5
            )
            .is_err()
        );
    }

    #[test]
    fn hybrid_keys_make_hybrid_proofs_that_need_both_halves() {
        let key = crate::envelope::HybridKey::generate();
        let proof = try_prove("POST", "/v1/orgs?x=1", 1_000_000, b"{}", "tok", &key).unwrap();
        assert_eq!(
            unb64(&proof.proof).unwrap().len(),
            crate::hybrid::ML_DSA_SIGNATURE_LEN + 64
        );
        let public = key.public();
        check(&received(&proof, "tok", b"{}"), &public, 1_000_000).unwrap();
        assert!(check(&received(&proof, "tok", b"{ }"), &public, 1_000_000).is_err());
        let classic = PublicKeys::classic(key.ed25519.verifying_key().to_bytes());
        assert!(check(&received(&proof, "tok", b"{}"), &classic, 1_000_000).is_err());
        let value = unb64(&proof.proof).unwrap();
        let stripped = b64(&value[crate::hybrid::ML_DSA_SIGNATURE_LEN..]);
        let mut request = received(&proof, "tok", b"{}");
        request.proof = &stripped;
        assert!(check(&request, &public, 1_000_000).is_err());
        assert!(check(&request, &classic, 1_000_000).is_err());
    }

    #[test]
    fn a_classic_proof_fails_for_a_hybrid_session() {
        let key = crate::envelope::HybridKey::generate();
        let proof = prove(
            "POST",
            "/v1/orgs?x=1",
            1_000_000,
            b"{}",
            "tok",
            &key.ed25519,
        );
        assert!(check(&received(&proof, "tok", b"{}"), &key.public(), 1_000_000).is_err());
    }

    #[test]
    fn nonces_differ_between_proofs() {
        let (key, _) = setup();
        let first = prove("GET", "/", 1, b"", "t", &key);
        let second = prove("GET", "/", 1, b"", "t", &key);
        assert_ne!(first.nonce, second.nonce);
    }

    #[test]
    fn tokens_come_out_of_the_pasejo_scheme_only() {
        assert_eq!(token_from_header("Pasejo abc"), Some("abc"));
        assert_eq!(token_from_header("Bearer abc"), None);
        assert_eq!(token_from_header("Pasejo "), None);
        assert_eq!(token_from_header("Pasejo"), None);
    }
}
