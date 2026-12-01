// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paper device sign-in challenges and the routes a paper session reaches.
//!
//! A paper device holds keys an admin generated offline and keeps printed.
//! It signs in by signing a server challenge and then may only approve or
//! revoke devices of its own user and wrap store keys for them.
//!
//! The membership log limits what a paper device signs (see
//! `pasejo_protocol::log`); the rules here limit what its session reaches
//! on the server, so a stolen key file reads no log of another
//! organization, no index and no object.

use hmac::{Hmac, Mac};
use pasejo_protocol::Millis;
use pasejo_protocol::encoding::{b64, random, unb64};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{ApiError, ApiResult};

/// How long a challenge may be answered.
pub const CHALLENGE_LIFETIME: Millis = 5 * 60_000;

const CHALLENGE_LABEL: &[u8] = b"pasejo-server paper challenge v1";

/// The requests a paper session may make, as method and route.
pub const SCOPE: [(&str, &str); 6] = [
    ("POST", "/v1/auth/logout"),
    ("GET", "/v1/orgs/{org}/log"),
    ("POST", "/v1/orgs/{org}/log"),
    ("GET", "/v1/orgs/{org}/enrollments"),
    ("GET", "/v1/orgs/{org}/stores/{store}/keys"),
    ("POST", "/v1/orgs/{org}/stores/{store}/wrappings"),
];

/// Whether a paper session may call `route` with `method`. `route` is the
/// route pattern the request matched, so a path naming a resource never
/// widens the scope.
#[must_use]
pub fn in_scope(method: &str, route: &str) -> bool {
    SCOPE
        .iter()
        .any(|(allowed, pattern)| *allowed == method && *pattern == route)
}

/// What a challenge token carries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Challenge {
    nonce: String,
    expires: Millis,
}

fn mac(key: &[u8; 32], payload: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts 32-byte keys"));
    mac.update(CHALLENGE_LABEL);
    mac.update(&[0]);
    mac.update(payload);
    mac
}

/// A fresh challenge sealed under `key`, and when it expires. Issuing one
/// stores nothing; [`open_challenge`] checks it and names the nonce that
/// storage spends.
#[must_use]
pub fn issue_challenge(key: &[u8; 32], now: Millis) -> (String, Millis) {
    let expires = now + CHALLENGE_LIFETIME;
    let challenge = Challenge {
        nonce: b64(&random::<32>()),
        expires,
    };
    let payload = serde_json::to_vec(&challenge).unwrap_or_default();
    let tag = mac(key, &payload).finalize().into_bytes();
    (format!("{}.{}", b64(&payload), b64(&tag)), expires)
}

/// The nonce of a challenge [`issue_challenge`] sealed under `key`, while
/// it is live at `now`. The caller spends the nonce, so a challenge
/// answers once.
///
/// # Errors
///
/// Fails with `unauthorized` for a malformed, forged or expired challenge.
pub fn open_challenge(key: &[u8; 32], token: &str, now: Millis) -> ApiResult<String> {
    let invalid = || ApiError::unauthorized("the challenge is invalid");
    let (payload, tag) = token.split_once('.').ok_or_else(invalid)?;
    let payload = unb64(payload).map_err(|_| invalid())?;
    let tag = unb64(tag).map_err(|_| invalid())?;
    mac(key, &payload)
        .verify_slice(&tag)
        .map_err(|_| invalid())?;
    let challenge: Challenge = serde_json::from_slice(&payload).map_err(|_| invalid())?;
    if challenge.expires <= now {
        return Err(ApiError::unauthorized("the challenge expired"));
    }
    Ok(challenge.nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Millis = 1_000_000;

    #[test]
    fn a_live_challenge_opens_to_its_nonce() {
        let (token, expires) = issue_challenge(&[1; 32], NOW);
        assert_eq!(expires, NOW + CHALLENGE_LIFETIME);
        let nonce = open_challenge(&[1; 32], &token, NOW + 1).unwrap();
        assert_eq!(unb64(&nonce).unwrap().len(), 32);
        let (other, _) = issue_challenge(&[1; 32], NOW);
        assert_ne!(open_challenge(&[1; 32], &other, NOW).unwrap(), nonce);
    }

    #[test]
    fn expired_challenges_are_refused() {
        let (token, expires) = issue_challenge(&[1; 32], NOW);
        let error = open_challenge(&[1; 32], &token, expires).unwrap_err();
        assert_eq!(error.message, "the challenge expired");
    }

    #[test]
    fn forged_and_foreign_challenges_are_refused() {
        let (token, _) = issue_challenge(&[1; 32], NOW);
        assert!(open_challenge(&[2; 32], &token, NOW).is_err());
        let (payload, tag) = token.split_once('.').unwrap();
        let forged = Challenge {
            nonce: b64(&[0; 32]),
            expires: NOW + 1_000_000_000,
        };
        let forged = format!("{}.{tag}", b64(&serde_json::to_vec(&forged).unwrap()));
        assert!(open_challenge(&[1; 32], &forged, NOW).is_err());
        for broken in ["", "x", &format!("{payload}.")] {
            assert_eq!(
                open_challenge(&[1; 32], broken, NOW).unwrap_err().message,
                "the challenge is invalid"
            );
        }
    }

    #[test]
    fn the_scope_admits_only_its_routes() {
        assert!(in_scope("GET", "/v1/orgs/{org}/log"));
        assert!(in_scope("POST", "/v1/orgs/{org}/stores/{store}/wrappings"));
        for (method, route) in [
            ("DELETE", "/v1/orgs/{org}/log"),
            ("GET", "/v1/me"),
            ("POST", "/v1/orgs"),
            ("GET", "/v1/orgs/{org}/stores/{store}/index"),
            ("POST", "/v1/orgs/{org}/stores/{store}/objects"),
            ("GET", "/v1/orgs/{org}/actions"),
            ("POST", "/v1/orgs/{org}/enrollments"),
            ("GET", "/v1/orgs/{org}/recovery"),
            ("GET", "/v1/orgs/{org}/audit"),
            ("POST", "/v1/orgs/{org}/log/proposals"),
            ("GET", "/v1/break-glass/users"),
        ] {
            assert!(!in_scope(method, route), "{method} {route}");
        }
    }
}
