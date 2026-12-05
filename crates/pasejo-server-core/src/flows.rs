// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the sign-in flows: user codes and fingerprints of the
//! device authorization grant, its polling, and the PKCE checks of app
//! sign-ins.

use std::fmt::Write as _;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};

/// How long a device grant waits for its approval.
pub const GRANT_LIFETIME: Millis = 600_000;
/// How often a device may poll its grant.
pub const POLL_INTERVAL: Millis = 5_000;
/// How long a browser sign-in, a console cookie and an app code last.
pub const FLOW_LIFETIME: Millis = 600_000;
/// The letters of user codes: consonants without look-alikes, so a code
/// typed from a screen spells no word and no ambiguous character.
pub const USER_CODE_ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";

/// A random user code: two groups of four letters.
#[must_use]
pub fn user_code() -> String {
    let bytes = random::<8>();
    let mut code = String::with_capacity(9);
    for (index, byte) in bytes.iter().enumerate() {
        if index == 4 {
            code.push('-');
        }
        code.push(char::from(
            USER_CODE_ALPHABET[usize::from(*byte) % USER_CODE_ALPHABET.len()],
        ));
    }
    code
}

/// A typed user code in the form [`user_code`] produces, when it has its
/// eight letters.
#[must_use]
pub fn normalize_user_code(text: &str) -> String {
    let letters: String = text
        .chars()
        .filter(char::is_ascii_alphabetic)
        .map(|character| character.to_ascii_uppercase())
        .collect();
    if letters.len() == 8 {
        format!("{}-{}", &letters[..4], &letters[4..])
    } else {
        letters
    }
}

/// The fingerprint shown for a signing key during a device grant: the
/// first 20 bytes of the SHA-256 of the composite public key in five
/// groups of eight hex digits.
#[must_use]
pub fn key_fingerprint(key: &PublicKey) -> String {
    let digest = sha256(key.bytes());
    let mut text = String::new();
    for (index, byte) in digest[..20].iter().enumerate() {
        if index > 0 && index % 4 == 0 {
            text.push(' ');
        }
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Whether `value` is 1 to `max` characters of the URL-safe set RFC 3986
/// calls unreserved.
#[must_use]
pub fn unreserved(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte))
}

/// The S256 challenge of a PKCE `verifier` (RFC 7636).
#[must_use]
pub fn pkce_challenge(verifier: &str) -> String {
    b64(&sha256(verifier.as_bytes()))
}

/// Whether `verifier` is a PKCE verifier: 43 to 128 unreserved characters.
#[must_use]
pub fn valid_verifier(verifier: &str) -> bool {
    verifier.len() >= 43 && unreserved(verifier, 128)
}

/// Where a device grant stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantStatus {
    Pending,
    Approved,
    Denied,
    /// A session was issued for the grant, or its status is unknown.
    Consumed,
}

impl GrantStatus {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Consumed => "consumed",
        }
    }

    /// The status a label names; an unknown label counts as used.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        match text {
            "pending" => Self::Pending,
            "approved" => Self::Approved,
            "denied" => Self::Denied,
            _ => Self::Consumed,
        }
    }
}

/// A device grant as a device polls it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceGrant {
    pub signing_key: PublicKey,
    pub expires: Millis,
    pub user: Option<Id>,
    pub status: GrantStatus,
    pub last_poll: Millis,
}

/// What a poll of a device grant finds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll {
    /// The grant waits for its approval; `slow_down` when the device polled
    /// within [`POLL_INTERVAL`].
    Pending { slow_down: bool },
    /// The grant was approved for `user` and may be consumed.
    Approved(Id),
}

impl Poll {
    /// The answer to a poll of a pending grant.
    #[must_use]
    pub fn pending_error(slow_down: bool) -> ApiError {
        if slow_down {
            ApiError::new(ErrorCode::SlowDown, "poll less often")
        } else {
            ApiError::new(ErrorCode::AuthorizationPending, "waiting for approval")
        }
    }
}

/// Polls `grant` with a claim signed by `key` at `now`.
///
/// # Errors
///
/// Fails with `invalid_proof` for a claim by another key, `expired_token`
/// for an expired or used grant, and `access_denied` for a denied one.
pub fn poll(grant: &DeviceGrant, key: &PublicKey, now: Millis) -> ApiResult<Poll> {
    if grant.signing_key != *key {
        return Err(ApiError::new(
            ErrorCode::InvalidProof,
            "the claim is signed by another key",
        ));
    }
    if grant.expires <= now {
        return Err(ApiError::new(
            ErrorCode::ExpiredToken,
            "the device code expired",
        ));
    }
    match grant.status {
        GrantStatus::Pending => Ok(Poll::Pending {
            slow_down: now.saturating_sub(grant.last_poll) < POLL_INTERVAL,
        }),
        GrantStatus::Denied => Err(ApiError::new(
            ErrorCode::AccessDenied,
            "the sign-in was denied",
        )),
        GrantStatus::Approved => grant
            .user
            .map(Poll::Approved)
            .ok_or_else(ApiError::internal),
        GrantStatus::Consumed => Err(used()),
    }
}

/// The answer for a device code that was already exchanged.
#[must_use]
pub fn used() -> ApiError {
    ApiError::new(ErrorCode::ExpiredToken, "the device code was used")
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::envelope::Signer as _;

    use super::*;

    static KEY: LazyLock<PublicKey> = LazyLock::new(|| CompositeKey::generate().public_key());

    const NOW: Millis = 1_000_000_000;

    fn grant(status: GrantStatus) -> DeviceGrant {
        DeviceGrant {
            signing_key: KEY.clone(),
            expires: NOW + 1,
            user: Some(Id::random()),
            status,
            last_poll: 0,
        }
    }

    #[test]
    fn user_codes_use_the_unambiguous_alphabet() {
        for _ in 0..100 {
            let code = user_code();
            assert_eq!(code.len(), 9);
            assert_eq!(&code[4..5], "-");
            assert!(
                code.chars()
                    .filter(|c| *c != '-')
                    .all(|c| USER_CODE_ALPHABET.contains(&(c as u8)))
            );
        }
    }

    #[test]
    fn typed_user_codes_are_normalized() {
        assert_eq!(normalize_user_code("bcdf ghjk"), "BCDF-GHJK");
        assert_eq!(normalize_user_code("BCDF-GHJK"), "BCDF-GHJK");
        assert_eq!(normalize_user_code("bcd"), "BCD");
    }

    #[test]
    fn key_fingerprints_have_five_groups() {
        let fingerprint = key_fingerprint(&KEY);
        assert_eq!(fingerprint.split(' ').count(), 5);
        assert!(fingerprint.split(' ').all(|group| group.len() == 8));
    }

    #[test]
    fn unreserved_values_are_bounded_and_url_safe() {
        assert!(unreserved("aZ0-._~", 7));
        assert!(!unreserved("", 7));
        assert!(!unreserved("abcdefgh", 7));
        assert!(!unreserved("a b", 7));
        assert!(!unreserved("a/b", 7));
    }

    #[test]
    fn verifiers_need_43_to_128_unreserved_characters() {
        assert!(valid_verifier(&"a".repeat(43)));
        assert!(valid_verifier(&"a".repeat(128)));
        assert!(!valid_verifier(&"a".repeat(42)));
        assert!(!valid_verifier(&"a".repeat(129)));
        assert!(!valid_verifier(&format!("{}+", "a".repeat(43))));
    }

    #[test]
    fn pkce_challenges_follow_rfc_7636() {
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn grant_statuses_round_trip_and_unknown_ones_count_as_used() {
        for status in [
            GrantStatus::Pending,
            GrantStatus::Approved,
            GrantStatus::Denied,
            GrantStatus::Consumed,
        ] {
            assert_eq!(GrantStatus::parse(status.label()), status);
        }
        assert_eq!(GrantStatus::parse("other"), GrantStatus::Consumed);
    }

    #[test]
    fn pending_grants_ask_fast_pollers_to_slow_down() {
        let fresh = grant(GrantStatus::Pending);
        assert_eq!(
            poll(&fresh, &KEY, NOW),
            Ok(Poll::Pending { slow_down: false })
        );
        let recent = DeviceGrant {
            last_poll: NOW - POLL_INTERVAL + 1,
            ..fresh
        };
        assert_eq!(
            poll(&recent, &KEY, NOW),
            Ok(Poll::Pending { slow_down: true })
        );
        assert_eq!(Poll::pending_error(true).code, ErrorCode::SlowDown);
        assert_eq!(
            Poll::pending_error(false).code,
            ErrorCode::AuthorizationPending
        );
    }

    #[test]
    fn approved_grants_name_their_user() {
        let approved = grant(GrantStatus::Approved);
        assert_eq!(
            poll(&approved, &KEY, NOW),
            Ok(Poll::Approved(approved.user.unwrap()))
        );
        let without_user = DeviceGrant {
            user: None,
            ..approved
        };
        assert_eq!(
            poll(&without_user, &KEY, NOW).unwrap_err().code,
            ErrorCode::Internal
        );
    }

    #[test]
    fn polls_by_another_key_expired_denied_or_used_grants_fail() {
        let pending = grant(GrantStatus::Pending);
        assert_eq!(
            poll(&pending, &CompositeKey::generate().public_key(), NOW)
                .unwrap_err()
                .code,
            ErrorCode::InvalidProof
        );
        let expired = DeviceGrant {
            expires: NOW,
            ..pending
        };
        assert_eq!(
            poll(&expired, &KEY, NOW).unwrap_err().code,
            ErrorCode::ExpiredToken
        );
        assert_eq!(
            poll(&grant(GrantStatus::Denied), &KEY, NOW)
                .unwrap_err()
                .code,
            ErrorCode::AccessDenied
        );
        assert_eq!(
            poll(&grant(GrantStatus::Consumed), &KEY, NOW).unwrap_err(),
            used()
        );
    }
}
