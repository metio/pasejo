// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sessions and `token/v1` claims.

use std::str::FromStr;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{Bytes, Fixed, b64, random, sha256};
use pasejo_protocol::envelope::{Context, Envelope, PublicKeys, TokenClaim, verify_signature};
use pasejo_protocol::request::{Digested, MAX_SKEW_MILLIS, check_digested};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};
use crate::storage::{AccountStorage, NewSession};

pub const PERSON_LIFETIME: Millis = 12 * 3_600_000;
pub const BREAK_GLASS_LIFETIME: Millis = 15 * 60_000;
pub const EMERGENCY_LIFETIME: Millis = 3_600_000;
/// A paper device's session lasts as long as a break-glass session: long
/// enough to approve one device and wrap its keys, and never renewed.
pub const PAPER_LIFETIME: Millis = 15 * 60_000;

/// How long a request nonce is remembered: a proof older than the allowed
/// skew is refused anyway, in either direction.
pub const NONCE_LIFETIME: Millis = 2 * MAX_SKEW_MILLIS;

/// What kind of sign-in created a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKind {
    Person,
    Machine,
    BreakGlass,
    Emergency,
    /// A paper device signed in with its key alone; [`crate::paper`] limits
    /// what the session may do.
    Paper,
}

impl SessionKind {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Machine => "machine",
            Self::BreakGlass => "break-glass",
            Self::Emergency => "emergency",
            Self::Paper => "paper",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "person" => Some(Self::Person),
            "machine" => Some(Self::Machine),
            "break-glass" => Some(Self::BreakGlass),
            "emergency" => Some(Self::Emergency),
            "paper" => Some(Self::Paper),
            _ => None,
        }
    }
}

/// A live session.
#[derive(Debug, Clone)]
pub struct Session {
    pub token_hash: Vec<u8>,
    pub user: Option<Id>,
    pub signing_key: Fixed<32>,
    /// The ML-DSA-65 half of a hybrid device's key; with one, the session
    /// takes only hybrid request proofs.
    pub ml_dsa_key: Option<Bytes>,
    pub kind: SessionKind,
    pub expires: Millis,
}

/// A session as storage holds it, with the state of its user.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub token_hash: Vec<u8>,
    pub user: Option<Id>,
    pub signing_key: Fixed<32>,
    pub ml_dsa_key: Option<Bytes>,
    pub kind: SessionKind,
    pub expires: Millis,
    pub revoked: bool,
    /// Whether the session's user may sign in; `None` when the user is
    /// unknown or the session has none.
    pub user_active: Option<bool>,
}

impl SessionRecord {
    /// The session, unless it was revoked, expired by `now`, or belongs to
    /// a suspended or unknown user.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized`.
    pub fn check(self, now: Millis) -> ApiResult<Session> {
        if self.revoked || self.expires <= now {
            return Err(ApiError::unauthorized("session ended"));
        }
        if self.user.is_some() && self.user_active != Some(true) {
            return Err(ApiError::unauthorized("user suspended"));
        }
        Ok(Session {
            token_hash: self.token_hash,
            user: self.user,
            signing_key: self.signing_key,
            ml_dsa_key: self.ml_dsa_key,
            kind: self.kind,
            expires: self.expires,
        })
    }
}

impl Session {
    /// The keys request proofs must be signed with.
    #[must_use]
    pub fn keys(&self) -> PublicKeys {
        PublicKeys {
            ed25519: self.signing_key,
            ml_dsa: self.ml_dsa_key.clone(),
        }
    }

    /// Whether the session speaks for `device`: same Ed25519 key, and the
    /// same ML-DSA key when the device is hybrid. A classic session never
    /// speaks for a hybrid device, so breaking Ed25519 alone does not
    /// impersonate one; a hybrid session speaks for the classic record of
    /// its device, which is how the device adds its ML-DSA key to the log.
    #[must_use]
    pub fn speaks_for(&self, device: &pasejo_protocol::device::DeviceRecord) -> bool {
        device.signing_key == self.signing_key
            && (device.ml_dsa_key.is_none() || device.ml_dsa_key == self.ml_dsa_key)
    }
}

/// When a session created at `now` for `lifetime` ends: never past
/// `ends_by`.
#[must_use]
pub fn session_end(now: Millis, lifetime: Millis, ends_by: Option<Millis>) -> Millis {
    ends_by.map_or(now + lifetime, |end| end.min(now + lifetime))
}

/// The live session whose token hashes to `token_hash`.
///
/// # Errors
///
/// Fails with `unauthorized` for an unknown, ended or revoked session or a
/// suspended user, and when storage fails.
pub async fn load_session<S: AccountStorage>(
    storage: &S,
    token_hash: &[u8],
    now: Millis,
) -> ApiResult<Session> {
    storage
        .session(token_hash)
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown session"))?
        .check(now)
}

/// What a new session needs besides its token.
#[derive(Debug, Clone, Copy)]
pub struct SessionGrant<'a> {
    pub user: Option<Id>,
    pub keys: &'a PublicKeys,
    pub kind: SessionKind,
    pub lifetime: Millis,
    /// A time the session must end by, whatever its lifetime.
    pub ends_by: Option<Millis>,
}

/// Stores a session for `token`, minted by the caller in its backend's
/// format, and answers when it expires.
///
/// # Errors
///
/// Fails with `internal` when the storage fails.
pub async fn start_session<S: AccountStorage>(
    storage: &S,
    token: &str,
    grant: SessionGrant<'_>,
    now: Millis,
) -> ApiResult<Millis> {
    let expires = session_end(now, grant.lifetime, grant.ends_by);
    storage
        .insert_session(NewSession {
            token_hash: &sha256(token.as_bytes()),
            user: grant.user,
            signing_key: &grant.keys.ed25519,
            ml_dsa_key: grant.keys.ml_dsa.as_ref().map(|key| key.0.as_slice()),
            kind: grant.kind,
            created: now,
            expires,
        })
        .await?;
    Ok(expires)
}

/// Checks the request proof of `received` against `session`'s key and
/// records its nonce; a nonce seen within the window is refused.
///
/// # Errors
///
/// Fails with `invalid_proof`, and when storage fails.
pub async fn verify_proof<S: AccountStorage>(
    storage: &S,
    session: &Session,
    received: &Digested<'_>,
    now: Millis,
) -> ApiResult<()> {
    check_digested(received, &session.keys(), now)
        .map_err(|error| ApiError::new(ErrorCode::InvalidProof, error.to_string()))?;
    if storage
        .remember_nonce(received.nonce, now + NONCE_LIFETIME)
        .await?
    {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::InvalidProof, "nonce already used"))
    }
}

/// A fresh session token that names `account`.
///
/// It is for a deployment that keeps each account's sessions apart: the
/// account in hexadecimal, a dot and 32 random bytes in base64url. The
/// stored hash covers the whole token.
#[must_use]
pub fn account_token(account: Id) -> String {
    format!("{account}.{}", b64(&random::<32>()))
}

/// The account a token of [`account_token`]'s form names. It only says
/// where to look the session up; a token whose prefix was changed names an
/// account that holds no session with its hash.
#[must_use]
pub fn token_account(token: &str) -> Option<Id> {
    let (account, secret) = token.split_once('.')?;
    if secret.is_empty() {
        return None;
    }
    Id::from_str(account).ok()
}

/// Checks a `token/v1` claim: its signature by the key it names, its
/// purpose and its freshness.
///
/// # Errors
///
/// Fails with `bad_request` or `invalid_proof`.
pub fn check_claim(envelope: &Envelope, purpose: &str, now: Millis) -> ApiResult<TokenClaim> {
    let claim: TokenClaim = envelope.open()?;
    let signature = envelope
        .signatures
        .first()
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidProof, "unsigned claim"))?;
    if let Some(key) = &claim.ml_dsa_key {
        pasejo_protocol::hybrid::check_public_key(&key.0)
            .map_err(|_| ApiError::bad_request("invalid ML-DSA key"))?;
    }
    verify_signature(
        Context::Token,
        &envelope.payload.0,
        &claim.keys(),
        signature,
    )
    .map_err(|_| ApiError::new(ErrorCode::InvalidProof, "claim signature does not verify"))?;
    if claim.purpose != purpose {
        return Err(ApiError::bad_request("claim has another purpose"));
    }
    if claim.time.abs_diff(now) > MAX_SKEW_MILLIS {
        return Err(ApiError::new(ErrorCode::InvalidProof, "claim is stale"));
    }
    ed25519_dalek::VerifyingKey::from_bytes(&claim.signing_key.0)
        .map_err(|_| ApiError::bad_request("invalid signing key"))?;
    Ok(claim)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use pasejo_protocol::api::purpose;
    use rand_core::OsRng;

    use super::*;

    const NOW: Millis = 1_000_000_000;

    fn claim(key: &SigningKey, purpose: &str, time: Millis) -> Envelope {
        Envelope::seal(
            Context::Token,
            &TokenClaim {
                ml_dsa_key: None,
                purpose: purpose.to_owned(),
                value: "code".to_owned(),
                signing_key: Fixed(key.verifying_key().to_bytes()),
                time,
            },
            Id::random(),
            key,
        )
        .unwrap()
    }

    fn record() -> SessionRecord {
        SessionRecord {
            ml_dsa_key: None,
            token_hash: vec![1; 32],
            user: Some(Id::random()),
            signing_key: Fixed([2; 32]),
            kind: SessionKind::Person,
            expires: NOW + 1,
            revoked: false,
            user_active: Some(true),
        }
    }

    #[test]
    fn account_tokens_name_their_account() {
        let account = Id::random();
        let token = account_token(account);
        assert_eq!(token_account(&token), Some(account));
        assert_ne!(account_token(account), token);
        assert_eq!(token_account(&b64(&[1; 32])), None);
        assert_eq!(token_account(&format!("{account}.")), None);
        assert_eq!(token_account("nope.secret"), None);
    }

    #[test]
    fn session_kinds_round_trip_through_their_labels() {
        for kind in [
            SessionKind::Person,
            SessionKind::Machine,
            SessionKind::BreakGlass,
            SessionKind::Emergency,
            SessionKind::Paper,
        ] {
            assert_eq!(SessionKind::parse(kind.label()), Some(kind));
        }
        assert_eq!(SessionKind::parse("admin"), None);
    }

    #[test]
    fn a_live_session_of_an_active_user_is_accepted() {
        let session = record().check(NOW).unwrap();
        assert_eq!(session.expires, NOW + 1);
        assert_eq!(session.kind, SessionKind::Person);
    }

    #[test]
    fn revoked_and_expired_sessions_are_refused() {
        let revoked = SessionRecord {
            revoked: true,
            ..record()
        };
        assert_eq!(revoked.check(NOW).unwrap_err().message, "session ended");
        let expired = SessionRecord {
            expires: NOW,
            ..record()
        };
        assert_eq!(expired.check(NOW).unwrap_err().message, "session ended");
    }

    #[test]
    fn sessions_of_suspended_or_unknown_users_are_refused() {
        for user_active in [Some(false), None] {
            let error = SessionRecord {
                user_active,
                ..record()
            }
            .check(NOW)
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::Unauthorized);
            assert_eq!(error.message, "user suspended");
        }
    }

    #[test]
    fn sessions_without_a_user_need_no_active_user() {
        let session = SessionRecord {
            user: None,
            user_active: None,
            kind: SessionKind::BreakGlass,
            ..record()
        }
        .check(NOW)
        .unwrap();
        assert_eq!(session.user, None);
    }

    #[test]
    fn sessions_end_at_their_lifetime_or_earlier() {
        assert_eq!(session_end(NOW, 10, None), NOW + 10);
        assert_eq!(session_end(NOW, 10, Some(NOW + 5)), NOW + 5);
        assert_eq!(session_end(NOW, 10, Some(NOW + 50)), NOW + 10);
    }

    #[test]
    fn fresh_claims_for_their_purpose_are_accepted() {
        let key = SigningKey::generate(&mut OsRng);
        let claim = check_claim(&claim(&key, purpose::DEVICE, NOW), purpose::DEVICE, NOW).unwrap();
        assert_eq!(claim.signing_key.0, key.verifying_key().to_bytes());
        assert_eq!(claim.value, "code");
    }

    #[test]
    fn claims_for_another_purpose_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let error = check_claim(&claim(&key, purpose::WEB, NOW), purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);
    }

    #[test]
    fn stale_claims_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let envelope = claim(&key, purpose::DEVICE, NOW - MAX_SKEW_MILLIS - 1);
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidProof);
        assert_eq!(error.message, "claim is stale");
    }

    #[test]
    fn claims_signed_by_another_key_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let mut envelope = claim(&key, purpose::DEVICE, NOW);
        let other = claim(&SigningKey::generate(&mut OsRng), purpose::DEVICE, NOW);
        envelope.signatures = other.signatures;
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.message, "claim signature does not verify");
    }

    #[test]
    fn unsigned_claims_are_refused() {
        let key = SigningKey::generate(&mut OsRng);
        let mut envelope = claim(&key, purpose::DEVICE, NOW);
        envelope.signatures.clear();
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.message, "unsigned claim");
    }
}
