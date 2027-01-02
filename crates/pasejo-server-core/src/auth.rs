// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sessions and `token/v1` claims.

use std::str::FromStr;

use pasejo_protocol::api::{ErrorCode, purpose};
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::{Context, Envelope, PublicKey, TokenClaim, verify_signature};
use pasejo_protocol::request::{Digested, MAX_SKEW_MILLIS, check_digested};
use pasejo_protocol::spiffe::SpiffeId;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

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

/// How far a session's recorded last use may lag behind its requests, so
/// that a busy session writes it once a minute instead of on each request.
pub const LAST_USE_STEP: Millis = 60_000;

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
    /// A machine signed in by the SPIFFE ID an organization's log binds to
    /// it; [`crate::workloads`] confines the session to that organization.
    /// A release that does not know the kind refuses the session instead of
    /// taking it for an unconfined one.
    Workload,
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
            Self::Workload => "workload",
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
            "workload" => Some(Self::Workload),
            _ => None,
        }
    }

    /// Whether a machine signed in with a token of its workload.
    #[must_use]
    pub const fn is_machine(self) -> bool {
        matches!(self, Self::Machine | Self::Workload)
    }
}

/// The binding in an organization's log that started a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub org: Id,
    pub spiffe_id: SpiffeId,
    /// The sequence number of the log entry that made the binding.
    pub seq: u64,
}

/// The sign-in route that created a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionSource {
    DeviceCode,
    Console,
    App,
    Workload,
    Emergency,
    Paper,
    BreakGlass,
}

impl SessionSource {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DeviceCode => "device-code",
            Self::Console => "console",
            Self::App => "app",
            Self::Workload => "workload",
            Self::Emergency => "emergency",
            Self::Paper => "paper",
            Self::BreakGlass => "break-glass",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "device-code" => Some(Self::DeviceCode),
            "console" => Some(Self::Console),
            "app" => Some(Self::App),
            "workload" => Some(Self::Workload),
            "emergency" => Some(Self::Emergency),
            "paper" => Some(Self::Paper),
            "break-glass" => Some(Self::BreakGlass),
            _ => None,
        }
    }
}

/// Refuses a session of `kind` a request it may not make.
///
/// Paper devices' and workloads' sessions reach a few routes only. `route` is
/// the pattern the request matched, so a path naming a resource never widens
/// what a session reaches.
///
/// # Errors
///
/// Fails with `forbidden`.
pub fn admit_route(kind: SessionKind, method: &str, route: &str) -> ApiResult<()> {
    match kind {
        SessionKind::Paper if !crate::paper::in_scope(method, route) => Err(ApiError::forbidden(
            "a paper device's session may not do this",
        )),
        SessionKind::Workload if !crate::workloads::in_scope(method, route) => {
            Err(ApiError::forbidden("a workload's session may not do this"))
        }
        _ => Ok(()),
    }
}

/// A live session.
#[derive(Debug, Clone)]
pub struct Session {
    pub token_hash: Vec<u8>,
    pub user: Option<Id>,
    /// The device key request proofs must be signed with.
    pub signing_key: PublicKey,
    pub kind: SessionKind,
    pub expires: Millis,
    /// The last use storage held when the session was loaded.
    pub last_used: Option<Millis>,
    /// The binding that started the session; only [`SessionKind::Workload`]
    /// has one.
    pub binding: Option<Binding>,
}

/// A session as storage holds it, with the state of its user.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    pub token_hash: Vec<u8>,
    pub user: Option<Id>,
    pub signing_key: PublicKey,
    pub kind: SessionKind,
    pub expires: Millis,
    pub last_used: Option<Millis>,
    pub revoked: bool,
    /// Whether the session's user may sign in; `None` when the user is
    /// unknown or the session has none.
    pub user_active: Option<bool>,
    pub binding: Option<Binding>,
}

impl SessionRecord {
    /// The session, unless it was revoked, expired by `now`, belongs to a
    /// suspended or unknown user, or has a binding its kind does not go
    /// with.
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
        if (self.kind == SessionKind::Workload) != self.binding.is_some() {
            return Err(ApiError::unauthorized("malformed session"));
        }
        Ok(Session {
            token_hash: self.token_hash,
            user: self.user,
            signing_key: self.signing_key,
            kind: self.kind,
            expires: self.expires,
            last_used: self.last_used,
            binding: self.binding,
        })
    }
}

impl Session {
    /// Whether the session speaks for `device`: the session is bound to
    /// the device's signing key.
    #[must_use]
    pub fn speaks_for(&self, device: &pasejo_protocol::device::DeviceRecord) -> bool {
        device.signing_key == self.signing_key
    }
}

/// When a session created at `now` for `lifetime` ends: never past
/// `ends_by`.
#[must_use]
pub fn session_end(now: Millis, lifetime: Millis, ends_by: Option<Millis>) -> Millis {
    ends_by.map_or(now + lifetime, |end| end.min(now + lifetime))
}

/// Whether a session last used at `last_used` gets its use at `now`
/// recorded.
#[must_use]
pub fn use_is_stale(last_used: Option<Millis>, now: Millis) -> bool {
    last_used.is_none_or(|last| now.saturating_sub(last) >= LAST_USE_STEP)
}

/// The identifier that names a session to its account.
///
/// Request proofs cover the token's hash, so the hash itself stays inside
/// the server; the identifier is a one-way function of it under a prefix of
/// its own.
#[must_use]
pub fn session_id(token_hash: &[u8]) -> String {
    let digest = sha256(&[b"pasejo session id\n", token_hash].concat());
    b64(&digest[..16])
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
    pub key: &'a PublicKey,
    pub kind: SessionKind,
    /// The sign-in route, when the caller knows it.
    pub source: Option<SessionSource>,
    pub lifetime: Millis,
    /// A time the session must end by, whatever its lifetime.
    pub ends_by: Option<Millis>,
    pub binding: Option<&'a Binding>,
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
            signing_key: grant.key,
            kind: grant.kind,
            source: grant.source,
            created: now,
            expires,
            binding: grant.binding,
        })
        .await?;
    Ok(expires)
}

/// Checks the request proof of `received` against `session`'s key and
/// records its nonce; a nonce seen within the window is refused.
///
/// An accepted request moves the session's last use when the recorded one
/// is [`LAST_USE_STEP`] old, so a token without its device key never does.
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
    check_digested(received, &session.signing_key, now)
        .map_err(|error| ApiError::new(ErrorCode::InvalidProof, error.to_string()))?;
    if !storage
        .remember_nonce(received.nonce, now + NONCE_LIFETIME)
        .await?
    {
        return Err(ApiError::new(ErrorCode::InvalidProof, "nonce already used"));
    }
    if use_is_stale(session.last_used, now) {
        storage.touch_session(&session.token_hash, now).await?;
    }
    Ok(())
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
/// purpose and its freshness, and that only a `workload` claim names an
/// organization.
///
/// # Errors
///
/// Fails with `bad_request` or `invalid_proof`.
pub fn check_claim(envelope: &Envelope, expected: &str, now: Millis) -> ApiResult<TokenClaim> {
    let claim: TokenClaim = envelope.open()?;
    let signature = envelope
        .signatures
        .first()
        .ok_or_else(|| ApiError::new(ErrorCode::InvalidProof, "unsigned claim"))?;
    claim
        .signing_key
        .check()
        .map_err(|_| ApiError::bad_request("invalid signing key"))?;
    verify_signature(
        Context::Token,
        &envelope.payload.0,
        &claim.signing_key,
        signature,
    )
    .map_err(|_| ApiError::new(ErrorCode::InvalidProof, "claim signature does not verify"))?;
    if claim.purpose != expected {
        return Err(ApiError::bad_request("claim has another purpose"));
    }
    if claim.org.is_some() && expected != purpose::WORKLOAD {
        return Err(ApiError::bad_request(
            "only a workload claim names an organization",
        ));
    }
    if claim.time.abs_diff(now) > MAX_SKEW_MILLIS {
        return Err(ApiError::new(ErrorCode::InvalidProof, "claim is stale"));
    }
    Ok(claim)
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::envelope::Signer as _;

    use super::*;

    const NOW: Millis = 1_000_000_000;

    fn claim(key: &CompositeKey, purpose: &str, time: Millis) -> Envelope {
        Envelope::seal(
            Context::Token,
            &TokenClaim {
                purpose: purpose.to_owned(),
                value: "code".to_owned(),
                signing_key: key.public_key(),
                time,
                org: None,
            },
            Id::random(),
            key,
        )
        .unwrap()
    }

    fn record() -> SessionRecord {
        SessionRecord {
            token_hash: vec![1; 32],
            user: Some(Id::random()),
            signing_key: CompositeKey::generate().public_key(),
            kind: SessionKind::Person,
            expires: NOW + 1,
            last_used: Some(NOW - 5),
            revoked: false,
            user_active: Some(true),
            binding: None,
        }
    }

    fn binding() -> Binding {
        Binding {
            org: Id::random(),
            spiffe_id: SpiffeId::parse("spiffe://example.org/ci").unwrap(),
            seq: 7,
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
            SessionKind::Workload,
        ] {
            assert_eq!(SessionKind::parse(kind.label()), Some(kind));
            assert_eq!(
                kind.is_machine(),
                matches!(kind, SessionKind::Machine | SessionKind::Workload)
            );
        }
        assert_eq!(SessionKind::parse("admin"), None);
    }

    #[test]
    fn a_binding_goes_with_a_workload_session_and_no_other() {
        let bound = SessionRecord {
            kind: SessionKind::Workload,
            binding: Some(binding()),
            ..record()
        };
        assert_eq!(bound.clone().check(NOW).unwrap().binding, bound.binding);
        for (kind, binding) in [
            (SessionKind::Workload, None),
            (SessionKind::Machine, Some(binding())),
            (SessionKind::Person, Some(binding())),
        ] {
            let error = SessionRecord {
                kind,
                binding,
                ..record()
            }
            .check(NOW)
            .unwrap_err();
            assert_eq!(error.code, ErrorCode::Unauthorized);
            assert_eq!(error.message, "malformed session");
        }
    }

    #[test]
    fn a_live_session_of_an_active_user_is_accepted() {
        let session = record().check(NOW).unwrap();
        assert_eq!(session.expires, NOW + 1);
        assert_eq!(session.kind, SessionKind::Person);
        assert_eq!(session.last_used, Some(NOW - 5));
    }

    #[test]
    fn session_sources_round_trip_through_their_labels() {
        for source in [
            SessionSource::DeviceCode,
            SessionSource::Console,
            SessionSource::App,
            SessionSource::Workload,
            SessionSource::Emergency,
            SessionSource::Paper,
            SessionSource::BreakGlass,
        ] {
            assert_eq!(SessionSource::parse(source.label()), Some(source));
            assert_eq!(
                serde_json::to_value(source).unwrap(),
                serde_json::json!(source.label())
            );
        }
        assert_eq!(SessionSource::parse("telnet"), None);
    }

    #[test]
    fn a_use_is_recorded_once_the_last_one_is_a_minute_old() {
        assert!(use_is_stale(None, NOW));
        assert!(!use_is_stale(Some(NOW - 59_999), NOW));
        assert!(use_is_stale(Some(NOW - 60_000), NOW));
        // Another request may have recorded a later time meanwhile.
        assert!(!use_is_stale(Some(NOW + 1), NOW));
    }

    #[test]
    fn session_identifiers_are_stable_and_reveal_no_hash() {
        let hash = sha256(b"token");
        let id = session_id(&hash);
        assert_eq!(id, session_id(&hash));
        assert_eq!(id.len(), 22);
        assert_ne!(id, session_id(&sha256(b"other")));
        assert_ne!(id, b64(&hash[..16]));
        assert_ne!(id, b64(&sha256(&hash)[..16]));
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
        let key = CompositeKey::generate();
        let claim = check_claim(&claim(&key, purpose::DEVICE, NOW), purpose::DEVICE, NOW).unwrap();
        assert_eq!(claim.signing_key, key.public_key());
        assert_eq!(claim.value, "code");
    }

    #[test]
    fn claims_for_another_purpose_are_refused() {
        let key = CompositeKey::generate();
        let error = check_claim(&claim(&key, purpose::WEB, NOW), purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);
    }

    #[test]
    fn stale_claims_are_refused() {
        let key = CompositeKey::generate();
        let envelope = claim(&key, purpose::DEVICE, NOW - MAX_SKEW_MILLIS - 1);
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidProof);
        assert_eq!(error.message, "claim is stale");
    }

    #[test]
    fn claims_signed_by_another_key_are_refused() {
        let key = CompositeKey::generate();
        let mut envelope = claim(&key, purpose::DEVICE, NOW);
        let other = claim(&CompositeKey::generate(), purpose::DEVICE, NOW);
        envelope.signatures = other.signatures;
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.message, "claim signature does not verify");
    }

    #[test]
    fn unsigned_claims_are_refused() {
        let key = CompositeKey::generate();
        let mut envelope = claim(&key, purpose::DEVICE, NOW);
        envelope.signatures.clear();
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.message, "unsigned claim");
    }

    #[test]
    fn claims_naming_a_malformed_key_are_refused() {
        let key = CompositeKey::generate();
        let mut public = key.public_key().bytes().to_vec();
        public.truncate(public.len() - 1);
        let envelope = Envelope::seal(
            Context::Token,
            &TokenClaim {
                purpose: purpose::DEVICE.to_owned(),
                value: "code".to_owned(),
                signing_key: PublicKey::MlDsa87P384(pasejo_protocol::Bytes(public)),
                time: NOW,
                org: None,
            },
            Id::random(),
            &key,
        )
        .unwrap();
        let error = check_claim(&envelope, purpose::DEVICE, NOW).unwrap_err();
        assert_eq!(error.code, ErrorCode::BadRequest);
    }
}
