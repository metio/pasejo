// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sessions of the signed-in account: listing them and ending them.
//!
//! Ending a session forces its device to sign in again. The device, its
//! keys and its grants stay as they are; revoking the device is what stops
//! it. Each backend records the endings in its account chain.

use std::cmp::Reverse;

use pasejo_protocol::api::{AccountSession, AccountSessions, SessionsEnded};
use pasejo_protocol::{Id, Millis};

use crate::auth::{Session, session_id};
use crate::error::{ApiError, ApiResult};
use crate::storage::{AccountStorage, SessionSummary};

/// The most sessions a list names. A machine that signs in for every job
/// can hold more than a person reads.
pub const MAX_LISTED: usize = 200;

/// A session that [`end`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ended {
    /// Whether it was the session that asked, which makes it a sign-out.
    pub current: bool,
}

/// The user whose sessions `session` may see.
fn owner(session: &Session) -> ApiResult<Id> {
    session
        .user
        .ok_or_else(|| ApiError::forbidden("this session has no user"))
}

/// The list for the holder of the session with the token hash `own`: that
/// session first, then the most recently used.
fn listed(mut sessions: Vec<SessionSummary>, own: &[u8]) -> AccountSessions {
    sessions.sort_by_key(|session| {
        (
            session.token_hash != own,
            Reverse(session.last_used.unwrap_or(session.created)),
        )
    });
    sessions.truncate(MAX_LISTED);
    AccountSessions {
        sessions: sessions
            .into_iter()
            .map(|session| AccountSession {
                id: session_id(&session.token_hash),
                kind: session.kind.label().to_owned(),
                source: session.source.map(|source| source.label().to_owned()),
                current: session.token_hash == own,
                signing_key: session.signing_key,
                created: session.created,
                expires: session.expires,
                last_used: session.last_used,
            })
            .collect(),
    }
}

/// The live sessions of the account `session` belongs to.
///
/// # Errors
///
/// Fails with `forbidden` for a session without a user, and when storage
/// fails.
pub async fn list<S: AccountStorage>(
    storage: &S,
    session: &Session,
    now: Millis,
) -> ApiResult<AccountSessions> {
    let sessions = storage.sessions_of_user(owner(session)?, now).await?;
    Ok(listed(sessions, &session.token_hash))
}

/// Ends the live session `id` names among those of the account.
///
/// # Errors
///
/// Fails with `not_found` alike for an unknown identifier, an ended session
/// and a session of another account, with `forbidden` for a session without
/// a user, and when storage fails.
pub async fn end<S: AccountStorage>(
    storage: &S,
    session: &Session,
    id: &str,
    now: Millis,
) -> ApiResult<Ended> {
    let found = storage
        .sessions_of_user(owner(session)?, now)
        .await?
        .into_iter()
        .find(|candidate| session_id(&candidate.token_hash) == id)
        .ok_or_else(|| {
            ApiError::not_found("no live session of this account has this identifier")
        })?;
    storage.revoke_session(&found.token_hash).await?;
    Ok(Ended {
        current: found.token_hash == session.token_hash,
    })
}

/// Ends every live session of the account except `session`.
///
/// # Errors
///
/// Fails with `forbidden` for a session without a user, and when storage
/// fails.
pub async fn end_others<S: AccountStorage>(
    storage: &S,
    session: &Session,
    now: Millis,
) -> ApiResult<SessionsEnded> {
    let ended = storage
        .revoke_other_sessions(owner(session)?, &session.token_hash, now)
        .await?;
    Ok(SessionsEnded { ended })
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::envelope::{PublicKey, Signer as _};

    use super::*;
    use crate::auth::{SessionKind, SessionSource};

    fn summary(
        key: &PublicKey,
        number: usize,
        created: Millis,
        last_used: Option<Millis>,
    ) -> SessionSummary {
        SessionSummary {
            token_hash: number.to_be_bytes().to_vec(),
            signing_key: key.clone(),
            kind: SessionKind::Person,
            source: Some(SessionSource::App),
            created,
            expires: created + 1_000,
            last_used,
        }
    }

    #[test]
    fn the_asking_session_comes_first_then_the_most_recently_used() {
        let key = CompositeKey::generate().public_key();
        let sessions = vec![
            summary(&key, 1, 10, Some(20)),
            summary(&key, 2, 40, None),
            summary(&key, 3, 5, Some(60)),
            summary(&key, 4, 1, Some(2)),
        ];
        let own = sessions[3].token_hash.clone();
        let list = listed(sessions, &own).sessions;
        let created: Vec<_> = list.iter().map(|session| session.created).collect();
        assert_eq!(created, [1, 5, 40, 10]);
        let current: Vec<_> = list.iter().map(|session| session.current).collect();
        assert_eq!(current, [true, false, false, false]);
        assert_eq!(list[0].id, session_id(&own));
        assert_eq!(list[0].kind, "person");
        assert_eq!(list[0].source.as_deref(), Some("app"));
    }

    #[test]
    fn a_long_list_is_cut_and_keeps_the_asking_session() {
        let key = CompositeKey::generate().public_key();
        let sessions: Vec<_> = (0..=MAX_LISTED)
            .map(|number| summary(&key, number, number as Millis, None))
            .collect();
        let own = sessions[0].token_hash.clone();
        let list = listed(sessions, &own).sessions;
        assert_eq!(list.len(), MAX_LISTED);
        assert!(list[0].current);
        assert_eq!(list[0].created, 0);
        assert_eq!(list[1].created, MAX_LISTED as Millis);
    }
}
