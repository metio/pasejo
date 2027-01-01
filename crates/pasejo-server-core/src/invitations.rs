// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invitations: single-use links an organization admin passes on, through
//! which a person joins without an identity provider.
//!
//! The server keeps only the SHA-256 hash of an invitation's token and
//! sends no mail. Redeeming an invitation creates a join request, which an
//! admin then turns into a `member.role` entry; the person's device still
//! needs approval.

use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};
use crate::plans::DAY;

/// How long an invitation stays redeemable.
pub const INVITATION_LIFETIME: Millis = 7 * DAY;

/// The prefix of every invitation token, so a token pasted into the wrong
/// place is recognizable.
pub const TOKEN_PREFIX: &str = "pasejo-invite-";

/// A fresh invitation token carrying 256 random bits.
#[must_use]
pub fn new_token() -> String {
    format!("{TOKEN_PREFIX}{}", b64(&random::<32>()))
}

/// The form of a token the server stores and looks up.
#[must_use]
pub fn token_hash(token: &str) -> [u8; 32] {
    sha256(token.as_bytes())
}

/// An invitation as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invitation {
    pub id: Id,
    pub org: Id,
    pub created_by: Id,
    pub created: Millis,
    pub expires: Millis,
    /// When it was redeemed, and by whom.
    pub used: Option<(Millis, Id)>,
    pub revoked: bool,
}

/// Where an invitation stands at one moment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Open,
    Used,
    Revoked,
    Expired,
}

impl Invitation {
    /// A new invitation to `org`, created by `created_by` at `now`.
    #[must_use]
    pub fn new(org: Id, created_by: Id, now: Millis) -> Self {
        Self {
            id: Id::random(),
            org,
            created_by,
            created: now,
            expires: now.saturating_add(INVITATION_LIFETIME),
            used: None,
            revoked: false,
        }
    }

    #[must_use]
    pub const fn standing(&self, now: Millis) -> Standing {
        if self.used.is_some() {
            Standing::Used
        } else if self.revoked {
            Standing::Revoked
        } else if now >= self.expires {
            Standing::Expired
        } else {
            Standing::Open
        }
    }

    /// Whether `user` is the one who redeemed it.
    #[must_use]
    pub fn redeemed_by(&self, user: Id) -> bool {
        self.used.is_some_and(|(_, redeemer)| redeemer == user)
    }

    /// Refuses an invitation that cannot be redeemed at `now`.
    ///
    /// Every refusal answers `not_found`, so a token reveals nothing beyond
    /// whether it still works.
    pub fn require_open(&self, now: Millis) -> ApiResult<()> {
        match self.standing(now) {
            Standing::Open => Ok(()),
            Standing::Used => Err(ApiError::not_found("the invitation was used")),
            Standing::Revoked => Err(ApiError::not_found("the invitation was revoked")),
            Standing::Expired => Err(ApiError::not_found("the invitation expired")),
        }
    }
}

/// Refuses a missing invitation.
pub fn require_found(invitation: Option<Invitation>) -> ApiResult<Invitation> {
    invitation.ok_or_else(|| ApiError::not_found("no such invitation"))
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::ErrorCode;

    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    #[test]
    fn invitations_last_seven_days() {
        let invitation = Invitation::new(Id::random(), Id::random(), NOW);
        assert_eq!(invitation.expires, NOW + 7 * DAY);
        assert_eq!(invitation.standing(NOW), Standing::Open);
        assert!(!invitation.redeemed_by(invitation.created_by));
        assert!(invitation.require_open(NOW + 7 * DAY - 1).is_ok());
        assert_eq!(invitation.standing(NOW + 7 * DAY), Standing::Expired);
        assert_eq!(
            invitation.require_open(NOW + 7 * DAY).unwrap_err().code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn used_and_revoked_invitations_are_closed_whatever_the_time() {
        let mut used = Invitation::new(Id::random(), Id::random(), NOW);
        used.used = Some((NOW + 1, Id::random()));
        assert_eq!(used.standing(NOW + 2), Standing::Used);
        assert_eq!(used.standing(NOW + 8 * DAY), Standing::Used);
        assert!(used.redeemed_by(used.used.unwrap().1));
        assert!(!used.redeemed_by(used.created_by));
        let mut revoked = Invitation::new(Id::random(), Id::random(), NOW);
        revoked.revoked = true;
        assert_eq!(revoked.standing(NOW), Standing::Revoked);
        assert!(revoked.require_open(NOW).is_err());
        assert!(require_found(None).is_err());
    }

    #[test]
    fn tokens_are_prefixed_random_and_stored_as_hashes() {
        let first = new_token();
        let second = new_token();
        assert!(first.starts_with(TOKEN_PREFIX));
        assert_ne!(first, second);
        assert_eq!(token_hash(&first), sha256(first.as_bytes()));
        assert_ne!(token_hash(&first), token_hash(&second));
    }
}
