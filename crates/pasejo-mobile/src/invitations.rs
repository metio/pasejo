// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Invitations: an admin creates single-use tokens, lists and revokes
//! them. [`Device::join_with_invitation`] is the other side, a new
//! member's phone redeeming one.

use pasejo_protocol::api::{InvitationInfo, UserSummary};
use pasejo_protocol::device::org_fingerprint;
use pasejo_protocol::{Id, Millis};

use crate::device::{Device, parse_id};
use crate::error::MobileError;

/// A user with the name and email address the server lists. Both are empty
/// for a user the server does not list.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UserName {
    pub user: String,
    pub name: String,
    pub email: String,
}

impl UserName {
    pub(crate) fn of(user: Id, users: &[UserSummary]) -> Self {
        let summary = users.iter().find(|summary| summary.id == user);
        Self {
            user: user.to_string(),
            name: summary.map_or_else(String::new, |summary| summary.name.clone()),
            email: summary.map_or_else(String::new, |summary| summary.email.clone()),
        }
    }
}

/// A new invitation, with everything the invited person's phone needs
/// besides the server's address.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct InvitationToken {
    pub invitation: String,
    /// The token as UTF-8, which the server answers only this once. The
    /// app fills it with zeros after use.
    pub token: Vec<u8>,
    /// Until when the token can be redeemed, in milliseconds since the
    /// epoch.
    pub expires: u64,
    pub org: String,
    /// The organization's genesis hash, as [`Device::join`] and
    /// [`Device::join_with_invitation`] take it.
    pub genesis: String,
    /// The organization's fingerprint, for people to compare.
    pub fingerprint: String,
}

/// Leaves the token out, so logging an invitation does not give it away.
impl std::fmt::Debug for InvitationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitationToken")
            .field("invitation", &self.invitation)
            .field("expires", &self.expires)
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

/// Whether an invitation can still be redeemed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum InvitationState {
    Open,
    Used,
    Revoked,
    Expired,
}

impl InvitationState {
    const fn of(invitation: &InvitationInfo, now: Millis) -> Self {
        if invitation.used.is_some() {
            Self::Used
        } else if invitation.revoked {
            Self::Revoked
        } else if invitation.expires <= now {
            Self::Expired
        } else {
            Self::Open
        }
    }
}

/// An invitation as an admin sees it, without its token. Times are in
/// milliseconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct InvitationView {
    pub invitation: String,
    pub created_by: UserName,
    pub created: u64,
    pub expires: u64,
    pub used: Option<u64>,
    pub used_by: Option<UserName>,
    pub state: InvitationState,
}

fn view(invitation: &InvitationInfo, users: &[UserSummary], now: Millis) -> InvitationView {
    InvitationView {
        invitation: invitation.id.to_string(),
        created_by: UserName::of(invitation.created_by, users),
        created: invitation.created,
        expires: invitation.expires,
        used: invitation.used,
        used_by: invitation.used_by.map(|user| UserName::of(user, users)),
        state: InvitationState::of(invitation, now),
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// Creates an invitation to the organization: a single-use token that
    /// lets the person redeeming it ask to join. It makes nobody a member;
    /// an admin still runs the resulting
    /// [`PendingAction::JoinMember`](crate::PendingAction::JoinMember).
    ///
    /// # Errors
    ///
    /// `Refused` for anyone but an admin, `Plan` when the organization's
    /// plan takes no more members, and like [`Device::admin_view`].
    pub fn create_invitation(&self) -> Result<InvitationToken, MobileError> {
        self.administer(|client, log, _, _| {
            let org = log.state().org;
            let created = client.create_invitation(org)?;
            let genesis = log.genesis_hash();
            Ok(InvitationToken {
                invitation: created.id.to_string(),
                token: created.token.into_bytes(),
                expires: created.expires,
                org: org.to_string(),
                genesis: genesis.to_string(),
                fingerprint: org_fingerprint(&genesis),
            })
        })
    }

    /// The organization's invitations, newest first.
    ///
    /// # Errors
    ///
    /// `Refused` for anyone but an admin, and like [`Device::admin_view`].
    pub fn invitations(&self) -> Result<Vec<InvitationView>, MobileError> {
        self.administer(|client, log, _, _| {
            let org = log.state().org;
            let invitations = client.invitations(org)?;
            let users = client.users(org)?;
            let now = client.now();
            Ok(invitations
                .iter()
                .map(|invitation| view(invitation, &users, now))
                .collect())
        })
    }

    /// Revokes an open invitation.
    ///
    /// # Errors
    ///
    /// `NotFound` for an invitation that is unknown, used or revoked,
    /// `Refused` for anyone but an admin, and like [`Device::admin_view`].
    pub fn revoke_invitation(&self, invitation: String) -> Result<(), MobileError> {
        let invitation = parse_id(&invitation)?;
        self.administer(|client, log, _, _| client.revoke_invitation(log.state().org, invitation))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    fn invitation() -> InvitationInfo {
        InvitationInfo {
            id: Id::random(),
            created_by: Id::random(),
            created: NOW - 10,
            expires: NOW + 1,
            used: None,
            used_by: None,
            revoked: false,
        }
    }

    #[test]
    fn a_used_invitation_stays_used_and_a_revoked_one_revoked_after_expiry() {
        let state = |change: fn(&mut InvitationInfo)| {
            let mut invitation = invitation();
            change(&mut invitation);
            InvitationState::of(&invitation, NOW)
        };
        assert_eq!(state(|_| ()), InvitationState::Open);
        assert_eq!(state(|i| i.expires = NOW), InvitationState::Expired);
        assert_eq!(
            state(|i| {
                i.revoked = true;
                i.expires = NOW;
            }),
            InvitationState::Revoked
        );
        assert_eq!(
            state(|i| {
                i.used = Some(NOW - 5);
                i.revoked = true;
                i.expires = NOW;
            }),
            InvitationState::Used
        );
    }

    #[test]
    fn the_view_names_users_the_server_lists() {
        let mut invitation = invitation();
        let stranger = Id::random();
        invitation.used = Some(NOW - 5);
        invitation.used_by = Some(stranger);
        let users = [UserSummary {
            id: invitation.created_by,
            name: "Alice".into(),
            email: "alice@example.com".into(),
            machine: false,
            active: true,
        }];
        let view = view(&invitation, &users, NOW);
        assert_eq!(
            (
                view.created_by.name.as_str(),
                view.created_by.email.as_str()
            ),
            ("Alice", "alice@example.com")
        );
        assert_eq!(
            view.used_by,
            Some(UserName {
                user: stranger.to_string(),
                name: String::new(),
                email: String::new(),
            })
        );
    }

    #[test]
    fn a_printed_invitation_does_not_show_its_token() {
        let token = InvitationToken {
            invitation: "i".into(),
            token: b"pasejo-invite-x".to_vec(),
            expires: NOW,
            org: "o".into(),
            genesis: "g".into(),
            fingerprint: "f".into(),
        };
        assert!(!format!("{token:?}").contains("token:"));
    }
}
