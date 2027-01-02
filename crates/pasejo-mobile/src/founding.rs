// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Whether the signed-in account may found an organization, its request to
//! the operator to let it, and why a founding is refused. Servers that sell or
//! grant founding by invitation answer both in `GET /v1/me`; only such servers
//! take requests.

use pasejo_protocol::api::{
    FoundingRequestStatus, MAX_FOUNDING_NOTE_CHARS, Me, NoteProblem, OrgCreation,
};

use crate::error::MobileError;

/// Where the account's request to found organizations stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FoundingRequestState {
    /// The account asked nothing, or nothing since a decision it may ask
    /// again after.
    None,
    /// The operator has not decided yet.
    Pending,
    Declined,
    /// The operator lets the account found organizations.
    Granted,
}

impl From<FoundingRequestStatus> for FoundingRequestState {
    fn from(status: FoundingRequestStatus) -> Self {
        match status {
            FoundingRequestStatus::None => Self::None,
            FoundingRequestStatus::Pending => Self::Pending,
            FoundingRequestStatus::Declined => Self::Declined,
            FoundingRequestStatus::Granted => Self::Granted,
        }
    }
}

/// What the server says about the account founding an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Founding {
    /// Whether the account may found an organization now; `None` from
    /// servers that do not say.
    pub may_found: Option<bool>,
    /// Where the account's request stands; `None` from servers that take
    /// no requests, which leave founding to their configuration.
    pub request: Option<FoundingRequestState>,
    /// Whether the operator admits only the accounts it invited and sells
    /// no organization.
    pub invite_only: bool,
    /// Whether the app offers a request: the server takes requests, the
    /// account may not found, and no request waits or was granted.
    pub may_request: bool,
}

impl From<&Me> for Founding {
    fn from(me: &Me) -> Self {
        let may_found = me
            .org_creation
            .map(|verdict| verdict == OrgCreation::Allowed);
        let request = me.founding_request.map(FoundingRequestState::from);
        Self {
            may_found,
            request,
            invite_only: me.invite_only,
            may_request: may_found == Some(false)
                && matches!(
                    request,
                    Some(FoundingRequestState::None | FoundingRequestState::Declined)
                ),
        }
    }
}

/// Why founding an organization, or asking the operator to be let, was
/// refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum FoundingRefusal {
    /// No founding waits to be finished.
    NoFounding,
    /// A founding waits, so this device joins no other organization until
    /// it is finished or the server is forgotten.
    Waiting,
    /// The founding that waits was begun by another user, who has to sign in
    /// to finish it. Nothing was sent and it still waits.
    OtherAccount,
    /// The prepared organization is dated in this phone's future, because
    /// the phone's clock was ahead when the founding began. Nothing was
    /// founded and no founding waits any more; the app begins again.
    ClockSetBack,
    /// The server takes no founding requests; its configuration alone
    /// decides who founds organizations.
    NoRequests,
    /// The note holds more than [`max_founding_note`] characters.
    NoteTooLong,
    /// The note holds a control character, such as a line break.
    NoteControlCharacter,
}

impl From<FoundingRefusal> for MobileError {
    fn from(refusal: FoundingRefusal) -> Self {
        Self::Founding { refusal }
    }
}

impl From<NoteProblem> for FoundingRefusal {
    fn from(problem: NoteProblem) -> Self {
        match problem {
            NoteProblem::TooLong => Self::NoteTooLong,
            NoteProblem::ControlCharacter => Self::NoteControlCharacter,
        }
    }
}

/// The most characters a founding request's note holds, so the app can
/// bound its field.
#[uniffi::export]
#[must_use]
#[allow(clippy::cast_possible_truncation)]
pub const fn max_founding_note() -> u32 {
    MAX_FOUNDING_NOTE_CHARS as u32
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::Id;

    use super::*;

    fn me(
        org_creation: Option<OrgCreation>,
        founding_request: Option<FoundingRequestStatus>,
    ) -> Me {
        Me {
            user: Id::random(),
            name: "alice".into(),
            email: String::new(),
            machine: false,
            orgs: Vec::new(),
            org_creation,
            founding_request,
            invite_only: founding_request.is_some(),
        }
    }

    #[test]
    fn a_request_is_offered_only_to_a_refused_account_with_nothing_waiting_or_granted() {
        use FoundingRequestStatus as S;
        let forbidden = Some(OrgCreation::Forbidden);
        let offered = |verdict, status| Founding::from(&me(verdict, status)).may_request;
        assert!(offered(forbidden, Some(S::None)));
        assert!(offered(forbidden, Some(S::Declined)));
        assert!(!offered(forbidden, Some(S::Pending)));
        assert!(!offered(forbidden, Some(S::Granted)));
        assert!(!offered(forbidden, None));
        assert!(!offered(Some(OrgCreation::Allowed), Some(S::None)));
        assert!(!offered(None, Some(S::None)));
    }

    #[test]
    fn the_answer_carries_the_verdict_the_request_and_the_mode() {
        let founding = Founding::from(&me(
            Some(OrgCreation::Forbidden),
            Some(FoundingRequestStatus::Pending),
        ));
        assert_eq!(
            founding,
            Founding {
                may_found: Some(false),
                request: Some(FoundingRequestState::Pending),
                invite_only: true,
                may_request: false,
            }
        );
        assert_eq!(
            Founding::from(&me(None, None)),
            Founding {
                may_found: None,
                request: None,
                invite_only: false,
                may_request: false,
            }
        );
    }

    #[test]
    fn the_note_bound_is_the_servers() {
        assert_eq!(max_founding_note() as usize, MAX_FOUNDING_NOTE_CHARS);
    }
}
