// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whether an account may found an organization.
//!
//! The answer depends only on what the account is and what the operator
//! grants, so `GET /v1/me` and `POST /v1/orgs` reach the same verdict from
//! the same inputs. The self-hosted server builds the grant from `[orgs]` in
//! its configuration; a hosted backend builds it from its own records of the
//! account. Either way, an operator can let one account found organizations
//! by its identifier, which the storage records
//! (`Directory::founding_granted`): passkey accounts have no email address a
//! list could name.

use pasejo_protocol::api::{ErrorCode, FoundingRequestStatus, OrgCreation};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};

/// The account asking to found an organization.
#[derive(Debug, Clone, Copy)]
pub struct Founder<'a> {
    /// The account's email address, empty when the identity provider gave
    /// none; passkey accounts never have one.
    pub email: &'a str,
    /// Whether the operator let this account found organizations by its
    /// identifier.
    pub granted: bool,
}

/// Which accounts the operator lets found organizations.
#[derive(Debug, Clone, Copy)]
pub enum Grant<'a> {
    Anyone,
    Nobody,
    /// The accounts whose email address is one of these, compared without
    /// regard to ASCII case.
    Listed(&'a [String]),
}

/// The verdict for `founder` under `grant`. An account the operator granted
/// founding by its identifier may found under every grant, `Nobody`
/// included, because the operator named that account.
#[must_use]
pub fn may_create_org(founder: Founder<'_>, grant: Grant<'_>) -> OrgCreation {
    let allowed = founder.granted
        || match grant {
            Grant::Anyone => true,
            Grant::Nobody => false,
            Grant::Listed(creators) => {
                !founder.email.is_empty()
                    && creators
                        .iter()
                        .any(|creator| creator.eq_ignore_ascii_case(founder.email))
            }
        };
    if allowed {
        OrgCreation::Allowed
    } else {
        OrgCreation::Forbidden
    }
}

/// Who may found organizations on a hosted service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Only the accounts the operator granted founding; nothing is sold.
    InviteOnly,
    /// Everybody who buys an organization, besides the granted accounts.
    Open,
}

impl Admission {
    /// The admission a setting names: `open`, or invitation only for every
    /// other value and for none, so a missing or mistyped setting sells
    /// nothing.
    #[must_use]
    pub fn parse(setting: Option<&str>) -> Self {
        match setting.map(str::trim) {
            Some("open") => Self::Open,
            _ => Self::InviteOnly,
        }
    }
}

/// The most characters a founding request's note holds.
pub const MAX_NOTE_CHARS: usize = 280;

/// The operator's decision on a founding request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Granted,
    Declined,
}

impl Decision {
    /// The decision's name in storage and in the operator's answers.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Declined => "declined",
        }
    }

    /// The decision `name` stands for.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "granted" => Some(Self::Granted),
            "declined" => Some(Self::Declined),
            _ => None,
        }
    }
}

/// An account's request to found organizations, and the operator's
/// decision on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundingRequest {
    pub account: Id,
    pub note: Option<String>,
    pub requested: Millis,
    /// The decision and when it was taken; `None` while the request waits.
    pub decision: Option<(Decision, Millis)>,
}

/// Where `request` stands for its account. An account the operator granted
/// founding stands granted, whether or not it asked.
#[must_use]
pub fn request_status(request: Option<&FoundingRequest>, granted: bool) -> FoundingRequestStatus {
    if granted {
        return FoundingRequestStatus::Granted;
    }
    match request.map(|request| request.decision) {
        None => FoundingRequestStatus::None,
        Some(None) => FoundingRequestStatus::Pending,
        // A granted request without a grant is one whose grant the
        // operator revoked since, which declines it.
        Some(Some((Decision::Declined | Decision::Granted, _))) => FoundingRequestStatus::Declined,
    }
}

/// The note of a founding request, trimmed, or `None` for an empty one.
///
/// # Errors
///
/// Fails with `bad_request` for a note longer than [`MAX_NOTE_CHARS`] or
/// holding a control character.
pub fn check_note(note: Option<&str>) -> ApiResult<Option<String>> {
    let Some(note) = note.map(str::trim).filter(|note| !note.is_empty()) else {
        return Ok(None);
    };
    if note.chars().count() > MAX_NOTE_CHARS {
        return Err(ApiError::bad_request(format!(
            "a note holds at most {MAX_NOTE_CHARS} characters"
        )));
    }
    if note.chars().any(char::is_control) {
        return Err(ApiError::bad_request("a note holds no control characters"));
    }
    Ok(Some(note.to_owned()))
}

/// Refuses a founding request from an account that may found already or
/// whose request still waits. A declined account may ask again.
///
/// # Errors
///
/// Fails with `conflict` in either case.
pub fn may_request(status: FoundingRequestStatus) -> ApiResult<()> {
    match status {
        FoundingRequestStatus::None | FoundingRequestStatus::Declined => Ok(()),
        FoundingRequestStatus::Pending => Err(ApiError::new(
            ErrorCode::Conflict,
            "your request is waiting for the operator",
        )),
        FoundingRequestStatus::Granted => Err(ApiError::new(
            ErrorCode::Conflict,
            "you may found organizations already",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn founder(email: &str) -> Founder<'_> {
        Founder {
            email,
            granted: false,
        }
    }

    const fn granted(email: &str) -> Founder<'_> {
        Founder {
            email,
            granted: true,
        }
    }

    #[test]
    fn anyone_admits_an_account_without_an_email_address() {
        assert_eq!(
            may_create_org(founder(""), Grant::Anyone),
            OrgCreation::Allowed
        );
    }

    #[test]
    fn nobody_refuses_every_account() {
        assert_eq!(
            may_create_org(founder("ada@example.com"), Grant::Nobody),
            OrgCreation::Forbidden
        );
    }

    #[test]
    fn a_list_admits_its_addresses_in_any_ascii_case() {
        let creators = ["Ada@Example.com".to_owned()];
        assert_eq!(
            may_create_org(founder("ada@example.COM"), Grant::Listed(&creators)),
            OrgCreation::Allowed
        );
        assert_eq!(
            may_create_org(founder("grace@example.com"), Grant::Listed(&creators)),
            OrgCreation::Forbidden
        );
    }

    #[test]
    fn a_list_refuses_an_account_without_an_email_address() {
        let creators = [String::new()];
        assert_eq!(
            may_create_org(founder(""), Grant::Listed(&creators)),
            OrgCreation::Forbidden
        );
    }

    #[test]
    fn a_granted_account_without_an_email_address_founds_under_every_grant() {
        let creators = ["ada@example.com".to_owned()];
        for grant in [Grant::Anyone, Grant::Nobody, Grant::Listed(&creators)] {
            assert_eq!(may_create_org(granted(""), grant), OrgCreation::Allowed);
        }
    }

    #[test]
    fn an_ungranted_account_without_an_email_address_founds_only_under_anyone() {
        let creators = ["ada@example.com".to_owned()];
        assert_eq!(
            may_create_org(founder(""), Grant::Anyone),
            OrgCreation::Allowed
        );
        for grant in [Grant::Nobody, Grant::Listed(&creators)] {
            assert_eq!(may_create_org(founder(""), grant), OrgCreation::Forbidden);
        }
    }

    fn request(decision: Option<Decision>) -> FoundingRequest {
        FoundingRequest {
            account: Id::random(),
            note: None,
            requested: 1,
            decision: decision.map(|decision| (decision, 2)),
        }
    }

    #[test]
    fn a_request_stands_as_decided_unless_the_account_holds_a_grant() {
        use FoundingRequestStatus as S;
        assert_eq!(request_status(None, false), S::None);
        assert_eq!(request_status(Some(&request(None)), false), S::Pending);
        assert_eq!(
            request_status(Some(&request(Some(Decision::Declined))), false),
            S::Declined
        );
        assert_eq!(
            request_status(Some(&request(Some(Decision::Granted))), false),
            S::Declined
        );
        for request in [None, Some(request(None))] {
            assert_eq!(request_status(request.as_ref(), true), S::Granted);
        }
    }

    #[test]
    fn only_accounts_without_a_waiting_request_or_a_grant_may_ask() {
        use FoundingRequestStatus as S;
        assert!(may_request(S::None).is_ok());
        assert!(may_request(S::Declined).is_ok());
        for status in [S::Pending, S::Granted] {
            assert_eq!(may_request(status).unwrap_err().code, ErrorCode::Conflict);
        }
    }

    #[test]
    fn notes_are_trimmed_bounded_and_free_of_control_characters() {
        assert_eq!(check_note(None).unwrap(), None);
        assert_eq!(check_note(Some("  ")).unwrap(), None);
        assert_eq!(
            check_note(Some(" a team of five ")).unwrap().as_deref(),
            Some("a team of five")
        );
        assert!(check_note(Some(&"é".repeat(MAX_NOTE_CHARS))).is_ok());
        assert!(check_note(Some(&"é".repeat(MAX_NOTE_CHARS + 1))).is_err());
        assert!(check_note(Some("line\nbreak")).is_err());
    }

    #[test]
    fn only_open_admits_buyers() {
        assert_eq!(Admission::parse(Some("open")), Admission::Open);
        for setting in [None, Some("invite-only"), Some("Open"), Some("")] {
            assert_eq!(Admission::parse(setting), Admission::InviteOnly);
        }
    }
}
