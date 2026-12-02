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

use pasejo_protocol::api::OrgCreation;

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
}
