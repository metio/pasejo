// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! What a change of an organization asks of the rest of a backend.
//!
//! The shared handlers store what the organization keeps itself. What lies
//! outside it, such as a person's sessions, or the organizations an account
//! lists, they hand to [`super::Backend::carry_out`]: the self-hosted
//! server holds both in its one database, a hosted organization object
//! asks the account objects.

use pasejo_protocol::Id;
use pasejo_protocol::envelope::PublicKey;

/// Where an account stands in one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MembershipChange {
    pub user: Id,
    pub org: Id,
    /// The organization's name.
    pub name: String,
    /// Whether the user is a member.
    pub member: bool,
    /// Whether the user belongs to the organization at all: a member, or
    /// somebody with an enrollment waiting. `false` removes the
    /// organization from the account.
    pub present: bool,
}

/// One thing a backend does beyond the organization's storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// End the live sessions of `user` that are bound to any of
    /// `signing_keys` and reach `org`, which revoked the devices holding
    /// them or removed their user. Sessions confined to another
    /// organization go on.
    RevokeSessions {
        user: Id,
        org: Id,
        signing_keys: Vec<PublicKey>,
    },
    /// The account's standing in an organization changed.
    Membership(MembershipChange),
}
