// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The issuers that mark users without an OIDC identity.

use pasejo_protocol::Id;

/// Issuer of SCIM-provisioned users who have not signed in yet.
pub const UNLINKED: &str = "";
/// Issuer of the machine users that `[[workload]]` rules name; their
/// subject is the machine name, which is one machine across the server.
pub const MACHINE: &str = "machine";
/// Issuer of accounts that sign in with passkeys; their subject is their
/// identifier.
pub const PASSKEY: &str = "urn:pasejo:passkey";

/// Issuer of the machine users the admins of `org` create.
///
/// Their subject is the machine name. Naming the organization keeps them apart
/// from those of other organizations and of the operator's rules, and stays
/// right when the organization moves to another server.
#[must_use]
pub fn machine_issuer(org: Id) -> String {
    format!("urn:pasejo:machine:{org}")
}
