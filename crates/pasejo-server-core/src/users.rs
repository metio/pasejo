// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The issuers that mark users without an OIDC identity.

/// Issuer of SCIM-provisioned users who have not signed in yet.
pub const UNLINKED: &str = "";
/// Issuer of machine users; their subject is the machine name.
pub const MACHINE: &str = "machine";
/// Issuer of accounts that sign in with passkeys; their subject is their
/// identifier.
pub const PASSKEY: &str = "urn:pasejo:passkey";
