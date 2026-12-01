// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of SCIM tokens, users and groups.

use pasejo_protocol::api::ScimTokenInfo;
use pasejo_protocol::{Id, Millis};
use serde_json::Value;

use super::StorageResult;

/// A SCIM user record of one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUser {
    pub user: Id,
    pub user_name: String,
    pub active: bool,
    pub deleted: bool,
    /// The resource as the client last sent it, without `id`, `meta` and
    /// `schemas`.
    pub resource: Value,
    pub created: Millis,
    pub modified: Millis,
}

/// The fields of a SCIM user the server indexes.
#[derive(Debug, Clone, Copy)]
pub struct ScimUserWrite<'a> {
    pub external_id: Option<&'a str>,
    pub user_name: &'a str,
    pub active: bool,
    pub resource: &'a Value,
    pub modified: Millis,
}

/// A SCIM group record of one organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroup {
    pub id: Id,
    pub display_name: String,
    pub external_id: Option<String>,
    pub members: Vec<Id>,
    pub deleted: bool,
    pub created: Millis,
    pub modified: Millis,
}

/// The fields of a SCIM group a write sets.
#[derive(Debug, Clone, Copy)]
pub struct ScimGroupWrite<'a> {
    pub display_name: &'a str,
    pub external_id: Option<&'a str>,
    pub members: &'a [Id],
    pub modified: Millis,
}

/// The storage of one organization's SCIM provisioning.
#[allow(async_fn_in_trait)]
pub trait ScimStorage {
    /// The unrevoked token of `org` whose SHA-256 is `hash`.
    async fn scim_token(&self, org: Id, hash: &[u8]) -> StorageResult<Option<Id>>;

    async fn put_scim_token(
        &self,
        org: Id,
        id: Id,
        hash: &[u8],
        created: Millis,
    ) -> StorageResult<()>;

    /// The unrevoked tokens of `org`, oldest first.
    async fn scim_tokens(&self, org: Id) -> StorageResult<Vec<ScimTokenInfo>>;

    /// Revokes a token; answers whether an unrevoked one existed.
    async fn revoke_scim_token(&self, org: Id, id: Id) -> StorageResult<bool>;

    /// The oldest person (no machine user) with the email address.
    async fn person_by_email(&self, email: &str) -> StorageResult<Option<Id>>;

    /// The SCIM users of `org`, oldest first; deleted ones only when
    /// `deleted` is set.
    async fn scim_users(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimUser>>;

    /// The SCIM user of `org` for `user`, unless it is deleted.
    async fn scim_user(&self, org: Id, user: Id) -> StorageResult<Option<ScimUser>>;

    /// Whether SCIM deactivated or deleted the user of `org` for `user`.
    async fn scim_suspended(&self, org: Id, user: Id) -> StorageResult<bool>;

    /// Creates the SCIM user of `org` for `user`, or revives a deleted
    /// one.
    async fn create_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
        created: Millis,
    ) -> StorageResult<()>;

    async fn update_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
    ) -> StorageResult<()>;

    /// Marks the SCIM user deleted and inactive.
    async fn delete_scim_user(&self, org: Id, user: Id, modified: Millis) -> StorageResult<()>;

    /// The SCIM groups of `org`, oldest first; deleted ones only when
    /// `deleted` is set.
    async fn scim_groups(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimGroup>>;

    /// The group of `org` with `id`, unless it is deleted.
    async fn scim_group(&self, org: Id, id: Id) -> StorageResult<Option<ScimGroup>>;

    async fn create_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()>;

    async fn update_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()>;

    /// Marks the group deleted.
    async fn delete_scim_group(&self, org: Id, id: Id, modified: Millis) -> StorageResult<()>;
}
