// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of the machine users an organization's admins create.

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::{Id, Millis};

use super::StorageResult;

/// The machine users created in an organization, each under a name no other
/// of that organization has. Their issuer is
/// [`crate::users::machine_issuer`].
#[allow(async_fn_in_trait)]
pub trait MachineStorage {
    /// The machine `name` of `org`.
    async fn machine_by_name(&self, org: Id, name: &str) -> StorageResult<Option<UserSummary>>;

    /// Every machine created in `org`, oldest first, member or not.
    async fn machines(&self, org: Id) -> StorageResult<Vec<UserSummary>>;

    /// Creates the machine `name` of `org` as the user `id`. Answers
    /// `false` and stores nothing when `org` has a machine of that name.
    async fn insert_machine(
        &self,
        org: Id,
        id: Id,
        name: &str,
        created: Millis,
    ) -> StorageResult<bool>;
}
