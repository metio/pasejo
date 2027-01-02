// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of what joins an organization outside its log: device
//! enrollments, join requests, and the stores the log creates.

use std::collections::BTreeMap;

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::{Id, Millis};

use super::StorageResult;

/// An enrollment request with what the account says about its user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredEnrollment {
    pub record: DeviceRecord,
    pub requested: Millis,
    pub user_name: String,
    pub user_email: String,
    /// Whether the user is a machine.
    pub user_machine: bool,
    /// Whether the user's account is active.
    pub user_active: bool,
}

/// The storage of an organization's pending members and devices.
#[allow(async_fn_in_trait)]
pub trait MemberStorage {
    /// Every enrollment request of `org`, oldest first, including those
    /// whose device the log already holds.
    async fn enrollments(&self, org: Id) -> StorageResult<Vec<StoredEnrollment>>;

    /// Whether `user` asked to enroll a device in `org`.
    async fn has_enrollment(&self, org: Id, user: Id) -> StorageResult<bool>;

    /// Stores an enrollment request. Answers `false` and stores nothing
    /// when a request for the device exists.
    async fn put_enrollment(
        &self,
        org: Id,
        record: &DeviceRecord,
        requested: Millis,
    ) -> StorageResult<bool>;

    async fn delete_enrollment(&self, org: Id, device: Id) -> StorageResult<()>;

    /// The users who asked to join `org`, with the time they asked.
    async fn join_requests(&self, org: Id) -> StorageResult<BTreeMap<Id, Millis>>;

    /// Records that `user` asked to join `org`; fails when they asked
    /// already.
    async fn put_join_request(&self, org: Id, user: Id, created: Millis) -> StorageResult<()>;

    async fn delete_join_request(&self, org: Id, user: Id) -> StorageResult<()>;

    /// Creates an empty store the log has just created.
    async fn create_store(&self, org: Id, store: Id, created: Millis) -> StorageResult<()>;

    /// Whether `user` is a machine user.
    async fn machine_user(&self, user: Id) -> StorageResult<bool>;

    /// What the organization's members see of `user`: name, email, and
    /// whether they are a machine and active; `None` for a user the
    /// backend does not know.
    async fn member_summary(&self, user: Id) -> StorageResult<Option<UserSummary>>;
}
