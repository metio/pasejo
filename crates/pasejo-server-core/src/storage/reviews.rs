// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of access reviews.

use pasejo_protocol::Id;
use pasejo_protocol::api::Review;

use super::StorageResult;
use crate::error::ApiResult;

/// The storage of one organization's access reviews.
#[allow(async_fn_in_trait)]
pub trait ReviewStorage {
    /// Every review of `org`, oldest first.
    async fn reviews(&self, org: Id) -> StorageResult<Vec<Review>>;

    async fn put_review(&self, org: Id, review: &Review) -> StorageResult<()>;

    /// Reads, changes and writes one review atomically. Answers `None` for
    /// an unknown review, and writes nothing when `update` fails.
    async fn update_review<F>(&self, org: Id, id: Id, update: F) -> ApiResult<Option<Review>>
    where
        F: FnOnce(&mut Review) -> ApiResult<()>;
}
