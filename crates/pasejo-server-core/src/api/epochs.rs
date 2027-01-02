// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Starting an epoch of a store's keys.

use pasejo_protocol::Id;
use pasejo_protocol::api::{Append, Appended, EpochStart, ErrorCode};

use super::log::{append_entry, authored};
use super::{Authed, Backend, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::storage::NewEpoch;
use crate::stores::check_epoch_start;

/// `POST /v1/orgs/{org}/stores/{store}/epochs`: starts an epoch.
///
/// Appends the `store.epoch` entry the session's device authored, and stores
/// the chain link and the wrappings that open the epoch with it. A refusal
/// stores none of them.
///
/// # Errors
///
/// Fails with `too_large` for an entry [`super::append`] would not take,
/// with `bad_request` unless every device the entry names, and nobody else,
/// gets its wrapping, with `rejected` for a classic wrapping
/// while post-quantum ones are required, and as [`super::append`] does
/// otherwise.
pub async fn start_epoch<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    store: Id,
) -> ApiResult<Appended> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let EpochStart {
        entry: envelope,
        chain,
        wrappings,
    } = authed.json()?;
    let Append { entry: envelope } = admit_size(backend.entry_limit(), Append { entry: envelope })?;
    let entry = authored(backend, &access, &envelope)?;
    let epoch = check_epoch_start(&entry, store, chain.as_ref(), &wrappings)?;
    let keys = NewEpoch {
        store,
        epoch,
        uploader: entry.author,
        chain: chain.as_ref(),
        wrappings: &wrappings,
    };
    append_entry(backend, authed, org, envelope, Some(keys)).await
}

/// Refuses an entry whose own request would exceed `limit`. Everybody fetches
/// the whole log, and nothing leaves it again, so the larger body the
/// wrappings need must not make room for larger entries.
fn admit_size(limit: usize, request: Append) -> ApiResult<Append> {
    let size = serde_json::to_vec(&request)
        .map_err(|error| ApiError::new(ErrorCode::BadRequest, error.to_string()))?
        .len();
    if size > limit {
        return Err(ApiError::new(
            ErrorCode::TooLarge,
            "the entry that starts the epoch is too large",
        ));
    }
    Ok(request)
}
