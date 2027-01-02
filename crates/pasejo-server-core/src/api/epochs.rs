// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Starting an epoch of a store's keys.

use pasejo_protocol::Id;
use pasejo_protocol::api::{Appended, EpochStart};

use super::log::{append_entry, authored};
use super::{Authed, Backend, OrgAccess};
use crate::error::ApiResult;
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
/// Fails with `bad_request` unless every device the entry names, and
/// nobody else, gets its wrapping, with `rejected` for a classic wrapping
/// while post-quantum ones are required, and as [`super::append`] does
/// otherwise.
pub async fn start_epoch<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    store: Id,
) -> ApiResult<Appended> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let request: EpochStart = authed.json()?;
    let entry = authored(backend, &access, &request.entry)?;
    let epoch = check_epoch_start(&entry, store, request.chain.as_ref(), &request.wrappings)?;
    let keys = NewEpoch {
        store,
        epoch,
        uploader: entry.author,
        chain: request.chain.as_ref(),
        wrappings: &request.wrappings,
    };
    append_entry(backend, authed, org, request.entry.clone(), Some(keys)).await
}
