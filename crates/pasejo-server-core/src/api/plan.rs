// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An organization's plan as its admins see it.

use pasejo_protocol::Id;
use pasejo_protocol::api::PlanView;
use pasejo_protocol::log::Role;

use super::{Authed, Backend, OrgAccess};
use crate::error::ApiResult;
use crate::plans;

/// `GET /v1/orgs/{org}/plan`: the plan, its phase now, the limits in force
/// and what the organization uses of them, for admins.
///
/// The route passes the export gate, so the admins of a lapsed or disabled
/// organization still read why it is one.
///
/// # Errors
///
/// Fails with `pending_device` for a session without an active device and
/// with `forbidden` for anybody but an admin.
pub async fn plan<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<PlanView> {
    let access = OrgAccess::load(backend, authed, org).await?;
    access.require(&[Role::Admin])?;
    let state = access.log.state();
    let (record, catalog) = backend.plan(org).await?.unzip();
    let machines = plans::machines(backend.storage(), state.members.keys().copied()).await?;
    Ok(plans::view(
        record.as_ref(),
        catalog.flatten(),
        state,
        &machines,
        backend.storage_bytes(org).await?,
        backend.now(),
    ))
}
