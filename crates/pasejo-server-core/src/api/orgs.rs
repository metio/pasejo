// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The organization handlers.

use pasejo_protocol::Id;
use pasejo_protocol::api::{Enrollment, EnrollmentStatus, LogPage};

use super::{Authed, Backend, OrgAccess};
use crate::error::{ApiError, ApiResult};
use crate::storage::{MemberStorage, ScimStorage};

/// The enrollments of `org` still waiting for approval: neither in the log
/// yet nor of a suspended user.
///
/// # Errors
///
/// Fails when the organization is unknown or storage fails.
pub async fn pending_enrollments<B: Backend>(backend: &B, org: Id) -> ApiResult<Vec<Enrollment>> {
    let log = backend.log(org).await?;
    let storage = backend.storage();
    let mut enrollments = Vec::new();
    for stored in storage.enrollments(org).await? {
        let user = stored.record.user;
        if log.state().devices.contains_key(&stored.record.id)
            || !stored.user_active
            || storage.scim_suspended(org, user).await?
        {
            continue;
        }
        enrollments.push(Enrollment {
            fingerprint: stored.record.fingerprint(),
            device: stored.record,
            requested: stored.requested,
            user_name: stored.user_name,
            user_email: stored.user_email,
        });
    }
    Ok(enrollments)
}

/// `GET /v1/orgs/{org}/log`: the entries after `since`, for members, their
/// devices and people with an enrollment.
///
/// # Errors
///
/// Fails with `forbidden` for anybody else.
pub async fn log_page<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    since: Option<u64>,
) -> ApiResult<LogPage> {
    let access = OrgAccess::load_any_version(backend, authed, org).await?;
    let allowed = access.device.is_some()
        || access.role.is_some()
        || match access.user {
            Some(user) => backend.storage().has_enrollment(org, user).await?,
            None => false,
        };
    if !allowed {
        return Err(ApiError::forbidden("you are not part of this organization"));
    }
    let entries = access.log.entries();
    let start = since.map_or(0, |since| usize::try_from(since + 1).unwrap_or(usize::MAX));
    Ok(LogPage {
        entries: entries.get(start..).unwrap_or_default().to_vec(),
    })
}

/// `GET /v1/orgs/{org}/enrollments/{device}`: whether the session's user's
/// `device` waits for approval or is active.
///
/// # Errors
///
/// Fails with `not_found` when it is neither.
pub async fn enrollment_status<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    device: Id,
) -> ApiResult<EnrollmentStatus> {
    let user = authed.user()?;
    let access = OrgAccess::load_any_version(backend, authed, org).await?;
    let active = access
        .log
        .state()
        .active_device(device)
        .is_some_and(|record| record.user == user);
    let pending = pending_enrollments(backend, org)
        .await?
        .iter()
        .any(|enrollment| enrollment.device.id == device && enrollment.device.user == user);
    if !active && !pending {
        return Err(ApiError::not_found("no such enrollment"));
    }
    Ok(EnrollmentStatus { pending, active })
}
