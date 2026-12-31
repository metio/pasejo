// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The organization handlers.

use pasejo_protocol::Id;
use pasejo_protocol::api::{
    CreateOrg, Enrollment, EnrollmentStatus, ErrorCode, LogPage, OrgSummary,
};
use pasejo_protocol::log::{Body, Entry, OrgLog};

use super::{Authed, Backend, Effect, MembershipChange, OrgAccess};
use crate::admission::{admit_genesis, admit_post_quantum};
use crate::audit::Event;
use crate::error::{ApiError, ApiResult};
use crate::policy::operator;
use crate::storage::{MemberStorage, NewOrg, ScimStorage};

/// `POST /v1/orgs` for an account the operator lets found organizations:
/// stores the genesis the session's user signed with the session's device,
/// which makes the user the organization's first admin.
///
/// The caller decides whether the account may found an organization
/// before it calls, because that verdict rests on what the backend knows of
/// the account rather than on the organization.
///
/// # Errors
///
/// Fails with `bad_request` for a first entry that is no genesis,
/// `forbidden` for a genesis naming another user or device, `policy` for
/// settings looser than the operator allows, `rejected` for a classic
/// founder device on a backend that requires post-quantum recipients, and
/// `conflict` when the organization exists.
pub async fn found<B: Backend>(backend: &B, authed: &Authed) -> ApiResult<OrgSummary> {
    let user = authed.user()?;
    let request: CreateOrg = authed.json()?;
    let entry: Entry = request.genesis.open()?;
    let Body::Genesis {
        founder, device, ..
    } = &entry.body
    else {
        return Err(ApiError::bad_request("the first entry must be a genesis"));
    };
    if *founder != user || !authed.session.speaks_for(device) {
        return Err(ApiError::forbidden(
            "the genesis must name your user and this device",
        ));
    }
    admit_genesis(&entry, &operator(backend.operator()))?;
    if backend.post_quantum_only() {
        admit_post_quantum(&entry.body, None)?;
    }
    let log = OrgLog::genesis(request.genesis.clone())?;
    let state = log.state();
    let membership = Effect::Membership(MembershipChange {
        user,
        org: state.org,
        name: state.name.clone(),
        member: true,
        present: true,
    });
    let created = backend
        .commit_genesis(
            NewOrg {
                org: state.org,
                name: &state.name,
                created: backend.now(),
                genesis: &request.genesis,
                time: state.last_time,
            },
            vec![membership],
        )
        .await?;
    if !created {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the organization exists",
        ));
    }
    authed.ctx.set_device(Some(device.id));
    backend
        .record(&authed.ctx, Event::ok("org.create").org(state.org))
        .await?;
    Ok(OrgSummary {
        id: state.org,
        name: state.name.clone(),
    })
}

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
            user_machine: stored.user_machine,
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
