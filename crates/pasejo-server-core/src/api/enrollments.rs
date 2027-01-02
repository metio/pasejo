// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Device enrollment, its listing for approvers, and the people of an
//! organization.

use std::collections::BTreeSet;

use pasejo_protocol::api::{Enrollment, EnrollmentRequest, Enrollments, ErrorCode, Users};
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::{OrgLog, Role};
use pasejo_protocol::policy::Protection;
use pasejo_protocol::{Id, Rejection};

use super::orgs::pending_enrollments;
use super::{Authed, Backend, Effect, MembershipChange, OrgAccess};
use crate::admission::{attestation_policy, require_attestation};
use crate::audit::Event;
use crate::error::{ApiError, ApiResult};
use crate::policy::effective;
use crate::storage::{MemberStorage, ScimStorage};
use crate::stores::post_quantum_required;

/// Where `user` stands in `org` once `log` holds the organization's
/// state: a member, somebody with an enrollment waiting, or neither.
///
/// # Errors
///
/// Fails when storage does.
pub async fn membership_of<S: MemberStorage>(
    storage: &S,
    log: &OrgLog,
    org: Id,
    user: Id,
) -> ApiResult<MembershipChange> {
    let member = log.state().members.contains_key(&user);
    let present = member || storage.has_enrollment(org, user).await?;
    Ok(MembershipChange {
        user,
        org,
        name: log.state().name.clone(),
        member,
        present,
    })
}

/// The protection an enrolling device declares. A machine session's device
/// is a machine's whatever it declares, and only a machine session may
/// declare a machine's protection.
fn declared_protection(
    authed: &Authed,
    declared: Option<Protection>,
) -> ApiResult<Option<Protection>> {
    match (authed.session.kind.is_machine(), declared) {
        (true, _) => Ok(Some(Protection::Machine)),
        (false, Some(Protection::Machine)) => Err(ApiError::policy(
            "key_protection",
            "only devices of machine users declare a machine's protection",
        )),
        // A paper device's keys never sign in to enroll: its owner's device
        // adds it to the log directly.
        (false, Some(Protection::Paper)) => Err(ApiError::bad_request(
            "paper devices are added to the log, not enrolled",
        )),
        (false, declared) => Ok(declared),
    }
}

/// The record an enrollment request describes, once it passes the
/// organization's `key_protection` and `attestation_required`.
fn enrollment_record<B: Backend>(
    backend: &B,
    authed: &Authed,
    log: &OrgLog,
    user: Id,
) -> ApiResult<DeviceRecord> {
    let request: EnrollmentRequest = authed.json()?;
    let record = DeviceRecord {
        id: request.id,
        user,
        kind: request.kind,
        recipient: request.recipient,
        signing_key: authed.session.signing_key.clone(),
        label: request.label,
        protection: declared_protection(authed, request.protection)?,
        attestation: request.attestation,
    };
    record.validate()?;
    // A classic device enrolled here could never be added to the log, so
    // it is refused now rather than left waiting for an approval that
    // replay would refuse.
    if post_quantum_required(log, backend.post_quantum_only()) && !record.post_quantum() {
        return Err(Rejection::ClassicRecipient.into());
    }
    let effective = effective(backend.operator(), log);
    if !effective.admits(&record) {
        return Err(ApiError::policy(
            "key_protection",
            format!(
                "the device's key protection falls short of {}",
                effective.key_protection.as_str()
            ),
        ));
    }
    require_attestation(
        &attestation_policy(backend.operator(), log),
        backend.anchors(),
        &record,
        backend.now() / 1000,
    )?;
    Ok(record)
}

/// `POST /v1/orgs/{org}/enrollments`: asks for the session's device to be
/// approved into the organization.
///
/// # Errors
///
/// Fails with `bad_request` for a device already active, `forbidden` for a
/// user SCIM deactivated, `conflict` for a key that belonged to a revoked
/// device or a taken identifier, `policy` for a device the organization's
/// policies refuse, and `rejected` for a classic device where post-quantum
/// recipients are required.
pub async fn enroll<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Enrollment> {
    let user = authed.user()?;
    // An entry that ends the binding of a confined session deletes the
    // user's enrollments after it is stored. With the guard the binding is
    // checked and the enrollment stored either before that entry or after
    // it, so none is left behind.
    let _guard = match &authed.session.binding {
        Some(_) => Some(backend.lock_appends(org).await),
        None => None,
    };
    let access = OrgAccess::load(backend, authed, org).await?;
    if access.device.is_some() {
        return Err(ApiError::bad_request("this device is already active"));
    }
    let storage = backend.storage();
    if storage.scim_suspended(org, user).await? {
        return Err(ApiError::forbidden(
            "your account is deactivated in this organization",
        ));
    }
    let state = access.log.state();
    // A key stays with the device that first held it: once that device is
    // revoked, the key must not come back under a new identifier.
    if state
        .devices
        .values()
        .any(|device| device.record.signing_key == authed.session.signing_key)
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "this signing key belonged to a revoked device; create new device keys",
        ));
    }
    let record = enrollment_record(backend, authed, &access.log, user)?;
    if state.devices.contains_key(&record.id) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the device identifier is taken",
        ));
    }
    let now = backend.now();
    if !storage.put_enrollment(org, &record, now).await? {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the device identifier is taken",
        ));
    }
    let member = state.members.contains_key(&user);
    if state.settings.auto_join && !member {
        // A request from an earlier enrollment stays as it is.
        let _ = storage.put_join_request(org, user, now).await;
    }
    backend
        .record(
            &authed.ctx,
            Event::ok("device.enroll")
                .org(org)
                .detail(record.id.to_string()),
        )
        .await?;
    if !member {
        let change = membership_of(storage, &access.log, org, user).await?;
        backend.carry_out(Effect::Membership(change)).await?;
    }
    let summary = storage
        .member_summary(user)
        .await?
        .ok_or_else(ApiError::internal)?;
    Ok(Enrollment {
        fingerprint: record.fingerprint(),
        device: record,
        requested: now,
        user_name: summary.name,
        user_email: summary.email,
        user_machine: summary.machine,
    })
}

/// `GET /v1/orgs/{org}/enrollments`: every pending enrollment for admins
/// and approvers, the session user's own for anybody else.
///
/// # Errors
///
/// Fails as [`OrgAccess::load`] does.
pub async fn enrollments<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
) -> ApiResult<Enrollments> {
    let access = OrgAccess::load(backend, authed, org).await?;
    let all = pending_enrollments(backend, org).await?;
    let enrollments = if access.has_role(&[Role::Admin, Role::Approver]) {
        all
    } else {
        let user = authed.user()?;
        all.into_iter()
            .filter(|enrollment| enrollment.device.user == user)
            .collect()
    };
    Ok(Enrollments { enrollments })
}

/// `DELETE /v1/orgs/{org}/enrollments/{device}`: takes a pending enrollment
/// back.
///
/// The enrolling device withdraws its own. An active device of the same
/// user, or of an admin or approver, refuses it, which raises an alert:
/// somebody holding a person's sign-in tried to add a device.
///
/// # Errors
///
/// Fails with `not_found` for a device that waits for no approval and with
/// `forbidden` for anybody else.
pub async fn refuse_enrollment<B: Backend>(
    backend: &B,
    authed: &Authed,
    org: Id,
    device: Id,
) -> ApiResult<()> {
    let user = authed.user()?;
    // An approval of the same device lands either before the log is read, so
    // that nothing waits any more, or after the refusal.
    let _guard = backend.lock_appends(org).await;
    let access = OrgAccess::load(backend, authed, org).await?;
    let record = pending_enrollments(backend, org)
        .await?
        .into_iter()
        .map(|enrollment| enrollment.device)
        .find(|record| record.id == device && !access.log.state().devices.contains_key(&device))
        .ok_or_else(|| ApiError::not_found("no such enrollment"))?;
    let own = record.user == user;
    let action = if own && record.signing_key == authed.session.signing_key {
        "device.enrollment.withdraw"
    } else if (own && access.device.is_some()) || access.has_role(&[Role::Admin, Role::Approver]) {
        "device.enrollment.refuse"
    } else {
        return Err(ApiError::forbidden(
            "only the device's owner, an admin or an approver refuses it",
        ));
    };
    let storage = backend.storage();
    storage.delete_enrollment(org, device).await?;
    let change = membership_of(storage, &access.log, org, record.user).await?;
    if !change.present {
        storage.delete_join_request(org, record.user).await?;
    }
    backend
        .record(
            &authed.ctx,
            Event::ok(action).org(org).detail(device.to_string()),
        )
        .await?;
    if !change.member {
        backend.carry_out(Effect::Membership(change)).await?;
    }
    Ok(())
}

/// `GET /v1/orgs/{org}/users`: the members, the people enrolling or asking
/// to join, and the people SCIM provisioned, for active devices.
///
/// # Errors
///
/// Fails with `pending_device` for a session without an active device.
pub async fn users<B: Backend>(backend: &B, authed: &Authed, org: Id) -> ApiResult<Users> {
    let access = OrgAccess::load(backend, authed, org).await?;
    access.device()?;
    let storage = backend.storage();
    let mut ids: BTreeSet<Id> = access.log.state().members.keys().copied().collect();
    for enrollment in pending_enrollments(backend, org).await? {
        ids.insert(enrollment.device.user);
    }
    ids.extend(storage.join_requests(org).await?.into_keys());
    ids.extend(
        storage
            .scim_users(org, false)
            .await?
            .into_iter()
            .map(|scim| scim.user),
    );
    let mut users = Vec::new();
    for user in ids {
        if let Some(summary) = storage.member_summary(user).await? {
            users.push(summary);
        }
    }
    Ok(Users { users })
}
