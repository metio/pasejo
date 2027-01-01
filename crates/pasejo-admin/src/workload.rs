// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Trusted SPIFFE domains and the records of machine users: the entries
//! their operations become, and the digest a typed fingerprint stands for.

use std::collections::BTreeSet;

use pasejo_protocol::api::Enrollment;
use pasejo_protocol::device::{DeviceRecord, parse_digest};
use pasejo_protocol::log::{Body, MemberWorkload, OrgState, SpiffeTrust};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_protocol::{Hash, Id};

use crate::change::Refusal;

/// The digest `typed` stands for, as an admin names a device of the machine
/// `user`.
///
/// The 64 digits of a digest stand for themselves. A fingerprint or an
/// approval code is too short to list, so it is compared with the active
/// devices of `user` and the ones waiting in `enrollments`.
///
/// # Errors
///
/// Refuses text that is no digest and confirms none of those devices.
pub fn resolve(
    state: &OrgState,
    enrollments: &[Enrollment],
    user: Id,
    typed: &str,
) -> Result<Hash, Refusal> {
    if let Some(digest) = parse_digest(typed) {
        return Ok(digest);
    }
    let waiting = enrollments
        .iter()
        .map(|enrollment| &enrollment.device)
        .filter(|device| device.user == user);
    state
        .devices_of(user)
        .chain(waiting)
        .find(|device| device.confirmed_by(typed))
        .map(DeviceRecord::digest)
        .ok_or_else(|| Refusal::UnknownFingerprint(typed.trim().to_owned()))
}

/// The digest of `device` when its user is a recorded machine whose list
/// lacks it.
pub(crate) fn unlisted(state: &OrgState, device: &DeviceRecord) -> Option<Hash> {
    let workload = state.workloads.get(&device.user)?;
    let digest = device.digest();
    (!workload.devices.contains(&digest)).then_some(digest)
}

/// The entry trusting the domain `typed` names, or withdrawing the trust.
pub(crate) fn trust(state: &OrgState, typed: &str, trusted: bool) -> Result<Body, Refusal> {
    let typed = typed.trim();
    let trust_domain: TrustDomain = typed
        .parse()
        .map_err(|_| Refusal::InvalidTrustDomain(typed.to_owned()))?;
    if state.trust_domains.contains(&trust_domain) == trusted {
        return Err(Refusal::Unchanged);
    }
    Ok(Body::SpiffeTrust(SpiffeTrust {
        trust_domain,
        trusted,
    }))
}

/// The entry recording `user` with the typed ID, or the one the record has,
/// and the recorded devices without `remove` and with `add`.
pub(crate) fn bind(
    state: &OrgState,
    user: Id,
    typed: Option<&str>,
    add: &[Hash],
    remove: &[Hash],
) -> Result<Body, Refusal> {
    let current = state.workloads.get(&user);
    let spiffe_id = match typed.map(str::trim) {
        Some(typed) => Some(
            typed
                .parse::<SpiffeId>()
                .map_err(|_| Refusal::InvalidSpiffeId(typed.to_owned()))?,
        ),
        None => current.and_then(|workload| workload.spiffe_id.clone()),
    };
    let mut devices = current.map_or_else(BTreeSet::new, |workload| workload.devices.clone());
    for digest in remove {
        if !devices.remove(digest) {
            return Err(Refusal::UnlistedDevice(*digest));
        }
    }
    for digest in add {
        if revoked(state, user, *digest) {
            return Err(Refusal::RevokedDevice(*digest));
        }
        if !devices.insert(*digest) {
            return Err(Refusal::ListedDevice(*digest));
        }
    }
    if current
        .is_some_and(|workload| workload.spiffe_id == spiffe_id && workload.devices == devices)
    {
        return Err(Refusal::Unchanged);
    }
    Ok(Body::MemberWorkload(MemberWorkload {
        user,
        spiffe_id,
        devices: devices.into_iter().collect(),
    }))
}

/// Whether `digest` belongs to a revoked device of `user` and to no active
/// one.
fn revoked(state: &OrgState, user: Id, digest: Hash) -> bool {
    let mut found = false;
    for device in state.devices.values() {
        if device.record.user == user && device.record.digest() == digest {
            if device.active {
                return false;
            }
            found = true;
        }
    }
    found
}

/// The entry taking the SPIFFE ID off the record of `user`.
pub(crate) fn unbind(state: &OrgState, user: Id) -> Result<Body, Refusal> {
    let workload = state
        .workloads
        .get(&user)
        .ok_or(Refusal::NotWorkload(user))?;
    if workload.spiffe_id.is_none() {
        return Err(Refusal::Unchanged);
    }
    Ok(Body::MemberWorkload(MemberWorkload {
        user,
        spiffe_id: None,
        devices: workload.devices.iter().copied().collect(),
    }))
}
