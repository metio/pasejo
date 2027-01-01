// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What an admin reads before changing an organization, derived from its
//! verified log: members with their roles, devices and teams, and teams
//! with their members.
//!
//! The views carry identifiers only. Names and email addresses come from
//! the server's user list, which each client joins in on its own.

use pasejo_protocol::api::Enrollment;
use pasejo_protocol::log::{OrgState, Role, Workload};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_protocol::{Hash, Id};
use serde::{Deserialize, Serialize};

/// A member of the organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    pub user: Id,
    pub role: Role,
    /// The member's active devices.
    pub devices: Vec<Id>,
    /// The teams the member belongs to, in the order of [`teams`].
    pub teams: Vec<Id>,
    /// What the log records of the member as a machine.
    pub workload: Option<WorkloadView>,
}

/// The record of a machine user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadView {
    pub spiffe_id: Option<SpiffeId>,
    /// The digests of the devices an admin listed.
    pub devices: Vec<Hash>,
    /// The sequence number of the entry that set the current SPIFFE ID.
    pub bound_seq: Option<u64>,
}

impl From<&Workload> for WorkloadView {
    fn from(workload: &Workload) -> Self {
        Self {
            spiffe_id: workload.spiffe_id.clone(),
            devices: workload.devices.iter().copied().collect(),
            bound_seq: workload.bound_seq,
        }
    }
}

/// A team of the organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamView {
    pub team: Id,
    pub name: String,
    pub members: Vec<Id>,
}

/// Every member of the organization, admins first, then by role.
#[must_use]
pub fn members(state: &OrgState) -> Vec<MemberView> {
    let teams = teams(state);
    let mut members: Vec<MemberView> = state
        .members
        .iter()
        .map(|(user, role)| MemberView {
            user: *user,
            role: *role,
            devices: state.devices_of(*user).map(|device| device.id).collect(),
            teams: teams
                .iter()
                .filter(|team| team.members.contains(user))
                .map(|team| team.team)
                .collect(),
            workload: state.workloads.get(user).map(WorkloadView::from),
        })
        .collect();
    members.sort_by_key(|member| member.role);
    members
}

/// The pending devices of the person `device` belongs to, other than
/// `device` itself: what that person's active devices announce.
///
/// Empty while `device` is not active, since only an active device may
/// approve or refuse another one. Malformed records are left out: the log
/// would refuse them, and their labels could carry control characters to a
/// screen.
#[must_use]
pub fn own_pending(state: &OrgState, device: Id, enrollments: &[Enrollment]) -> Vec<Enrollment> {
    let Some(current) = state.active_device(device) else {
        return Vec::new();
    };
    enrollments
        .iter()
        .filter(|enrollment| {
            enrollment.device.user == current.user
                && enrollment.device.id != device
                && enrollment.device.validate().is_ok()
        })
        .cloned()
        .collect()
}

/// The SPIFFE trust domains the organization trusts, by name.
#[must_use]
pub fn trust_domains(state: &OrgState) -> Vec<TrustDomain> {
    state.trust_domains.iter().cloned().collect()
}

/// Every team of the organization, by name without regard to case.
#[must_use]
pub fn teams(state: &OrgState) -> Vec<TeamView> {
    let mut teams: Vec<TeamView> = state
        .teams
        .iter()
        .map(|(id, team)| TeamView {
            team: *id,
            name: team.name.clone(),
            members: team.members.iter().copied().collect(),
        })
        .collect();
    teams.sort_by_cached_key(|team| (team.name.to_lowercase(), team.team));
    teams
}
