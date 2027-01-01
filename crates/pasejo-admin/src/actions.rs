// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a client does about each pending action the server computes.

use pasejo_protocol::api::Action;
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::{Approval, OrgState, RoleChange, StoreRoleChange};
use pasejo_protocol::{Hash, Id};

use crate::operation::Operation;
use crate::workload;

/// What running an action means, given the organization's current state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Plan {
    /// Changes to make, in order. There are none when the organization
    /// already looks as the action asks.
    Changes(Vec<Operation>),
    /// A device to approve once a person compared its fingerprint, which
    /// the client computes from the record itself.
    Approve(Box<DeviceRecord>),
    /// An audit checkpoint to co-sign.
    Cosign { seq: u64 },
    /// Needs a device that opens the store's keys.
    NeedsKeys,
    /// Nothing this client does, with the reason.
    Skip(SkipReason),
}

/// Why an action is left alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkipReason {
    /// The device to approve belongs to a user who is not a member.
    NotMember,
    /// The log already holds the device to approve.
    Done,
    /// An admin revokes the device and its owner enrolls another one.
    ReplaceDevice { device: Id },
    /// The device to approve belongs to a recorded machine, and no admin
    /// listed its digest.
    UnlistedDevice { digest: Hash },
}

/// Plans `action` against `state`.
#[must_use]
pub fn plan(state: &OrgState, action: &Action) -> Plan {
    match action {
        Action::ApproveDevice { enrollment } => {
            let device = &enrollment.device;
            if !state.members.contains_key(&device.user) {
                Plan::Skip(SkipReason::NotMember)
            } else if state.devices.contains_key(&device.id) {
                Plan::Skip(SkipReason::Done)
            } else if let Some(digest) = workload::unlisted(state, device) {
                Plan::Skip(SkipReason::UnlistedDevice { digest })
            } else if state.settings.device_approval == Approval::Automatic {
                Plan::Changes(vec![Operation::ApproveDevice {
                    device: device.clone(),
                }])
            } else {
                Plan::Approve(Box::new(device.clone()))
            }
        }
        Action::JoinMember { user, .. } => set_role(*user, RoleChange::Member),
        Action::RemoveMember { user } => set_role(*user, RoleChange::None),
        Action::SyncTeam {
            team,
            name,
            exists,
            add,
            remove,
        } => {
            let create = (!exists).then(|| Operation::CreateSyncedTeam {
                team: *team,
                name: name.clone(),
            });
            let member = |user: &Id, member| Operation::SetTeamMember {
                team: *team,
                user: *user,
                member,
            };
            Plan::Changes(
                create
                    .into_iter()
                    .chain(add.iter().map(|user| member(user, true)))
                    .chain(remove.iter().map(|user| member(user, false)))
                    .collect(),
            )
        }
        Action::RevokeExpired { store, principal }
        | Action::RevokeGrant {
            store, principal, ..
        } => Plan::Changes(vec![Operation::GrantStore {
            store: *store,
            principal: *principal,
            role: StoreRoleChange::None,
            expires: None,
        }]),
        Action::RotateEpoch { .. } | Action::WrapKeys { .. } => Plan::NeedsKeys,
        Action::CosignCheckpoint { seq } => Plan::Cosign { seq: *seq },
        Action::ReplaceDevice { device, .. } => {
            Plan::Skip(SkipReason::ReplaceDevice { device: *device })
        }
    }
}

fn set_role(user: Id, role: RoleChange) -> Plan {
    Plan::Changes(vec![Operation::SetRole { user, role }])
}
