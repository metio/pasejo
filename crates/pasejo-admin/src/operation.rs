// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The changes an admin makes, as plain data.

use std::collections::BTreeMap;

use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::{
    Approval, PolicySetting, Principal, RoleChange, Settings, StoreRoleChange,
};
use pasejo_protocol::{Hash, Id, Millis};
use serde::{Deserialize, Serialize};

/// A management change of an organization. Identifiers of new things are
/// chosen by the caller, so drafting stays deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub enum Operation {
    /// Approves an enrolled device, whose record the server listed.
    ApproveDevice { device: DeviceRecord },
    /// Adds a paper device of the author's own user, an admin.
    AddPaperDevice { device: DeviceRecord },
    /// Revokes an active device.
    RevokeDevice { device: Id },
    /// Changes a user's organization role; [`RoleChange::None`] removes
    /// the user.
    SetRole { user: Id, role: RoleChange },
    /// Changes the settings the patch names and keeps the others.
    ChangeSettings { settings: SettingsPatch },
    /// Sets policy keys.
    SetPolicy {
        set: BTreeMap<String, PolicySetting>,
    },
    /// Removes policy keys.
    UnsetPolicy { keys: Vec<String> },
    /// Creates a team under a fresh identifier and a name no other team has.
    CreateTeam { team: Id, name: String },
    /// Creates the team of an identity provider's group under the group's
    /// identifier. The provider tells groups apart by identifier, so the
    /// name may be one another team has.
    CreateSyncedTeam { team: Id, name: String },
    /// Adds a user to a team, or removes them.
    SetTeamMember { team: Id, user: Id, member: bool },
    /// Deletes a team, and every store grant it held.
    DeleteTeam { team: Id },
    /// Grants a user or team a store role, or removes the grant with
    /// [`StoreRoleChange::None`].
    GrantStore {
        store: Id,
        principal: Principal,
        role: StoreRoleChange,
        expires: Option<Millis>,
    },
    /// Sets or clears the organization's recovery recipient.
    SetRecovery { recipient: Option<String> },
    /// Creates a store under a fresh identifier, with the author as its
    /// admin. Its first epoch and index follow outside the log.
    CreateStore { store: Id },
    /// Deletes a store. Its objects stay on the server until it purges
    /// them, but no device opens the store again.
    DeleteStore { store: Id },
    /// Trusts a SPIFFE trust domain, typed by a person.
    TrustDomain { trust_domain: String },
    /// Withdraws the trust in a domain, which unbinds every machine whose
    /// SPIFFE ID it names.
    DistrustDomain { trust_domain: String },
    /// Records `user` as a machine, or changes its record. `spiffe_id` is
    /// typed by a person; `None` keeps the ID the record has, or none.
    /// `add` and `remove` change the device list the log holds when the
    /// operation is drafted, so a draft repeated on a newer log brings back
    /// no device somebody revoked in between.
    BindWorkload {
        user: Id,
        spiffe_id: Option<String>,
        add: Vec<Hash>,
        remove: Vec<Hash>,
    },
    /// Takes the SPIFFE ID off a recorded machine, which keeps its device
    /// list.
    UnbindWorkload { user: Id },
}

impl Operation {
    /// The kind of the log entry the operation becomes, as it appears on
    /// the wire.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ApproveDevice { .. } | Self::AddPaperDevice { .. } => "device.add",
            Self::RevokeDevice { .. } => "device.revoke",
            Self::SetRole { .. } => "member.role",
            Self::ChangeSettings { .. } => "org.settings",
            Self::SetPolicy { .. } | Self::UnsetPolicy { .. } => "org.policy",
            Self::CreateTeam { .. } | Self::CreateSyncedTeam { .. } => "team.create",
            Self::SetTeamMember { .. } => "team.member",
            Self::DeleteTeam { .. } => "team.delete",
            Self::GrantStore { .. } => "store.grant",
            Self::SetRecovery { .. } => "recovery.set",
            Self::CreateStore { .. } => "store.create",
            Self::DeleteStore { .. } => "store.delete",
            Self::TrustDomain { .. } | Self::DistrustDomain { .. } => "spiffe.trust",
            Self::BindWorkload { .. } | Self::UnbindWorkload { .. } => "member.workload",
        }
    }
}

/// The settings a change names; the rest keep their current values.
// Each field mirrors a flag of `Settings`.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SettingsPatch {
    pub device_approval: Option<Approval>,
    pub two_admin: Option<bool>,
    pub auto_join: Option<bool>,
    pub offline_reads: Option<bool>,
    pub pq_wrappings: Option<bool>,
}

impl SettingsPatch {
    /// `current` with the patch's values in place.
    #[must_use]
    pub fn apply(&self, current: Settings) -> Settings {
        Settings {
            device_approval: self.device_approval.unwrap_or(current.device_approval),
            two_admin: self.two_admin.unwrap_or(current.two_admin),
            auto_join: self.auto_join.unwrap_or(current.auto_join),
            offline_reads: self.offline_reads.unwrap_or(current.offline_reads),
            pq_wrappings: self.pq_wrappings.unwrap_or(current.pq_wrappings),
        }
    }
}
