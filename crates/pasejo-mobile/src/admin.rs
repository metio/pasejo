// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Administering the organization from the apps: what an admin reads
//! (members, devices, pending devices, teams, stores and grants, settings,
//! proposals) and the changes an admin makes, drafted and checked by
//! `pasejo-admin` and signed with the device key through [`DeviceSigner`].
//!
//! Everything crosses the boundary as plain records and enums with
//! identifiers as strings, so the Kotlin and Swift bindings carry no
//! platform types.
//!
//! [`DeviceSigner`]: crate::DeviceSigner

use std::collections::BTreeMap;

use pasejo_admin::{Operation, Refusal, SettingsPatch, SettingsWarning};
use pasejo_client::actions::Outcome;
use pasejo_client::admin::Changed;
use pasejo_protocol::Id;
use pasejo_protocol::api::{Action, Enrollment, ReplaceReason, UserSummary};
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::{
    Approval, OrgState, PolicySetting, Principal, Role, RoleChange, StoreRole,
};
use pasejo_protocol::policy::{Action as PolicyAction, Scope};

use crate::attestation::{AttestationReport, report_of};
use crate::device::{Device, parse_id};
use crate::error::MobileError;

/// An organization role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum OrgRole {
    Admin,
    Approver,
    Auditor,
    Member,
}

impl From<Role> for OrgRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Admin => Self::Admin,
            Role::Approver => Self::Approver,
            Role::Auditor => Self::Auditor,
            Role::Member => Self::Member,
        }
    }
}

/// The role a change gives a user; `Remove` takes them out of the
/// organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum RoleChoice {
    Admin,
    Approver,
    Auditor,
    Member,
    Remove,
}

impl From<RoleChoice> for RoleChange {
    fn from(role: RoleChoice) -> Self {
        match role {
            RoleChoice::Admin => Self::Admin,
            RoleChoice::Approver => Self::Approver,
            RoleChoice::Auditor => Self::Auditor,
            RoleChoice::Member => Self::Member,
            RoleChoice::Remove => Self::None,
        }
    }
}

/// How new devices of members are approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DeviceApproval {
    /// An admin or approver compares each device's fingerprint.
    Manual,
    /// Devices of members are approved without anyone comparing their
    /// fingerprint.
    Automatic,
}

impl From<Approval> for DeviceApproval {
    fn from(approval: Approval) -> Self {
        match approval {
            Approval::Manual => Self::Manual,
            Approval::Automatic => Self::Automatic,
        }
    }
}

impl From<DeviceApproval> for Approval {
    fn from(approval: DeviceApproval) -> Self {
        match approval {
            DeviceApproval::Manual => Self::Manual,
            DeviceApproval::Automatic => Self::Automatic,
        }
    }
}

/// The organization's settings.
// Each field mirrors a flag of the log's settings.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct OrgSettings {
    pub device_approval: DeviceApproval,
    pub two_admin: bool,
    pub auto_join: bool,
    pub offline_reads: bool,
    pub pq_wrappings: bool,
}

/// The settings a change names; the others keep their values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, uniffi::Record)]
pub struct SettingsChange {
    #[uniffi(default = None)]
    pub device_approval: Option<DeviceApproval>,
    #[uniffi(default = None)]
    pub two_admin: Option<bool>,
    #[uniffi(default = None)]
    pub auto_join: Option<bool>,
    #[uniffi(default = None)]
    pub offline_reads: Option<bool>,
    #[uniffi(default = None)]
    pub pq_wrappings: Option<bool>,
}

impl From<SettingsChange> for SettingsPatch {
    fn from(change: SettingsChange) -> Self {
        Self {
            device_approval: change.device_approval.map(Approval::from),
            two_admin: change.two_admin,
            auto_join: change.auto_join,
            offline_reads: change.offline_reads,
            pq_wrappings: change.pq_wrappings,
        }
    }
}

/// What an admin should know before a settings change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SettingsNotice {
    /// New devices of members will be approved without anyone comparing
    /// their fingerprint.
    AutomaticApproval,
    /// Devices may keep an offline copy of values, whose reads reach the
    /// audit log only after they reconnect.
    OfflineReads,
    /// This many active devices hold classic keys and lose their store
    /// keys once only post-quantum wrappings are allowed.
    ClassicDevices { count: u64 },
}

impl From<SettingsWarning> for SettingsNotice {
    fn from(warning: SettingsWarning) -> Self {
        match warning {
            SettingsWarning::AutomaticApproval => Self::AutomaticApproval,
            SettingsWarning::OfflineReads => Self::OfflineReads,
            SettingsWarning::ClassicDevices { count } => Self::ClassicDevices {
                count: count as u64,
            },
        }
    }
}

/// A member, with the name and email address the server lists.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct MemberView {
    pub user: String,
    pub role: OrgRole,
    /// Empty for a machine user, and for a member the server did not list.
    pub email: String,
    pub name: String,
    pub machine: bool,
    /// The member's active devices.
    pub devices: Vec<String>,
    /// The teams the member belongs to, by name.
    pub teams: Vec<String>,
}

/// A team and its members.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TeamView {
    pub team: String,
    pub name: String,
    pub members: Vec<String>,
}

/// An active device of the organization.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DeviceView {
    pub device: String,
    pub user: String,
    pub label: String,
    pub fingerprint: String,
    pub post_quantum: bool,
    pub paper: bool,
    /// What the device's attestation proves, when it carries one.
    pub attestation: Option<AttestationReport>,
}

/// A device waiting for approval.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingDevice {
    pub device: String,
    pub user: String,
    pub email: String,
    pub name: String,
    pub label: String,
    /// The fingerprint its owner sees, which an admin compares before
    /// approving.
    pub fingerprint: String,
    /// Whether the owner is a member already; approving needs that.
    pub member: bool,
    pub requested: u64,
    pub attestation: Option<AttestationReport>,
}

/// A store role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum StoreRoleKind {
    Reader,
    Writer,
    Admin,
}

impl From<StoreRole> for StoreRoleKind {
    fn from(role: StoreRole) -> Self {
        match role {
            StoreRole::Reader => Self::Reader,
            StoreRole::Writer => Self::Writer,
            StoreRole::Admin => Self::Admin,
        }
    }
}

/// Who holds a store grant.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GrantHolder {
    User { user: String },
    Team { team: String },
}

impl From<Principal> for GrantHolder {
    fn from(principal: Principal) -> Self {
        match principal {
            Principal::User(user) => Self::User {
                user: user.to_string(),
            },
            Principal::Team(team) => Self::Team {
                team: team.to_string(),
            },
        }
    }
}

/// A store grant.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct GrantView {
    pub holder: GrantHolder,
    pub role: StoreRoleKind,
    /// The end of the grant in milliseconds since the epoch, if it ends.
    pub expires: Option<u64>,
}

/// A store as the log describes it. Labels are encrypted and come from
/// [`crate::Device::unlock`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoreGrants {
    pub store: String,
    /// The current key epoch; `None` before the store's first keys.
    pub epoch: Option<u64>,
    pub grants: Vec<GrantView>,
}

/// What an admin reads about the organization.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OrgAdminView {
    pub org: String,
    pub name: String,
    pub settings: OrgSettings,
    pub recovery: Option<String>,
    /// Admins first, then by role.
    pub members: Vec<MemberView>,
    pub teams: Vec<TeamView>,
    pub devices: Vec<DeviceView>,
    /// Empty unless this device's user may approve devices.
    pub pending: Vec<PendingDevice>,
    pub stores: Vec<StoreGrants>,
}

/// A change waiting for a second admin's signature.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ProposalView {
    pub proposal: String,
    /// The entry kind, such as `org.settings` or `member.role`.
    pub kind: String,
    pub author: String,
    pub author_label: String,
    pub created: u64,
}

/// A policy key to set, with its value as JSON.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PolicyAssignment {
    pub key: String,
    pub value_json: String,
    /// A policy the server enforces, which this release need not know.
    pub server: bool,
}

/// A change of the organization.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum OrgChange {
    /// Approves a pending device after the admin compared its fingerprint.
    ApproveDevice {
        device: String,
        fingerprint: String,
    },
    RevokeDevice {
        device: String,
    },
    SetRole {
        user: String,
        role: RoleChoice,
    },
    ChangeSettings {
        change: SettingsChange,
    },
    SetPolicy {
        entries: Vec<PolicyAssignment>,
    },
    UnsetPolicy {
        keys: Vec<String>,
    },
    /// Creates a team under a fresh identifier.
    CreateTeam {
        name: String,
    },
    SetTeamMember {
        team: String,
        user: String,
        member: bool,
    },
    /// Deletes a team and every store grant it held.
    DeleteTeam {
        team: String,
    },
    /// Sets or clears the recovery recipient.
    SetRecovery {
        recipient: Option<String>,
    },
}

/// What became of a change.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ChangeOutcome {
    /// The organization's log holds it.
    Recorded,
    /// It waits for a second admin's signature.
    Proposed { proposal: String },
}

/// Why the core refused a change before signing it. The policy refuses
/// with [`MobileError::Policy`], and the log's own rules with
/// [`MobileError::Refused`].
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AdminRefusal {
    /// The change leaves everything as it is.
    Unchanged,
    UnknownDevice {
        device: String,
    },
    UnknownTeam {
        team: String,
    },
    UnknownStore {
        store: String,
    },
    /// The device to approve belongs to a user who is not a member yet.
    NotMember {
        user: String,
    },
    /// The device to approve falls short of the attestation the
    /// organization requires.
    Attestation {
        reason: String,
    },
    NotAdmin,
    NotPaper,
    TeamExists {
        name: String,
    },
    InvalidPolicyKey {
        key: String,
    },
    UnknownPolicyKey {
        key: String,
    },
    InvalidPolicyValue {
        key: String,
    },
    RepeatedPolicyKey {
        key: String,
    },
    /// A policy value that is not JSON.
    NotJson {
        key: String,
    },
    BadSignature,
    /// The fingerprint the admin typed differs from the pending device's.
    FingerprintMismatch,
    /// No device with this identifier waits for approval.
    NotPending {
        device: String,
    },
    /// No proposal with this identifier waits for a co-signature.
    UnknownProposal {
        proposal: String,
    },
}

impl From<AdminRefusal> for MobileError {
    fn from(refusal: AdminRefusal) -> Self {
        Self::Admin { refusal }
    }
}

impl From<Refusal> for AdminRefusal {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Unchanged => Self::Unchanged,
            Refusal::UnknownDevice(device) => Self::UnknownDevice {
                device: device.to_string(),
            },
            Refusal::UnknownTeam(team) => Self::UnknownTeam {
                team: team.to_string(),
            },
            Refusal::UnknownStore(store) => Self::UnknownStore {
                store: store.to_string(),
            },
            Refusal::NotMember(user) => Self::NotMember {
                user: user.to_string(),
            },
            Refusal::Attestation(shortfall) => Self::Attestation {
                reason: shortfall.to_string(),
            },
            Refusal::NotAdmin => Self::NotAdmin,
            Refusal::NotPaper => Self::NotPaper,
            Refusal::TeamExists(name) => Self::TeamExists { name },
            Refusal::InvalidPolicyKey(key) => Self::InvalidPolicyKey { key },
            Refusal::UnknownPolicyKey(key) => Self::UnknownPolicyKey { key },
            Refusal::InvalidPolicyValue(key) => Self::InvalidPolicyValue { key },
            Refusal::RepeatedPolicyKey(key) => Self::RepeatedPolicyKey { key },
            // The client turns these two into their own errors before they
            // reach the app; mapped for completeness.
            Refusal::Policy(_) | Refusal::Log(_) | Refusal::BadSignature => Self::BadSignature,
        }
    }
}

/// A change the server computed from the log and its directory, waiting
/// for an admin's client to make it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum PendingAction {
    /// An enrolled device to approve; under manual approval a person
    /// compares the fingerprint through [`OrgChange::ApproveDevice`].
    ApproveDevice {
        device: String,
        user: String,
        fingerprint: String,
    },
    /// A user the directory added, to make a member.
    JoinMember {
        user: String,
        name: String,
        email: String,
    },
    /// A user the directory removed, to take out of the organization.
    RemoveMember { user: String },
    /// A team to bring in line with the directory.
    SyncTeam {
        team: String,
        name: String,
        exists: bool,
        add: Vec<String>,
        remove: Vec<String>,
    },
    /// A store whose next epoch is due, after a removal.
    RotateEpoch { store: String, epoch: u64 },
    /// Devices entitled to a store that hold no wrapping of its keys yet.
    WrapKeys {
        store: String,
        epoch: u64,
        devices: Vec<String>,
    },
    /// A store grant that expired.
    RevokeExpired { store: String, holder: GrantHolder },
    /// A store grant an access review decided to revoke.
    RevokeGrant {
        store: String,
        holder: GrantHolder,
        review: String,
    },
    /// An audit checkpoint to co-sign.
    CosignCheckpoint { seq: u64 },
    /// A device to replace: an admin revokes it and its owner enrolls one
    /// that meets the policy.
    ReplaceDevice {
        device: String,
        user: String,
        /// Whether the device's age, rather than its key protection, falls
        /// short of the policy.
        attestation_age: bool,
    },
}

impl From<&Action> for PendingAction {
    fn from(action: &Action) -> Self {
        let ids = |ids: &[Id]| ids.iter().map(Id::to_string).collect();
        match action {
            Action::ApproveDevice { enrollment } => Self::ApproveDevice {
                device: enrollment.device.id.to_string(),
                user: enrollment.device.user.to_string(),
                fingerprint: enrollment.fingerprint.clone(),
            },
            Action::JoinMember { user, name, email } => Self::JoinMember {
                user: user.to_string(),
                name: name.clone(),
                email: email.clone(),
            },
            Action::RemoveMember { user } => Self::RemoveMember {
                user: user.to_string(),
            },
            Action::SyncTeam {
                team,
                name,
                exists,
                add,
                remove,
            } => Self::SyncTeam {
                team: team.to_string(),
                name: name.clone(),
                exists: *exists,
                add: ids(add),
                remove: ids(remove),
            },
            Action::RotateEpoch { store, epoch } => Self::RotateEpoch {
                store: store.to_string(),
                epoch: *epoch,
            },
            Action::WrapKeys {
                store,
                epoch,
                devices,
            } => Self::WrapKeys {
                store: store.to_string(),
                epoch: *epoch,
                devices: ids(devices),
            },
            Action::RevokeExpired { store, principal } => Self::RevokeExpired {
                store: store.to_string(),
                holder: (*principal).into(),
            },
            Action::RevokeGrant {
                store,
                principal,
                review,
            } => Self::RevokeGrant {
                store: store.to_string(),
                holder: (*principal).into(),
                review: review.to_string(),
            },
            Action::CosignCheckpoint { seq } => Self::CosignCheckpoint { seq: *seq },
            Action::ReplaceDevice {
                device,
                user,
                reason,
            } => Self::ReplaceDevice {
                device: device.to_string(),
                user: user.to_string(),
                attestation_age: *reason == ReplaceReason::AttestationAge,
            },
        }
    }
}

/// How running a pending action ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ActionResult {
    Done,
    /// Left for a person, with the client's reason.
    Skipped {
        reason: String,
    },
    Failed {
        reason: String,
    },
}

/// A pending action this device ran, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ActionOutcome {
    pub action: PendingAction,
    pub result: ActionResult,
}

impl From<Outcome> for ActionOutcome {
    fn from(outcome: Outcome) -> Self {
        match outcome {
            Outcome::Done(action) => Self {
                action: (&action).into(),
                result: ActionResult::Done,
            },
            Outcome::Skipped(action, reason) => Self {
                action: (&action).into(),
                result: ActionResult::Skipped { reason },
            },
            Outcome::Failed(action, error) => Self {
                action: (&action).into(),
                result: ActionResult::Failed {
                    reason: error.to_string(),
                },
            },
        }
    }
}

/// Whether this device runs `action` from [`Device::run_org_actions`]:
/// every action that needs no store keys.
const fn organization_action(action: &Action) -> bool {
    !matches!(action, Action::RotateEpoch { .. } | Action::WrapKeys { .. })
}

/// The fingerprint without separators or case, as a person types it.
fn normalized(fingerprint: &str) -> String {
    fingerprint
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase()
}

fn report(attestation: &DeviceAttestation, now: u64) -> AttestationReport {
    report_of(attestation, now / 1000)
}

fn device_view(record: &DeviceRecord, now: u64) -> DeviceView {
    DeviceView {
        device: record.id.to_string(),
        user: record.user.to_string(),
        label: record.label.clone(),
        fingerprint: record.fingerprint(),
        post_quantum: record.post_quantum(),
        paper: record.is_paper(),
        attestation: record
            .attestation
            .as_ref()
            .map(|attestation| report(attestation, now)),
    }
}

/// The admin view of `state`, joined with the server's user list and its
/// pending enrollments, at `now` in milliseconds.
pub fn view(
    state: &OrgState,
    users: &[UserSummary],
    enrollments: &[Enrollment],
    now: u64,
) -> OrgAdminView {
    let user = |id: Id| users.iter().find(|user| user.id == id);
    let team_names: BTreeMap<Id, &str> = state
        .teams
        .iter()
        .map(|(id, team)| (*id, team.name.as_str()))
        .collect();
    let members = pasejo_admin::view::members(state)
        .into_iter()
        .map(|member| {
            let summary = user(member.user);
            MemberView {
                user: member.user.to_string(),
                role: member.role.into(),
                email: summary.map_or_else(String::new, |user| user.email.clone()),
                name: summary.map_or_else(String::new, |user| user.name.clone()),
                machine: summary.is_some_and(|user| user.machine),
                devices: member.devices.iter().map(Id::to_string).collect(),
                teams: member
                    .teams
                    .iter()
                    .filter_map(|team| team_names.get(team).map(|name| (*name).to_owned()))
                    .collect(),
            }
        })
        .collect();
    let teams = pasejo_admin::view::teams(state)
        .into_iter()
        .map(|team| TeamView {
            team: team.team.to_string(),
            name: team.name,
            members: team.members.iter().map(Id::to_string).collect(),
        })
        .collect();
    let devices = state
        .devices
        .values()
        .filter(|device| device.active)
        .map(|device| device_view(&device.record, now))
        .collect();
    let pending = enrollments
        .iter()
        .map(|enrollment| PendingDevice {
            device: enrollment.device.id.to_string(),
            user: enrollment.device.user.to_string(),
            email: enrollment.user_email.clone(),
            name: enrollment.user_name.clone(),
            label: enrollment.device.label.clone(),
            fingerprint: enrollment.fingerprint.clone(),
            member: state.members.contains_key(&enrollment.device.user),
            requested: enrollment.requested,
            attestation: enrollment
                .device
                .attestation
                .as_ref()
                .map(|attestation| report(attestation, now)),
        })
        .collect();
    let stores = state
        .stores
        .iter()
        .filter(|(_, store)| !store.deleted)
        .map(|(id, store)| StoreGrants {
            store: id.to_string(),
            epoch: store.current_epoch(),
            grants: store
                .grants
                .iter()
                .map(|(principal, grant)| GrantView {
                    holder: (*principal).into(),
                    role: grant.role.into(),
                    expires: grant.expires,
                })
                .collect(),
        })
        .collect();
    let settings = state.settings;
    OrgAdminView {
        org: state.org.to_string(),
        name: state.name.clone(),
        settings: OrgSettings {
            device_approval: settings.device_approval.into(),
            two_admin: settings.two_admin,
            auto_join: settings.auto_join,
            offline_reads: settings.offline_reads,
            pq_wrappings: settings.pq_wrappings,
        },
        recovery: state.recovery.clone(),
        members,
        teams,
        devices,
        pending,
        stores,
    }
}

/// The operation `change` names, once its identifiers and values parse.
/// An approval takes the record of the pending device from `enrollments`
/// and refuses a fingerprint that differs from the one its owner sees.
pub fn operation(change: &OrgChange, enrollments: &[Enrollment]) -> Result<Operation, MobileError> {
    Ok(match change {
        OrgChange::ApproveDevice {
            device,
            fingerprint,
        } => {
            let id = parse_id(device)?;
            let enrollment = enrollments
                .iter()
                .find(|enrollment| enrollment.device.id == id)
                .ok_or_else(|| AdminRefusal::NotPending {
                    device: device.clone(),
                })?;
            if normalized(fingerprint).is_empty()
                || normalized(fingerprint) != normalized(&enrollment.fingerprint)
            {
                return Err(AdminRefusal::FingerprintMismatch.into());
            }
            Operation::ApproveDevice {
                device: enrollment.device.clone(),
            }
        }
        OrgChange::RevokeDevice { device } => Operation::RevokeDevice {
            device: parse_id(device)?,
        },
        OrgChange::SetRole { user, role } => Operation::SetRole {
            user: parse_id(user)?,
            role: (*role).into(),
        },
        OrgChange::ChangeSettings { change } => Operation::ChangeSettings {
            settings: (*change).into(),
        },
        OrgChange::SetPolicy { entries } => {
            let mut set = BTreeMap::new();
            for entry in entries {
                let value =
                    serde_json::from_str(&entry.value_json).map_err(|_| AdminRefusal::NotJson {
                        key: entry.key.clone(),
                    })?;
                let setting = PolicySetting {
                    scope: if entry.server {
                        Scope::Server
                    } else {
                        Scope::Client
                    },
                    value,
                };
                if set.insert(entry.key.clone(), setting).is_some() {
                    return Err(AdminRefusal::RepeatedPolicyKey {
                        key: entry.key.clone(),
                    }
                    .into());
                }
            }
            Operation::SetPolicy { set }
        }
        OrgChange::UnsetPolicy { keys } => Operation::UnsetPolicy { keys: keys.clone() },
        OrgChange::CreateTeam { name } => Operation::CreateTeam {
            team: Id::random(),
            name: name.trim().to_owned(),
        },
        OrgChange::SetTeamMember { team, user, member } => Operation::SetTeamMember {
            team: parse_id(team)?,
            user: parse_id(user)?,
            member: *member,
        },
        OrgChange::DeleteTeam { team } => Operation::DeleteTeam {
            team: parse_id(team)?,
        },
        OrgChange::SetRecovery { recipient } => Operation::SetRecovery {
            recipient: recipient
                .as_ref()
                .map(|recipient| recipient.trim().to_owned()),
        },
    })
}

impl From<Changed> for ChangeOutcome {
    fn from(changed: Changed) -> Self {
        match changed {
            Changed::Recorded(_) => Self::Recorded,
            Changed::Proposed(proposal) => Self::Proposed {
                proposal: proposal.id.to_string(),
            },
        }
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// What an admin reads about the organization, from the freshly
    /// verified log. Pending devices are listed for admins and approvers
    /// only; for anyone else the list is empty.
    ///
    /// # Errors
    ///
    /// Fails before joining, when the server refuses, and when the log
    /// does not verify.
    pub fn admin_view(&self) -> Result<OrgAdminView, MobileError> {
        self.administer(|client, log, _, _| {
            let org = log.state().org;
            let users = client.users(org)?;
            let enrollments = client.enrollments(org).unwrap_or_default();
            Ok(view(log.state(), &users, &enrollments, client.now()))
        })
    }

    /// What `change` would loosen, for the app to show before it applies
    /// the change.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn settings_notices(
        &self,
        change: SettingsChange,
    ) -> Result<Vec<SettingsNotice>, MobileError> {
        self.administer(|_, log, _, _| {
            let state = log.state();
            let settings = SettingsPatch::from(change).apply(state.settings);
            Ok(pasejo_admin::settings_warnings(state, &settings)
                .into_iter()
                .map(SettingsNotice::from)
                .collect())
        })
    }

    /// Makes `change` as this device: checks it against the verified log,
    /// the policy in force and the log's rules, signs it with the device
    /// key and appends it, or proposes it when it needs a second admin.
    ///
    /// # Errors
    ///
    /// `Admin` when a check of the core refuses, `Policy` when the policy
    /// in force forbids changing the organization, `Refused` when the
    /// log's rules or the server do, and like every call otherwise.
    pub fn administer_org(&self, change: OrgChange) -> Result<ChangeOutcome, MobileError> {
        let enrollments = if matches!(change, OrgChange::ApproveDevice { .. }) {
            self.administer(|client, log, _, _| client.enrollments(log.state().org))?
        } else {
            Vec::new()
        };
        let operation = operation(&change, &enrollments)?;
        self.administer(|client, log, policy, facts| {
            client
                .change(log, policy, facts, &operation)
                .map(ChangeOutcome::from)
        })
    }

    /// The changes the server computed and waits for an admin's client to
    /// make.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`]; the server lists actions for
    /// admins only.
    pub fn pending_actions(&self) -> Result<Vec<PendingAction>, MobileError> {
        self.administer(|client, log, _, _| {
            Ok(client
                .actions(log.state().org)?
                .iter()
                .map(PendingAction::from)
                .collect())
        })
    }

    /// Runs the pending actions that need no store keys: directory members
    /// and teams, expired and reviewed grants, audit checkpoints to
    /// co-sign under the pinned checkpoint key, and device approvals while
    /// approval is automatic. Store keys are settled per store, and a
    /// device to replace is left for a person.
    ///
    /// # Errors
    ///
    /// `Policy` when the policy in force forbids changing the
    /// organization, and like [`Device::admin_view`]; a failing action is
    /// reported in its outcome and the rest still run.
    pub fn run_org_actions(&self) -> Result<Vec<ActionOutcome>, MobileError> {
        let server_key = self.checkpoint_key()?;
        self.administer(|client, log, policy, facts| {
            policy
                .decide(PolicyAction::Administer, &facts)
                .map_err(|denial| pasejo_client::Error::Declined(Refusal::Policy(denial)))?;
            Ok(client
                .run_actions_where(log, &[], &server_key, organization_action)?
                .into_iter()
                .map(ActionOutcome::from)
                .collect())
        })
    }

    /// The changes waiting for a second admin's signature.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn proposals(&self) -> Result<Vec<ProposalView>, MobileError> {
        self.administer(|client, log, _, _| {
            let state = log.state();
            Ok(client
                .proposals(state.org)?
                .into_iter()
                .map(|(proposal, entry)| ProposalView {
                    proposal: proposal.id.to_string(),
                    kind: entry.body.kind().to_owned(),
                    author: entry.author.to_string(),
                    author_label: state
                        .devices
                        .get(&entry.author)
                        .map_or_else(String::new, |device| device.record.label.clone()),
                    created: proposal.created,
                })
                .collect())
        })
    }

    /// Co-signs the proposal `proposal` as a second admin, which appends
    /// it.
    ///
    /// # Errors
    ///
    /// `Admin` with `UnknownProposal` when no such proposal waits, and
    /// `Refused` when the log's rules refuse the co-signed entry.
    pub fn cosign(&self, proposal: String) -> Result<(), MobileError> {
        let id = parse_id(&proposal)?;
        let found = self.administer(|client, log, _, _| {
            Ok(client
                .proposals(log.state().org)?
                .into_iter()
                .find(|(candidate, _)| candidate.id == id)
                .map(|(candidate, _)| candidate))
        })?;
        let found = found.ok_or(AdminRefusal::UnknownProposal { proposal })?;
        self.administer(|client, log, _, _| client.cosign_proposal(log, &found).map(|_| ()))
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::device::DeviceKind;
    use pasejo_protocol::envelope::Signer;
    use pasejo_protocol::log::{
        Body, OrgLog, Settings, StoreRoleChange, genesis, next_entry, seal_entry,
    };

    use super::*;

    const TIME: u64 = 1_800_000_000_000;

    fn record(user: Id, key: &CompositeKey) -> DeviceRecord {
        DeviceRecord {
            id: Id::random(),
            user,
            kind: DeviceKind::Age,
            recipient: age::pq::Identity::generate().to_public().to_string(),
            signing_key: key.public_key(),
            label: "phone".into(),
            protection: None,
            attestation: None,
        }
    }

    /// An organization founded by `admin`, with a member `bob`, a team
    /// holding bob, and a store bob reads.
    struct Org {
        log: OrgLog,
        key: CompositeKey,
        admin: DeviceRecord,
        bob: DeviceRecord,
        team: Id,
        store: Id,
    }

    impl Org {
        fn new() -> Self {
            let key = CompositeKey::generate();
            let admin = record(Id::random(), &key);
            let envelope = genesis(
                Id::random(),
                "Acme",
                admin.clone(),
                Settings::default(),
                TIME,
                &key,
            )
            .unwrap();
            let bob = record(Id::random(), &CompositeKey::generate());
            let mut org = Self {
                log: OrgLog::genesis(envelope).unwrap(),
                key,
                admin,
                bob,
                team: Id::random(),
                store: Id::random(),
            };
            let (bob, team, store) = (org.bob.clone(), org.team, org.store);
            org.append(Body::MemberRole {
                user: bob.user,
                role: RoleChange::Member,
            });
            org.append(Body::DeviceAdd {
                device: bob.clone(),
            });
            org.append(Body::TeamCreate {
                team,
                name: "ops".into(),
            });
            org.append(Body::TeamMember {
                team,
                user: bob.user,
                member: true,
            });
            org.append(Body::StoreCreate { store });
            org.append(Body::StoreGrant {
                store,
                principal: Principal::User(bob.user),
                role: StoreRoleChange::Reader,
                expires: Some(TIME + 1000),
            });
            org
        }

        fn append(&mut self, body: Body) {
            let entry = next_entry(&self.log, self.admin.id, TIME, body);
            self.log
                .append(seal_entry(&entry, &self.key).unwrap())
                .unwrap();
        }
    }

    fn enrollment(device: DeviceRecord) -> Enrollment {
        Enrollment {
            fingerprint: device.fingerprint(),
            device,
            requested: TIME,
            user_name: "Carol".into(),
            user_email: "carol@example.com".into(),
        }
    }

    #[test]
    fn the_view_joins_names_teams_devices_and_grants() {
        let org = Org::new();
        let users = vec![UserSummary {
            id: org.bob.user,
            name: "Bob".into(),
            email: "bob@example.com".into(),
            machine: false,
            active: true,
        }];
        let pending = record(Id::random(), &CompositeKey::generate());
        let view = view(
            org.log.state(),
            &users,
            &[enrollment(pending.clone())],
            TIME,
        );
        assert_eq!(view.name, "Acme");
        assert_eq!(view.settings.device_approval, DeviceApproval::Manual);
        assert_eq!(view.members[0].role, OrgRole::Admin);
        assert_eq!(view.members[0].email, "");
        let bob = &view.members[1];
        assert_eq!(
            (bob.email.as_str(), bob.role, bob.teams.clone()),
            ("bob@example.com", OrgRole::Member, vec!["ops".to_owned()])
        );
        assert_eq!(bob.devices, vec![org.bob.id.to_string()]);
        assert_eq!(view.teams[0].members, vec![org.bob.user.to_string()]);
        assert_eq!(view.devices.len(), 2);
        assert!(view.devices.iter().all(|device| device.post_quantum));
        assert_eq!(view.pending[0].device, pending.id.to_string());
        assert!(!view.pending[0].member);
        let grants = &view.stores[0].grants;
        assert!(grants.contains(&GrantView {
            holder: GrantHolder::User {
                user: org.bob.user.to_string()
            },
            role: StoreRoleKind::Reader,
            expires: Some(TIME + 1000),
        }));
    }

    #[test]
    fn an_approval_needs_the_pending_devices_fingerprint() {
        let pending = record(Id::random(), &CompositeKey::generate());
        let enrollments = [enrollment(pending.clone())];
        let approve = |fingerprint: &str| {
            operation(
                &OrgChange::ApproveDevice {
                    device: pending.id.to_string(),
                    fingerprint: fingerprint.to_owned(),
                },
                &enrollments,
            )
        };
        let spaced = pending
            .fingerprint()
            .to_ascii_uppercase()
            .chars()
            .flat_map(|c| [c, ' '])
            .collect::<String>();
        assert_eq!(
            approve(&spaced).unwrap(),
            Operation::ApproveDevice {
                device: pending.clone()
            }
        );
        assert_eq!(approve("00"), Err(AdminRefusal::FingerprintMismatch.into()));
        assert_eq!(approve(""), Err(AdminRefusal::FingerprintMismatch.into()));
        let other = Id::random().to_string();
        assert_eq!(
            operation(
                &OrgChange::ApproveDevice {
                    device: other.clone(),
                    fingerprint: pending.fingerprint(),
                },
                &enrollments,
            ),
            Err(AdminRefusal::NotPending { device: other }.into())
        );
    }

    #[test]
    fn policy_values_must_be_json_and_keys_named_once() {
        let assignment = |value: &str| PolicyAssignment {
            key: "export_allowed".into(),
            value_json: value.into(),
            server: false,
        };
        let Operation::SetPolicy { set } = operation(
            &OrgChange::SetPolicy {
                entries: vec![assignment("false")],
            },
            &[],
        )
        .unwrap() else {
            panic!("not a policy change")
        };
        assert_eq!(set["export_allowed"].scope, Scope::Client);
        assert_eq!(
            operation(
                &OrgChange::SetPolicy {
                    entries: vec![assignment("nope")]
                },
                &[]
            ),
            Err(AdminRefusal::NotJson {
                key: "export_allowed".into()
            }
            .into())
        );
        assert_eq!(
            operation(
                &OrgChange::SetPolicy {
                    entries: vec![assignment("true"), assignment("false")]
                },
                &[]
            ),
            Err(AdminRefusal::RepeatedPolicyKey {
                key: "export_allowed".into()
            }
            .into())
        );
    }

    #[test]
    fn identifiers_must_parse() {
        assert_eq!(
            operation(
                &OrgChange::DeleteTeam {
                    team: "nope".into()
                },
                &[]
            ),
            Err(MobileError::invalid(
                crate::error::InvalidReason::NotAnIdentifier
            ))
        );
    }

    #[test]
    fn refusals_of_the_admin_layer_keep_their_subject() {
        let team = Id::random();
        assert_eq!(
            AdminRefusal::from(Refusal::UnknownTeam(team)),
            AdminRefusal::UnknownTeam {
                team: team.to_string()
            }
        );
        let error = MobileError::from(pasejo_client::Error::Declined(Refusal::Unchanged));
        assert_eq!(
            error,
            MobileError::Admin {
                refusal: AdminRefusal::Unchanged
            }
        );
    }
}
