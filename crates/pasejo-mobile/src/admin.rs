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

use pasejo_admin::stores::{ClassicKey, store_of};
use pasejo_admin::workload::resolve;
use pasejo_admin::{ChangeWarning, Operation, Refusal, SettingsPatch, SettingsWarning};
use pasejo_client::Client;
use pasejo_client::actions::{Outcome, Skip};
use pasejo_client::admin::Changed;
use pasejo_client::epochs::LeftOut;
use pasejo_protocol::api::{Action, Enrollment, ErrorCode, ReplaceReason, UserSummary};
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::{ApprovalLink, DeviceRecord, digest_text, parse_digest};
use pasejo_protocol::log::{
    Approval, OrgState, PolicySetting, Principal, Role, RoleChange, StoreRole, StoreRoleChange,
};
use pasejo_protocol::policy::{Action as PolicyAction, Scope};
use pasejo_protocol::{Hash, Id, Rejection};
use pasejo_store::recipient::parse_recipient;

use crate::attestation::{AttestationReport, report_of};
use crate::device::{Device, parse_id};
use crate::error::{InvalidReason, MobileError};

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

/// What an admin should know before a change of trusted domains, of machine
/// records or of a member's role takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WorkloadNotice {
    /// The organization's log holds no entry about SPIFFE yet, and releases
    /// that know none refuse the whole log once it does: every device and
    /// the server need a current release first.
    OlderReleases,
    /// The change needs a second admin's signature, and fewer than two
    /// admins hold a device that can give one.
    NoSecondAdmin,
    /// Removing this member deletes their record as a machine, so they are
    /// an ordinary user when they return.
    DropsWorkload,
}

impl WorkloadNotice {
    /// The notice of `warning`, unless it is about settings or policies.
    const fn of(warning: ChangeWarning) -> Option<Self> {
        match warning {
            ChangeWarning::OlderReleases => Some(Self::OlderReleases),
            ChangeWarning::NoSecondAdmin => Some(Self::NoSecondAdmin),
            ChangeWarning::DropsWorkload => Some(Self::DropsWorkload),
            ChangeWarning::AutomaticApproval
            | ChangeWarning::OfflineReads
            | ChangeWarning::ClassicDevices { .. }
            | ChangeWarning::ShortDevices { .. } => None,
        }
    }
}

/// The record of a machine user: the log admits only the devices it lists.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct WorkloadView {
    /// The SPIFFE ID the machine signs in with; `None` once unbound.
    pub spiffe_id: Option<String>,
    /// The digests of the listed devices, 64 hex digits each.
    pub devices: Vec<String>,
    /// The sequence number of the entry that set the SPIFFE ID.
    pub bound_seq: Option<u64>,
}

impl From<pasejo_admin::view::WorkloadView> for WorkloadView {
    fn from(workload: pasejo_admin::view::WorkloadView) -> Self {
        Self {
            spiffe_id: workload.spiffe_id.map(|id| id.to_string()),
            devices: workload.devices.iter().map(digest_text).collect(),
            bound_seq: workload.bound_seq,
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
    /// What the log records of the member as a machine.
    pub workload: Option<WorkloadView>,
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
    /// The whole digest behind the fingerprint, 64 hex digits, as a
    /// machine's record lists it.
    pub digest: String,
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
    /// The short form of the fingerprint, which the new device shows too.
    pub approval_code: String,
    /// The whole digest behind the fingerprint, 64 hex digits, as a
    /// machine's record lists it.
    pub digest: String,
    /// Whether the owner is a member already; approving needs that.
    pub member: bool,
    pub requested: u64,
    pub attestation: Option<AttestationReport>,
    /// Whether the organization approves it without anyone comparing its
    /// keys.
    pub automatic: bool,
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

/// A store role to grant, or removing the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum StoreRoleChoice {
    Reader,
    Writer,
    Admin,
    Remove,
}

impl From<StoreRoleChoice> for StoreRoleChange {
    fn from(role: StoreRoleChoice) -> Self {
        match role {
            StoreRoleChoice::Reader => Self::Reader,
            StoreRoleChoice::Writer => Self::Writer,
            StoreRoleChoice::Admin => Self::Admin,
            StoreRoleChoice::Remove => Self::None,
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

impl GrantHolder {
    /// The principal this holder names, once its identifier parses.
    pub(crate) fn principal(&self) -> Result<Principal, MobileError> {
        Ok(match self {
            Self::User { user } => Principal::User(parse_id(user)?),
            Self::Team { team } => Principal::Team(parse_id(team)?),
        })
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
    /// Every pending device for admins and approvers, and the user's own for
    /// anyone else.
    pub pending: Vec<PendingDevice>,
    pub stores: Vec<StoreGrants>,
    /// The SPIFFE trust domains the organization trusts.
    pub trust_domains: Vec<String>,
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
    /// Approves a pending device, one of the person's own or any as an
    /// admin or approver. `fingerprint` is what the person compared: the
    /// device's fingerprint, its approval code, or the text of the QR code
    /// it shows.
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
    /// Sets or clears the recovery recipient, refusing text that is no
    /// public key.
    SetRecovery {
        recipient: Option<String>,
    },
    /// Grants a user or team a role on a store, or removes the grant with
    /// [`StoreRoleChoice::Remove`]. `expires` is in milliseconds since the
    /// epoch.
    GrantStore {
        store: String,
        holder: GrantHolder,
        role: StoreRoleChoice,
        expires: Option<u64>,
    },
    /// Deletes a store; no device opens it again.
    DeleteStore {
        store: String,
    },
    /// Trusts a SPIFFE trust domain, as the person typed it.
    TrustDomain {
        trust_domain: String,
    },
    /// Withdraws the trust in a domain, which unbinds every machine whose
    /// SPIFFE ID it names.
    DistrustDomain {
        trust_domain: String,
    },
    /// Records a user as a machine, or changes its record.
    BindWorkload {
        user: String,
        /// The SPIFFE ID the person typed; `None` keeps the one the record
        /// has, or none.
        spiffe_id: Option<String>,
        /// Devices to list: each the 64 digits of a digest, or the
        /// fingerprint, the approval code or the scanned QR code of a
        /// device of the user that is active or waits for approval.
        add: Vec<String>,
        /// Digests to take off the list, as [`WorkloadView::devices`]
        /// names them.
        remove: Vec<String>,
    },
    /// Takes the SPIFFE ID off a machine, which keeps its device list.
    UnbindWorkload {
        user: String,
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

/// Why the core refused a change before signing it.
///
/// The policy refuses
/// with [`MobileError::Policy`], and the log's own rules with
/// [`MobileError::Refused`], except for the ones about machines and their
/// domains, which are named here.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum AdminRefusal {
    /// This device could not open the store's keys it would create: its key
    /// is classic or a policy excludes it. Nothing was changed.
    RotatingDevice,
    /// The store's keys cannot be encrypted to the organization's recovery
    /// recipient. Nothing was changed.
    RecoveryRecipient,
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
    /// The fingerprint, approval code or link given is not the pending
    /// device's.
    FingerprintMismatch,
    /// The scanned text is not a new device's approval link.
    InvalidApprovalLink,
    /// No device with this identifier waits for approval.
    NotPending {
        device: String,
    },
    /// No proposal with this identifier waits for a co-signature.
    UnknownProposal {
        proposal: String,
    },
    /// A store needs a label.
    EmptyLabel,
    /// Classic keys are entitled to the store, so its classic wrappings
    /// cannot be purged: the labels of the classic devices, and whether
    /// the recovery recipient is one.
    ClassicKeys {
        devices: Vec<String>,
        recovery: bool,
    },
    /// The server still finds classic wrappings of the current epoch, or
    /// entries sealed under an older one; settling and purging again
    /// clears them.
    PurgePending,
    /// The text is no SPIFFE trust domain in its canonical spelling.
    InvalidTrustDomain {
        trust_domain: String,
    },
    /// The text is no SPIFFE ID in its canonical spelling.
    InvalidSpiffeId {
        spiffe_id: String,
    },
    /// The SPIFFE ID names a domain the organization does not trust.
    UntrustedDomain {
        trust_domain: String,
    },
    /// Another machine has the SPIFFE ID.
    SpiffeIdInUse,
    /// A recorded machine is a plain member and gets no other role, and a
    /// user with another role is not recorded as a machine.
    WorkloadRole,
    /// The device with this digest is not on the machine's list.
    UnlistedDevice {
        digest: String,
    },
    /// The machine's list holds the digest already.
    ListedDevice {
        digest: String,
    },
    /// The digest belongs to a revoked device of the machine.
    RevokedDevice {
        digest: String,
    },
    /// Another active device of the machine has the same keys.
    DuplicateDevice,
    /// The user is not recorded as a machine.
    NotWorkload {
        user: String,
    },
    /// The text names no device of the machine.
    UnknownFingerprint {
        fingerprint: String,
    },
}

impl AdminRefusal {
    /// The refusal of a log rule about machines and their domains.
    pub(crate) fn of_rejection(rejection: &Rejection) -> Option<Self> {
        Some(match rejection {
            Rejection::UntrustedDomain(domain) => Self::UntrustedDomain {
                trust_domain: domain.to_string(),
            },
            Rejection::SpiffeIdInUse => Self::SpiffeIdInUse,
            Rejection::WorkloadRole => Self::WorkloadRole,
            Rejection::UnlistedDevice(digest) => Self::UnlistedDevice {
                digest: digest_text(digest),
            },
            Rejection::DuplicateDevice => Self::DuplicateDevice,
            _ => return None,
        })
    }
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
            Refusal::ClassicKeys(keys) => {
                let mut devices = Vec::new();
                let mut recovery = false;
                for key in keys {
                    match key {
                        ClassicKey::Device { label, .. } => devices.push(label),
                        ClassicKey::Recovery => recovery = true,
                    }
                }
                Self::ClassicKeys { devices, recovery }
            }
            Refusal::InvalidTrustDomain(trust_domain) => Self::InvalidTrustDomain { trust_domain },
            Refusal::InvalidSpiffeId(spiffe_id) => Self::InvalidSpiffeId { spiffe_id },
            Refusal::UnlistedDevice(digest) => Self::UnlistedDevice {
                digest: digest_text(&digest),
            },
            Refusal::ListedDevice(digest) => Self::ListedDevice {
                digest: digest_text(&digest),
            },
            Refusal::RevokedDevice(digest) => Self::RevokedDevice {
                digest: digest_text(&digest),
            },
            Refusal::NotWorkload(user) => Self::NotWorkload {
                user: user.to_string(),
            },
            Refusal::UnknownFingerprint(fingerprint) => Self::UnknownFingerprint { fingerprint },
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
                fingerprint: enrollment.device.fingerprint(),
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

/// Why an action was left for a person.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ActionSkip {
    /// Approval is manual: a person compares the fingerprint first.
    CompareFingerprint { fingerprint: String },
    /// The device's user is not a member of the organization.
    NotMember,
    /// The device falls short of the attestation the organization
    /// requires.
    Attestation,
    /// The checkpoint names a log head this device never saw.
    UnseenLogHead,
    /// The device falls short of `key_protection`: an admin removes it
    /// and its owner enrolls one that meets the policy.
    ReplaceDevice { device: String },
    /// The device belongs to a recorded machine, and no admin listed its
    /// digest.
    UnlistedDevice { digest: String },
}

impl From<&Skip> for ActionSkip {
    fn from(skip: &Skip) -> Self {
        match skip {
            Skip::CompareFingerprint { fingerprint } => Self::CompareFingerprint {
                fingerprint: fingerprint.clone(),
            },
            Skip::NotMember => Self::NotMember,
            Skip::Attestation(_) => Self::Attestation,
            Skip::UnseenLogHead => Self::UnseenLogHead,
            Skip::ReplaceDevice { device } => Self::ReplaceDevice {
                device: device.to_string(),
            },
            Skip::UnlistedDevice { digest } => Self::UnlistedDevice {
                digest: digest_text(digest),
            },
        }
    }
}

/// Why an action failed.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ActionFailure {
    /// The server could not be reached.
    Network,
    /// The server refused this device the action.
    Forbidden,
    /// Another change came first; running the actions again picks it up.
    Conflict,
    /// The server or the log's rules refused the action.
    Refused,
    /// This device holds no keys of the store that open it, or not the
    /// current epoch's.
    Keys,
    /// The log entitles the device to no keys of the store.
    NotEntitled {
        device: String,
    },
    Plan {
        refusal: crate::error::PlanRefusal,
    },
    Policy {
        denial: crate::policy::PolicyDenial,
    },
    /// Something the server returned failed verification.
    Verification,
    Other,
}

impl ActionFailure {
    /// The failure of `error`, classified like the [`MobileError`] the
    /// same error becomes, and told apart further where an app words
    /// actions differently.
    #[must_use]
    pub fn of(error: pasejo_client::Error) -> Self {
        use pasejo_client::{Error, Unavailable};
        match error {
            error if error.is(ErrorCode::Forbidden) => Self::Forbidden,
            error if error.is(ErrorCode::Conflict) => Self::Conflict,
            Error::Unavailable(Unavailable::DeviceNotEntitled(device)) => Self::NotEntitled {
                device: device.to_string(),
            },
            Error::Unavailable(
                Unavailable::CurrentEpochKeys
                | Unavailable::NamesOnlyKeys
                | Unavailable::NoWrapping
                | Unavailable::EpochKeys(_)
                | Unavailable::StoreWithoutKeys
                | Unavailable::OnlyAgeDevices,
            )
            // No identity given opens the wrapping.
            | Error::Protocol(pasejo_protocol::Error::Decryption) => Self::Keys,
            error => match MobileError::from(error) {
                MobileError::Network { .. } => Self::Network,
                MobileError::Refused { .. } | MobileError::Admin { .. } => Self::Refused,
                MobileError::Plan { refusal } => Self::Plan { refusal },
                MobileError::Policy { denial } => Self::Policy { denial },
                MobileError::Verification { .. } | MobileError::Outdated => Self::Verification,
                MobileError::Key { .. } => Self::Keys,
                _ => Self::Other,
            },
        }
    }
}

/// Why a device was left out of a store's keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum UnwrappedReason {
    /// Its recipient belongs to an age plugin this device does not have.
    Plugin,
    /// Its recipient is classic while post-quantum ones are required.
    Classic,
    /// Nobody can encrypt to its recipient as it is recorded.
    Unusable,
}

/// A device, or the recovery recipient, that is entitled to a store's keys and
/// did not receive them.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LeftOutDevice {
    pub device: String,
    /// Whether this is the organization's recovery recipient, which an admin
    /// replaces, and no device of a person.
    pub recovery: bool,
    pub reason: UnwrappedReason,
}

impl From<&LeftOut> for LeftOutDevice {
    fn from(left_out: &LeftOut) -> Self {
        use pasejo_client::{Error, Unavailable};
        Self {
            device: left_out.device.to_string(),
            recovery: left_out.recovery,
            reason: match left_out.error {
                Error::Unavailable(Unavailable::AgePlugin(_)) => UnwrappedReason::Plugin,
                Error::Unavailable(Unavailable::ClassicWrapping) => UnwrappedReason::Classic,
                _ => UnwrappedReason::Unusable,
            },
        }
    }
}

/// How running a pending action ended. `reason` is an English diagnostic
/// for logs; apps word the codes.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum ActionResult {
    Done,
    /// Carried out for everybody but these devices. The action stays
    /// pending for them.
    Incomplete {
        left_out: Vec<LeftOutDevice>,
    },
    /// Left for a person.
    Skipped {
        skip: ActionSkip,
        reason: String,
    },
    Failed {
        failure: ActionFailure,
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
            Outcome::Incomplete(action, left_out) => Self {
                action: (&action).into(),
                result: ActionResult::Incomplete {
                    left_out: left_out.iter().map(LeftOutDevice::from).collect(),
                },
            },
            Outcome::Skipped(action, skip) => Self {
                action: (&action).into(),
                result: ActionResult::Skipped {
                    skip: (&skip).into(),
                    reason: skip.to_string(),
                },
            },
            Outcome::Failed(action, error) => {
                let reason = error.to_string();
                Self {
                    action: (&action).into(),
                    result: ActionResult::Failed {
                        failure: ActionFailure::of(error),
                        reason,
                    },
                }
            }
        }
    }
}

/// Whether `typed` confirms the keys of `record`, which asks to join `org`:
/// its fingerprint, its approval code, or the text of its QR code.
fn confirms(org: Id, record: &DeviceRecord, typed: &str) -> bool {
    typed.trim().parse::<ApprovalLink>().map_or_else(
        |_| record.confirmed_by(typed),
        |link| link.confirms(org, record),
    )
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
        digest: digest_text(&record.digest()),
        post_quantum: record.post_quantum(),
        paper: record.is_paper(),
        attestation: record
            .attestation
            .as_ref()
            .map(|attestation| report(attestation, now)),
    }
}

/// What a person compares and decides about one pending enrollment.
pub fn pending_device(state: &OrgState, enrollment: &Enrollment, now: u64) -> PendingDevice {
    let device = &enrollment.device;
    PendingDevice {
        device: device.id.to_string(),
        user: device.user.to_string(),
        email: enrollment.user_email.clone(),
        name: enrollment.user_name.clone(),
        label: device.label.clone(),
        fingerprint: device.fingerprint(),
        approval_code: device.approval_code(),
        digest: digest_text(&device.digest()),
        member: state.members.contains_key(&device.user),
        requested: enrollment.requested,
        attestation: device
            .attestation
            .as_ref()
            .map(|attestation| report(attestation, now)),
        automatic: state.settings.device_approval == Approval::Automatic,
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
                workload: member.workload.map(WorkloadView::from),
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
        .map(|enrollment| pending_device(state, enrollment, now))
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
        trust_domains: pasejo_admin::view::trust_domains(state)
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

/// The digest of the device `typed` names for the machine `user`: a digest,
/// fingerprint or approval code, or the text of the device's QR code.
fn device_digest(
    state: &OrgState,
    enrollments: &[Enrollment],
    user: Id,
    typed: &str,
) -> Result<Hash, MobileError> {
    let named = match typed.trim().parse::<ApprovalLink>() {
        Ok(link) if link.org == state.org => resolve(state, enrollments, user, &link.fingerprint),
        Ok(_) => Err(Refusal::UnknownFingerprint(typed.trim().to_owned())),
        Err(_) => resolve(state, enrollments, user, typed),
    };
    Ok(named.map_err(AdminRefusal::from)?)
}

/// The trimmed recovery recipient, which must be a public key age can name.
/// Plugin recipients are accepted, although this device cannot recover with
/// them.
fn recovery_recipient(recipient: &str) -> Result<String, MobileError> {
    let recipient = recipient.trim();
    parse_recipient(recipient)
        .map_err(|_| MobileError::invalid(InvalidReason::NotARecipientKey))?;
    Ok(recipient.to_owned())
}

/// The policy settings `entries` name, each key once.
fn policy_settings(
    entries: &[PolicyAssignment],
) -> Result<BTreeMap<String, PolicySetting>, MobileError> {
    let mut set = BTreeMap::new();
    for entry in entries {
        let value = serde_json::from_str(&entry.value_json).map_err(|_| AdminRefusal::NotJson {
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
    Ok(set)
}

/// The operation `change` names, once its identifiers and values parse.
/// An approval takes the record of the pending device from `enrollments`,
/// the ones of the organization `state` describes, and refuses what does not
/// confirm that record's keys. A machine's record finds the devices it
/// lists there and in `state`.
pub fn operation(
    state: &OrgState,
    change: &OrgChange,
    enrollments: &[Enrollment],
) -> Result<Operation, MobileError> {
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
            if !confirms(state.org, &enrollment.device, fingerprint) {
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
        OrgChange::SetPolicy { entries } => Operation::SetPolicy {
            set: policy_settings(entries)?,
        },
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
            recipient: recipient.as_deref().map(recovery_recipient).transpose()?,
        },
        OrgChange::GrantStore {
            store,
            holder,
            role,
            expires,
        } => Operation::GrantStore {
            store: parse_id(store)?,
            principal: holder.principal()?,
            role: (*role).into(),
            expires: *expires,
        },
        OrgChange::DeleteStore { store } => Operation::DeleteStore {
            store: parse_id(store)?,
        },
        OrgChange::TrustDomain { trust_domain } => Operation::TrustDomain {
            trust_domain: trust_domain.clone(),
        },
        OrgChange::DistrustDomain { trust_domain } => Operation::DistrustDomain {
            trust_domain: trust_domain.clone(),
        },
        OrgChange::BindWorkload {
            user,
            spiffe_id,
            add,
            remove,
        } => {
            let user = parse_id(user)?;
            Operation::BindWorkload {
                user,
                spiffe_id: spiffe_id.clone(),
                add: add
                    .iter()
                    .map(|typed| device_digest(state, enrollments, user, typed))
                    .collect::<Result<_, _>>()?,
                remove: remove
                    .iter()
                    .map(|digest| {
                        parse_digest(digest).ok_or_else(|| AdminRefusal::UnknownFingerprint {
                            fingerprint: digest.clone(),
                        })
                    })
                    .collect::<Result<_, _>>()?,
            }
        }
        OrgChange::UnbindWorkload { user } => Operation::UnbindWorkload {
            user: parse_id(user)?,
        },
    })
}

/// The pending enrollments `change` needs to name a device, or none.
fn enrollments_for(
    client: &Client,
    org: Id,
    change: &OrgChange,
) -> pasejo_client::Result<Vec<Enrollment>> {
    match change {
        OrgChange::ApproveDevice { .. } | OrgChange::BindWorkload { .. } => client.enrollments(org),
        _ => Ok(Vec::new()),
    }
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
    /// verified log. Admins and approvers see every pending device, anyone
    /// else their own.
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

    /// What the person should know before the app applies `change`, of
    /// trusted domains, machine records or a member's role. Other changes
    /// have no such notices.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`], and with `Admin` when the change
    /// names no device of the machine.
    pub fn workload_notices(&self, change: OrgChange) -> Result<Vec<WorkloadNotice>, MobileError> {
        self.administer(|client, log, policy, _| {
            let state = log.state();
            let enrollments = enrollments_for(client, state.org, &change)?;
            Ok(operation(state, &change, &enrollments).map(|operation| {
                pasejo_admin::change_warnings(state, policy, &operation)
                    .into_iter()
                    .filter_map(WorkloadNotice::of)
                    .collect()
            }))
        })?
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
        let outcome = self.administer(|client, log, policy, facts| {
            let state = log.state();
            let enrollments = enrollments_for(client, state.org, &change)?;
            match operation(state, &change, &enrollments) {
                Ok(operation) => client
                    .change(log, policy, facts, &operation)
                    .map(|changed| Ok(changed.into())),
                Err(refused) => Ok(Err(refused)),
            }
        })??;
        if outcome == ChangeOutcome::Recorded {
            self.forget_deleted(&change)?;
        }
        Ok(outcome)
    }

    /// The changes the server computed and waits for an admin's client to
    /// make.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`]. Anyone but an admin sees the
    /// approvals of their own devices and what their own device can do.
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
                .run_actions_where(log, &[], &server_key, policy, &facts, |action| {
                    store_of(action).is_none()
                })?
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
    const ORG: Id = Id([7; 16]);

    fn operation(change: &OrgChange, enrollments: &[Enrollment]) -> Result<Operation, MobileError> {
        super::operation(Org::new().log.state(), change, enrollments)
    }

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
            let envelope =
                genesis(ORG, "Acme", admin.clone(), Settings::default(), TIME, &key).unwrap();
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
            user_machine: false,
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
    fn an_approval_needs_the_pending_devices_fingerprint_code_or_link() {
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
        let link = ApprovalLink::for_record(ORG, &pending).to_string();
        for typed in [pending.approval_code(), link.clone(), format!("{link}\n")] {
            assert!(approve(&typed).is_ok(), "{typed}");
        }
        let stranger = record(Id::random(), &CompositeKey::generate());
        for typed in [
            stranger.approval_code(),
            ApprovalLink::for_record(ORG, &stranger).to_string(),
            ApprovalLink::for_record(Id::random(), &pending).to_string(),
        ] {
            assert_eq!(
                approve(&typed),
                Err(AdminRefusal::FingerprintMismatch.into()),
                "{typed}"
            );
        }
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
    fn a_recovery_recipient_must_be_a_public_key() {
        let set = |recipient: Option<&str>| {
            operation(
                &OrgChange::SetRecovery {
                    recipient: recipient.map(str::to_owned),
                },
                &[],
            )
        };
        let recipient = age::pq::Identity::generate().to_public().to_string();
        assert_eq!(
            set(Some(&format!(" {recipient}\n"))),
            Ok(Operation::SetRecovery {
                recipient: Some(recipient)
            })
        );
        assert_eq!(set(None), Ok(Operation::SetRecovery { recipient: None }));
        for text in ["not-a-recipient", ""] {
            assert_eq!(
                set(Some(text)),
                Err(MobileError::invalid(InvalidReason::NotARecipientKey)),
                "{text}"
            );
        }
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
    #[test]
    fn store_grants_and_deletions_become_their_operations() {
        let (store, user, team) = (Id::random(), Id::random(), Id::random());
        assert_eq!(
            operation(
                &OrgChange::GrantStore {
                    store: store.to_string(),
                    holder: GrantHolder::User {
                        user: user.to_string()
                    },
                    role: StoreRoleChoice::Writer,
                    expires: Some(TIME),
                },
                &[]
            ),
            Ok(Operation::GrantStore {
                store,
                principal: Principal::User(user),
                role: StoreRoleChange::Writer,
                expires: Some(TIME),
            })
        );
        assert_eq!(
            operation(
                &OrgChange::GrantStore {
                    store: store.to_string(),
                    holder: GrantHolder::Team {
                        team: team.to_string()
                    },
                    role: StoreRoleChoice::Remove,
                    expires: None,
                },
                &[]
            ),
            Ok(Operation::GrantStore {
                store,
                principal: Principal::Team(team),
                role: StoreRoleChange::None,
                expires: None,
            })
        );
        assert_eq!(
            operation(
                &OrgChange::DeleteStore {
                    store: store.to_string()
                },
                &[]
            ),
            Ok(Operation::DeleteStore { store })
        );
    }

    #[test]
    fn classic_keys_name_devices_and_the_recovery_recipient() {
        let device = Id::random();
        assert_eq!(
            AdminRefusal::from(Refusal::ClassicKeys(vec![
                ClassicKey::Device {
                    device,
                    label: "old phone".into()
                },
                ClassicKey::Recovery,
            ])),
            AdminRefusal::ClassicKeys {
                devices: vec!["old phone".into()],
                recovery: true
            }
        );
    }

    #[test]
    fn left_out_devices_cross_with_a_reason_code() {
        use pasejo_client::Unavailable;
        let store = Id::random();
        let reasons = [
            (
                Unavailable::AgePlugin("x".into()),
                false,
                UnwrappedReason::Plugin,
            ),
            (Unavailable::ClassicWrapping, true, UnwrappedReason::Classic),
            (
                Unavailable::UnsupportedRecipient("x".into()),
                false,
                UnwrappedReason::Unusable,
            ),
        ];
        for (missing, recovery, reason) in reasons {
            let device = Id::random();
            let left_out = vec![LeftOut {
                device,
                recovery,
                error: missing.into(),
            }];
            let action = Action::RotateEpoch { store, epoch: 1 };
            assert_eq!(
                ActionOutcome::from(Outcome::Incomplete(action, left_out)).result,
                ActionResult::Incomplete {
                    left_out: vec![LeftOutDevice {
                        device: device.to_string(),
                        recovery,
                        reason,
                    }]
                }
            );
        }
    }

    #[test]
    fn skips_cross_as_codes_with_the_english_reason_beside_them() {
        let device = Id::random();
        let action = Action::ReplaceDevice {
            device,
            user: Id::random(),
            reason: ReplaceReason::default(),
        };
        let outcome = ActionOutcome::from(Outcome::Skipped(action, Skip::ReplaceDevice { device }));
        let ActionResult::Skipped { skip, reason } = outcome.result else {
            panic!("not skipped");
        };
        assert_eq!(
            skip,
            ActionSkip::ReplaceDevice {
                device: device.to_string()
            }
        );
        assert!(reason.contains(&device.to_string()), "{reason}");
        assert_eq!(
            ActionSkip::from(&Skip::CompareFingerprint {
                fingerprint: "ab-cd".into()
            }),
            ActionSkip::CompareFingerprint {
                fingerprint: "ab-cd".into()
            }
        );
    }

    /// An organization trusting `example.org`, where bob is a machine with
    /// its one device listed.
    fn with_machine() -> Org {
        let mut org = Org::new();
        let (user, digest) = (org.bob.user, org.bob.digest());
        org.append(Body::SpiffeTrust(pasejo_protocol::log::SpiffeTrust {
            trust_domain: "example.org".parse().unwrap(),
            trusted: true,
        }));
        org.append(Body::MemberWorkload(pasejo_protocol::log::MemberWorkload {
            user,
            spiffe_id: Some("spiffe://example.org/ci".parse().unwrap()),
            devices: vec![digest],
        }));
        org
    }

    #[test]
    fn the_view_lists_domains_machines_and_digests() {
        let org = with_machine();
        let waiting = record(org.bob.user, &CompositeKey::generate());
        let view = view(org.log.state(), &[], &[enrollment(waiting.clone())], TIME);
        assert_eq!(view.trust_domains, ["example.org"]);
        assert_eq!(view.members[0].workload, None);
        let digest = digest_text(&org.bob.digest());
        assert_eq!(
            view.members[1].workload,
            Some(WorkloadView {
                spiffe_id: Some("spiffe://example.org/ci".into()),
                devices: vec![digest.clone()],
                bound_seq: Some(org.log.state().next_seq - 1),
            })
        );
        assert!(view.devices.iter().any(|device| device.digest == digest));
        assert_eq!(view.pending[0].digest, digest_text(&waiting.digest()));
    }

    #[test]
    fn a_machine_record_takes_devices_in_every_form_a_person_has() {
        let org = with_machine();
        let user = org.bob.user;
        let waiting = record(user, &CompositeKey::generate());
        let enrollments = [enrollment(waiting.clone())];
        let bind = |add: &str, remove: &str| {
            super::operation(
                org.log.state(),
                &OrgChange::BindWorkload {
                    user: user.to_string(),
                    spiffe_id: None,
                    add: vec![add.to_owned()],
                    remove: vec![remove.to_owned()],
                },
                &enrollments,
            )
        };
        let digest = digest_text(&org.bob.digest());
        for typed in [
            digest_text(&waiting.digest()),
            waiting.fingerprint(),
            waiting.approval_code(),
            format!("{}\n", ApprovalLink::for_record(ORG, &waiting)),
        ] {
            assert_eq!(
                bind(&typed, &digest),
                Ok(Operation::BindWorkload {
                    user,
                    spiffe_id: None,
                    add: vec![waiting.digest()],
                    remove: vec![org.bob.digest()],
                }),
                "{typed}"
            );
        }
        let foreign = ApprovalLink::for_record(Id::random(), &waiting).to_string();
        for typed in [org.admin.fingerprint(), foreign] {
            assert_eq!(
                bind(&typed, &digest),
                Err(AdminRefusal::UnknownFingerprint { fingerprint: typed }.into())
            );
        }
        assert_eq!(
            bind(&digest_text(&waiting.digest()), "nope"),
            Err(AdminRefusal::UnknownFingerprint {
                fingerprint: "nope".into()
            }
            .into())
        );
    }

    #[test]
    fn the_other_machine_changes_become_their_operations() {
        let user = Id::random();
        let domain = "example.org".to_owned();
        for (change, expected) in [
            (
                OrgChange::TrustDomain {
                    trust_domain: domain.clone(),
                },
                Operation::TrustDomain {
                    trust_domain: domain.clone(),
                },
            ),
            (
                OrgChange::DistrustDomain {
                    trust_domain: domain.clone(),
                },
                Operation::DistrustDomain {
                    trust_domain: domain.clone(),
                },
            ),
            (
                OrgChange::UnbindWorkload {
                    user: user.to_string(),
                },
                Operation::UnbindWorkload { user },
            ),
        ] {
            assert_eq!(operation(&change, &[]), Ok(expected));
        }
    }

    #[test]
    fn refusals_about_machines_keep_their_subject() {
        let (digest, user) = (Hash::of(b"device"), Id::random());
        let text = digest_text(&digest);
        for (error, refusal) in [
            (
                pasejo_client::Error::Refused(Rejection::UntrustedDomain(
                    "example.org".parse().unwrap(),
                )),
                AdminRefusal::UntrustedDomain {
                    trust_domain: "example.org".into(),
                },
            ),
            (
                pasejo_client::Error::Refused(Rejection::SpiffeIdInUse),
                AdminRefusal::SpiffeIdInUse,
            ),
            (
                pasejo_client::Error::Refused(Rejection::WorkloadRole),
                AdminRefusal::WorkloadRole,
            ),
            (
                pasejo_client::Error::Refused(Rejection::UnlistedDevice(digest)),
                AdminRefusal::UnlistedDevice {
                    digest: text.clone(),
                },
            ),
            (
                pasejo_client::Error::Refused(Rejection::DuplicateDevice),
                AdminRefusal::DuplicateDevice,
            ),
            (
                pasejo_client::Error::Declined(Refusal::UnlistedDevice(digest)),
                AdminRefusal::UnlistedDevice {
                    digest: text.clone(),
                },
            ),
            (
                pasejo_client::Error::Declined(Refusal::ListedDevice(digest)),
                AdminRefusal::ListedDevice {
                    digest: text.clone(),
                },
            ),
            (
                pasejo_client::Error::Declined(Refusal::RevokedDevice(digest)),
                AdminRefusal::RevokedDevice {
                    digest: text.clone(),
                },
            ),
            (
                pasejo_client::Error::Declined(Refusal::NotWorkload(user)),
                AdminRefusal::NotWorkload {
                    user: user.to_string(),
                },
            ),
            (
                pasejo_client::Error::Declined(Refusal::InvalidTrustDomain("A".into())),
                AdminRefusal::InvalidTrustDomain {
                    trust_domain: "A".into(),
                },
            ),
            (
                pasejo_client::Error::Declined(Refusal::InvalidSpiffeId("A".into())),
                AdminRefusal::InvalidSpiffeId {
                    spiffe_id: "A".into(),
                },
            ),
        ] {
            assert_eq!(MobileError::from(error), MobileError::Admin { refusal });
        }
        assert!(matches!(
            MobileError::from(pasejo_client::Error::Refused(Rejection::LastStoreAdmin)),
            MobileError::Refused { .. }
        ));
        assert_eq!(
            ActionSkip::from(&Skip::UnlistedDevice { digest }),
            ActionSkip::UnlistedDevice { digest: text }
        );
    }

    fn api(code: ErrorCode, status: u16) -> pasejo_client::Error {
        pasejo_client::Error::Api {
            status,
            code: Some(code),
            message: String::new(),
            current_version: None,
            policy: None,
        }
    }

    #[test]
    fn failures_cross_as_codes() {
        use pasejo_client::Unavailable;
        let device = Id::random();
        for (error, failure) in [
            (
                pasejo_client::Error::Transport("down".into()),
                ActionFailure::Network,
            ),
            (api(ErrorCode::Forbidden, 403), ActionFailure::Forbidden),
            (api(ErrorCode::Conflict, 409), ActionFailure::Conflict),
            (
                api(ErrorCode::PlanLimit, 402),
                ActionFailure::Plan {
                    refusal: crate::error::PlanRefusal::Limit,
                },
            ),
            (
                pasejo_client::Error::Unavailable(Unavailable::NoWrapping),
                ActionFailure::Keys,
            ),
            (
                pasejo_client::Error::Unavailable(Unavailable::CurrentEpochKeys),
                ActionFailure::Keys,
            ),
            (
                pasejo_client::Error::Protocol(pasejo_protocol::Error::Decryption),
                ActionFailure::Keys,
            ),
            (
                pasejo_client::Error::Unavailable(Unavailable::DeviceNotEntitled(device)),
                ActionFailure::NotEntitled {
                    device: device.to_string(),
                },
            ),
            (
                pasejo_client::Error::Refused(pasejo_protocol::Rejection::LastStoreAdmin),
                ActionFailure::Refused,
            ),
            (
                pasejo_client::Error::Verification("bad".into()),
                ActionFailure::Verification,
            ),
        ] {
            assert_eq!(ActionFailure::of(error), failure);
        }
    }
}
