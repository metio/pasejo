// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The checks each operation runs before the log's own rules, and the
//! entry body it becomes.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::attestation::requirement::{self, Requirement};
use pasejo_protocol::device::{DeviceKind, DeviceRecord, check_age_recipient, post_quantum};
use pasejo_protocol::log::{
    Approval, Body, OrgState, PolicySetting, Rejection, Role, RoleChange, Settings,
};
use pasejo_protocol::policy::{self, KEYS, Known, Policy, Scope, valid_key};
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use crate::change::Refusal;
use crate::operation::Operation;
use crate::workload;

/// Checks one key an `org.policy` entry sets. A server policy is checked
/// for its key's shape only, since the server, not this release, reads
/// its value.
///
/// # Errors
///
/// Refuses a malformed key, a client policy this release does not know,
/// and a value the client policy does not accept.
pub fn check_policy_setting(key: &str, setting: &PolicySetting) -> Result<(), Refusal> {
    if !valid_key(key) {
        return Err(Refusal::InvalidPolicyKey(key.to_owned()));
    }
    if setting.scope == Scope::Client && policy::parse(key, Scope::Client, &setting.value).is_none()
    {
        if KEYS.contains(&key) {
            return Err(Refusal::InvalidPolicyValue(key.to_owned()));
        }
        return Err(Refusal::UnknownPolicyKey(key.to_owned()));
    }
    Ok(())
}

/// Checks one key an `org.policy` entry unsets.
///
/// # Errors
///
/// Refuses a malformed key.
pub fn check_unset_key(key: &str) -> Result<(), Refusal> {
    if valid_key(key) {
        Ok(())
    } else {
        Err(Refusal::InvalidPolicyKey(key.to_owned()))
    }
}

/// What an admin should know before a settings change takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "warning", rename_all = "snake_case")]
pub enum SettingsWarning {
    /// New devices of members will be approved without anyone comparing
    /// their fingerprint.
    AutomaticApproval,
    /// Devices may keep an offline copy of values, whose reads reach the
    /// audit log only after they reconnect.
    OfflineReads,
    /// This many active devices hold classic keys and lose their
    /// entitlements once only post-quantum wrappings are allowed.
    ClassicDevices { count: usize },
}

/// The warnings for moving from the settings of `state` to `settings`, in
/// the order a client shows them.
#[must_use]
pub fn settings_warnings(state: &OrgState, settings: &Settings) -> Vec<SettingsWarning> {
    let current = state.settings;
    let mut warnings = Vec::new();
    if settings.device_approval == Approval::Automatic
        && current.device_approval != Approval::Automatic
    {
        warnings.push(SettingsWarning::AutomaticApproval);
    }
    if settings.offline_reads && !current.offline_reads {
        warnings.push(SettingsWarning::OfflineReads);
    }
    if settings.pq_wrappings && !current.pq_wrappings {
        let count = state
            .devices
            .values()
            .filter(|device| device.active && !device.record.post_quantum())
            .count();
        if count > 0 {
            warnings.push(SettingsWarning::ClassicDevices { count });
        }
    }
    warnings
}

/// What an admin should know before a change is signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "warning", rename_all = "snake_case")]
pub enum ChangeWarning {
    /// See [`SettingsWarning::AutomaticApproval`].
    AutomaticApproval,
    /// See [`SettingsWarning::OfflineReads`].
    OfflineReads,
    /// See [`SettingsWarning::ClassicDevices`].
    ClassicDevices { count: usize },
    /// This many active devices fall short of the `key_protection` the
    /// change sets, so they get no keys of new epochs.
    ShortDevices { count: usize },
    /// The change needs a second admin's signature, and fewer than two
    /// admins hold a device that can give one.
    NoSecondAdmin,
    /// The log holds no entry about SPIFFE yet, and releases that know none
    /// refuse the whole log once it does.
    OlderReleases,
    /// The change removes a recorded machine, and its record with it: the
    /// user is an ordinary one when they return.
    DropsWorkload,
}

impl From<SettingsWarning> for ChangeWarning {
    fn from(warning: SettingsWarning) -> Self {
        match warning {
            SettingsWarning::AutomaticApproval => Self::AutomaticApproval,
            SettingsWarning::OfflineReads => Self::OfflineReads,
            SettingsWarning::ClassicDevices { count } => Self::ClassicDevices { count },
        }
    }
}

/// The warnings for making `operation` in an organization held to
/// `policy`, its own merged with the operator's, in the order a client
/// shows them.
///
/// Changes of settings, policies, trusted domains and machine
/// records have some, and so has the removal of a recorded machine.
#[must_use]
pub fn change_warnings(
    state: &OrgState,
    policy: &Policy,
    operation: &Operation,
) -> Vec<ChangeWarning> {
    let mut warnings = Vec::new();
    let mut two_admin = state.settings.two_admin;
    match operation {
        Operation::ChangeSettings { settings } => {
            let settings = settings.apply(state.settings);
            two_admin |= settings.two_admin;
            warnings.extend(
                settings_warnings(state, &settings)
                    .into_iter()
                    .map(ChangeWarning::from),
            );
        }
        Operation::SetPolicy { set } => {
            let count = newly_short(state, policy, set);
            if count > 0 {
                warnings.push(ChangeWarning::ShortDevices { count });
            }
        }
        Operation::UnsetPolicy { .. } => {}
        Operation::TrustDomain { .. }
        | Operation::DistrustDomain { .. }
        | Operation::BindWorkload { .. }
        | Operation::UnbindWorkload { .. } => warnings.extend(older_releases(state)),
        Operation::SetRole { user, role } => {
            return drops_workload(state, *user, *role).into_iter().collect();
        }
        _ => return warnings,
    }
    if two_admin && signing_admins(state) < 2 {
        warnings.push(ChangeWarning::NoSecondAdmin);
    }
    warnings
}

/// The warnings that follow from a log entry alone, for an admin who
/// co-signs what somebody else drafted.
///
/// They are the ones `change_warnings` gives the author for the same
/// change, without those that depend on what the author asked for.
#[must_use]
pub fn entry_warnings(state: &OrgState, body: &Body) -> Vec<ChangeWarning> {
    match body {
        Body::SpiffeTrust(_) | Body::MemberWorkload(_) => older_releases(state),
        Body::MemberRole { user, role } => drops_workload(state, *user, *role),
        _ => None,
    }
    .into_iter()
    .collect()
}

/// The warning of an entry about SPIFFE while the log holds none.
fn older_releases(state: &OrgState) -> Option<ChangeWarning> {
    state
        .spiffe_since
        .is_none()
        .then_some(ChangeWarning::OlderReleases)
}

/// The warning of giving `user` the role `role` when that removes a
/// recorded machine.
fn drops_workload(state: &OrgState, user: Id, role: RoleChange) -> Option<ChangeWarning> {
    (role == RoleChange::None && state.workloads.contains_key(&user))
        .then_some(ChangeWarning::DropsWorkload)
}

/// How many active devices meet the `key_protection` of `policy` and fall
/// short of the one `set` brings.
fn newly_short(state: &OrgState, policy: &Policy, set: &BTreeMap<String, PolicySetting>) -> usize {
    let required = set
        .get("key_protection")
        .and_then(|setting| policy::parse("key_protection", setting.scope, &setting.value));
    let Some(Known::KeyProtection(required)) = required else {
        return 0;
    };
    state
        .devices
        .values()
        .filter(|device| {
            device.active
                && policy.admits(&device.record)
                && !device.record.protection().meets(required)
        })
        .count()
}

/// How many admins hold an active device that may sign a change needing two
/// admins. The log takes no such signature from a paper device.
fn signing_admins(state: &OrgState) -> usize {
    state
        .members
        .iter()
        .filter(|(user, role)| {
            **role == Role::Admin
                && state.devices.values().any(|device| {
                    device.active && device.record.user == **user && !device.record.is_paper()
                })
        })
        .count()
}

/// How far an organization still relies on classic keys, for the warning
/// its admins see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "exposure", rename_all = "snake_case")]
pub enum ClassicExposure {
    /// Store keys still go to this many classic keys: active devices with
    /// classic recipients, and a classic recovery recipient.
    Keys { count: usize },
    /// Every key that receives store keys is post-quantum, but the
    /// organization still admits classic devices and recovery recipients.
    Admitted,
}

/// What of `state` a quantum computer could break.
///
/// `None` once the organization requires post-quantum wrappings: from then
/// on no classic key receives store keys, and older wrappings are a store's
/// own warning.
#[must_use]
pub fn classic_exposure(state: &OrgState) -> Option<ClassicExposure> {
    if state.settings.pq_wrappings {
        return None;
    }
    let devices = state
        .devices
        .values()
        .filter(|device| device.active && !device.record.post_quantum())
        .count();
    let recovery = state
        .recovery
        .as_deref()
        .is_some_and(|recipient| !post_quantum(DeviceKind::Age, recipient));
    let count = devices + usize::from(recovery);
    Some(if count == 0 {
        ClassicExposure::Admitted
    } else {
        ClassicExposure::Keys { count }
    })
}

/// The body `operation` becomes when `author` makes it at `now`, after the
/// checks that need more than the log's own rules: who an approval is for,
/// what the organization requires of devices, and changes that change
/// nothing.
pub fn body(
    state: &OrgState,
    author: Id,
    now: Millis,
    operation: &Operation,
) -> Result<Body, Refusal> {
    Ok(match operation {
        Operation::ApproveDevice { device } => approval(state, now, device)?,
        Operation::AddPaperDevice { device } => paper(state, author, device)?,
        Operation::RevokeDevice { device } => {
            if state.active_device(*device).is_none() {
                return Err(Refusal::UnknownDevice(*device));
            }
            Body::DeviceRevoke { device: *device }
        }
        Operation::SetRole { user, role } => Body::MemberRole {
            user: *user,
            role: *role,
        },
        Operation::ChangeSettings { settings } => {
            let settings = settings.apply(state.settings);
            if settings == state.settings {
                return Err(Refusal::Unchanged);
            }
            Body::OrgSettings { settings }
        }
        Operation::SetPolicy { set } => {
            for (key, setting) in set {
                check_policy_setting(key, setting)?;
            }
            Body::OrgPolicy {
                set: set.clone(),
                unset: Vec::new(),
            }
        }
        Operation::UnsetPolicy { keys } => unset(keys)?,
        Operation::CreateTeam { team, name } => {
            if state
                .teams
                .values()
                .any(|existing| existing.name.eq_ignore_ascii_case(name))
            {
                return Err(Refusal::TeamExists(name.clone()));
            }
            Body::TeamCreate {
                team: *team,
                name: name.clone(),
            }
        }
        Operation::CreateSyncedTeam { team, name } => Body::TeamCreate {
            team: *team,
            name: name.clone(),
        },
        Operation::SetTeamMember { team, user, member } => Body::TeamMember {
            team: *team,
            user: *user,
            member: *member,
        },
        Operation::DeleteTeam { team } => {
            if !state.teams.contains_key(team) {
                return Err(Refusal::UnknownTeam(*team));
            }
            Body::TeamDelete { team: *team }
        }
        Operation::CreateStore { store } => Body::StoreCreate { store: *store },
        Operation::DeleteStore { store } => {
            if state.stores.get(store).is_none_or(|state| state.deleted) {
                return Err(Refusal::UnknownStore(*store));
            }
            Body::StoreDelete { store: *store }
        }
        Operation::GrantStore {
            store,
            principal,
            role,
            expires,
        } => Body::StoreGrant {
            store: *store,
            principal: *principal,
            role: *role,
            expires: *expires,
        },
        Operation::SetRecovery { recipient } => recovery(state, recipient.as_deref())?,
        Operation::TrustDomain { trust_domain } => workload::trust(state, trust_domain, true)?,
        Operation::DistrustDomain { trust_domain } => workload::trust(state, trust_domain, false)?,
        Operation::BindWorkload {
            user,
            spiffe_id,
            add,
            remove,
        } => workload::bind(state, *user, spiffe_id.as_deref(), add, remove)?,
        Operation::UnbindWorkload { user } => workload::unbind(state, *user)?,
    })
}

/// The entry approving `device`, whose user must be a member, which an admin
/// must have listed when that user is a recorded machine, and which must
/// meet the attestation the organization requires.
fn approval(state: &OrgState, now: Millis, device: &DeviceRecord) -> Result<Body, Refusal> {
    if !state.members.contains_key(&device.user) {
        return Err(Refusal::NotMember(device.user));
    }
    if let Some(digest) = workload::unlisted(state, device) {
        return Err(Refusal::UnlistedDevice(digest));
    }
    requirement::check(
        &Requirement::of_organization(state),
        &Anchors::bundled(),
        device,
        now / 1000,
    )
    .map_err(Refusal::Attestation)?;
    Ok(Body::DeviceAdd {
        device: device.clone(),
    })
}

/// The entry adding the paper device `device` of `author`, an admin.
fn paper(state: &OrgState, author: Id, device: &DeviceRecord) -> Result<Body, Refusal> {
    if state.device_role(author) != Some(Role::Admin) {
        return Err(Refusal::NotAdmin);
    }
    if !device.is_paper() {
        return Err(Refusal::NotPaper);
    }
    Ok(Body::DeviceAdd {
        device: device.clone(),
    })
}

/// The entry making `recipient` the recovery recipient, or removing it. The
/// log checks a recipient's shape only, and store keys wrapped to a mistyped
/// one open for nobody.
fn recovery(state: &OrgState, recipient: Option<&str>) -> Result<Body, Refusal> {
    if state.recovery.as_deref() == recipient {
        return Err(Refusal::Unchanged);
    }
    if let Some(recipient) = recipient {
        check_age_recipient(recipient).map_err(|_| Refusal::Log(Rejection::InvalidRecovery))?;
    }
    Ok(Body::RecoverySet {
        recipient: recipient.map(ToOwned::to_owned),
    })
}

/// The entry removing the policy `keys`, each named once.
fn unset(keys: &[String]) -> Result<Body, Refusal> {
    let mut seen = BTreeSet::new();
    for key in keys {
        check_unset_key(key)?;
        if !seen.insert(key) {
            return Err(Refusal::RepeatedPolicyKey(key.clone()));
        }
    }
    Ok(Body::OrgPolicy {
        set: std::collections::BTreeMap::new(),
        unset: keys.to_vec(),
    })
}
