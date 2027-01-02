// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The membership log of an organization.
//!
//! An append-only, hash-chained list of signed entries decides who belongs
//! to an organization, which devices may receive keys, and who may read or
//! write each store. Clients and the server replay it with this module, so
//! both reach the same verdict on every entry.
//!
//! # Recorded machines
//!
//! `spiffe.trust` names the SPIFFE trust domains an organization trusts, and
//! `member.workload` records a machine user: its SPIFFE ID and the digests of
//! the devices it may have. Replay then refuses every device of that user the
//! record does not list, so whoever starts a session as the machine, with a
//! stolen SVID or through a compromised server, gets no device without an
//! admin having listed it.
//!
//! The record protects the grants of the recorded user, and nothing else:
//!
//! - Under automatic device approval, clients carry out the server's requests
//!   to let a user join and to change teams without a check of their own. A
//!   compromised server can still bring in a new user, put it into a team and
//!   have its device approved.
//! - Removing the member deletes the record, also when an identity provider's
//!   directory asked for the removal. One admin can do that alone, even under
//!   `two_admin`; the removal takes the user's own grants and team memberships
//!   along. A machine that joins again is an ordinary user until an admin
//!   records it again.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::device::{
    DeviceKind, DeviceRecord, digest_text, keyholder_id, post_quantum, recovery_id,
    validate_recipient,
};
use crate::encoding::{Hash, Id};
use crate::envelope::{Context, Envelope, PublicKey, Signature, verify_signature};
use crate::filestore::verified::Verified;
use crate::policy::{MAX_KEYS, MAX_PAYLOAD, Scope, valid_key};
use crate::spiffe::{SpiffeId, TrustDomain};
use crate::store::IndexPayload;
use crate::{Error, Millis};

/// How new devices of organization members get approved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Approval {
    #[default]
    Manual,
    Automatic,
}

// Each flag is a field of the signed wire format, so they stay plain bools.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Settings {
    pub device_approval: Approval,
    pub two_admin: bool,
    pub auto_join: bool,
    /// Whether devices may keep an offline copy of secret values. A read
    /// from that copy reaches the audit log only when the device reports
    /// it after reconnecting.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offline_reads: bool,
    /// Whether store keys reach only post-quantum recipients (see
    /// [`crate::device::post_quantum`]). While it is on, devices and a
    /// recovery recipient whose wrappings a classic key opens are entitled to
    /// nothing, the log refuses to add them, and servers refuse classic
    /// wrappings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pq_wrappings: bool,
}

impl Settings {
    /// The settings `org create` and the console found an organization with:
    /// the defaults, with store keys reaching only post-quantum recipients.
    /// [`Settings::default`] has `pq_wrappings` off, which is what an entry
    /// leaving the field out means.
    #[must_use]
    pub const fn founding() -> Self {
        Self {
            device_approval: Approval::Manual,
            two_admin: false,
            auto_join: false,
            offline_reads: false,
            pq_wrappings: true,
        }
    }
}

/// Organization roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Approver,
    Auditor,
    Member,
}

/// A role change; `None` removes the user from the organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoleChange {
    Admin,
    Approver,
    Auditor,
    Member,
    None,
}

impl RoleChange {
    #[must_use]
    pub const fn role(self) -> Option<Role> {
        match self {
            Self::Admin => Some(Role::Admin),
            Self::Approver => Some(Role::Approver),
            Self::Auditor => Some(Role::Auditor),
            Self::Member => Some(Role::Member),
            Self::None => None,
        }
    }
}

/// Store roles, ordered by what they allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreRole {
    Reader,
    Writer,
    Admin,
}

/// A grant change; `None` removes the grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StoreRoleChange {
    Reader,
    Writer,
    Admin,
    None,
}

impl StoreRoleChange {
    #[must_use]
    pub const fn role(self) -> Option<StoreRole> {
        match self {
            Self::Reader => Some(StoreRole::Reader),
            Self::Writer => Some(StoreRole::Writer),
            Self::Admin => Some(StoreRole::Admin),
            Self::None => None,
        }
    }
}

/// Who a store grant is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Principal {
    User(Id),
    Team(Id),
}

/// A policy key's scope and value as an `org.policy` entry sets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySetting {
    #[serde(default)]
    pub scope: Scope,
    pub value: serde_json::Value,
}

/// A policy key the log holds, with the entry that set it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyState {
    pub scope: Scope,
    pub value: serde_json::Value,
    pub seq: u64,
    pub time: Millis,
    /// The device that authored the entry.
    pub author: Id,
}

/// One `org.policy` entry, for the history of the organization's policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyChange {
    pub seq: u64,
    pub time: Millis,
    /// The authoring device and the co-signing devices, in signing order.
    pub signers: Vec<Id>,
    pub set: BTreeMap<String, PolicySetting>,
    pub unset: Vec<String>,
    /// For every key the entry sets or unsets, how the change moved it.
    pub directions: BTreeMap<String, crate::policy::Direction>,
}

/// The most devices a `member.workload` entry lists.
pub const MAX_WORKLOAD_DEVICES: usize = 64;

/// Whether an organization trusts a SPIFFE trust domain. Withdrawing the
/// trust unbinds every SPIFFE ID of the domain.
///
/// A field this release does not know refuses the entry, so a later one can
/// never restrict the trust without older releases noticing. Fields beside
/// `kind` and `body` are ignored, as in every entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiffeTrust {
    pub trust_domain: TrustDomain,
    pub trusted: bool,
}

/// The whole record of a machine user, which replaces the one before.
///
/// Unknown fields refuse the entry as in [`SpiffeTrust`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberWorkload {
    pub user: Id,
    /// The ID the machine signs in with; `null` unbinds it and keeps the
    /// record. Leaving the field out is an error, so it never unbinds by
    /// accident.
    #[serde(deserialize_with = "Option::deserialize")]
    pub spiffe_id: Option<SpiffeId>,
    /// The digests ([`DeviceRecord::digest`]) of the devices the machine may
    /// have, at most [`MAX_WORKLOAD_DEVICES`] and strictly ascending, so a
    /// list has one spelling.
    pub devices: Vec<Hash>,
}

/// The kind-specific part of an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "body")]
pub enum Body {
    #[serde(rename = "org.genesis")]
    Genesis {
        name: String,
        founder: Id,
        device: DeviceRecord,
        settings: Settings,
    },
    #[serde(rename = "org.settings")]
    OrgSettings { settings: Settings },
    /// Sets and unsets policy keys. Replay checks the patch's structure and
    /// its signers, never a value (see [`crate::policy`]).
    #[serde(rename = "org.policy")]
    OrgPolicy {
        #[serde(default)]
        set: BTreeMap<String, PolicySetting>,
        #[serde(default)]
        unset: Vec<String>,
    },
    #[serde(rename = "member.role")]
    MemberRole { user: Id, role: RoleChange },
    #[serde(rename = "device.add")]
    DeviceAdd { device: DeviceRecord },
    #[serde(rename = "device.revoke")]
    DeviceRevoke { device: Id },
    /// A device replaces the recipient its keys are wrapped to, signed by
    /// itself, so it needs no second approval. The attestation replaces the
    /// recorded one, which attested the old recipient; without one the
    /// record has none.
    #[serde(rename = "device.keys")]
    DeviceKeys {
        device: Id,
        recipient: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        attestation: Option<crate::attestation::DeviceAttestation>,
    },
    #[serde(rename = "recovery.set")]
    RecoverySet { recipient: Option<String> },
    #[serde(rename = "team.create")]
    TeamCreate { team: Id, name: String },
    #[serde(rename = "team.member")]
    TeamMember { team: Id, user: Id, member: bool },
    #[serde(rename = "team.delete")]
    TeamDelete { team: Id },
    #[serde(rename = "store.create")]
    StoreCreate { store: Id },
    #[serde(rename = "store.grant")]
    StoreGrant {
        store: Id,
        principal: Principal,
        role: StoreRoleChange,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<Millis>,
    },
    #[serde(rename = "store.epoch")]
    StoreEpoch {
        store: Id,
        epoch: u64,
        names_commit: Hash,
        data_commit: Hash,
        full: Vec<Id>,
        names_only: Vec<Id>,
    },
    #[serde(rename = "store.delete")]
    StoreDelete { store: Id },
    #[serde(rename = "spiffe.trust")]
    SpiffeTrust(SpiffeTrust),
    #[serde(rename = "member.workload")]
    MemberWorkload(MemberWorkload),
    /// Adds a keyholder to a store: an age recipient without a signing key
    /// that receives full wrappings of the store's keys and can never sign.
    /// Its identifier is [`keyholder_id`] of the store and recipient.
    #[serde(rename = "keyholder.add")]
    KeyholderAdd {
        store: Id,
        recipient: String,
        label: String,
    },
    #[serde(rename = "keyholder.remove")]
    KeyholderRemove { store: Id, keyholder: Id },
}

impl Body {
    /// Every kind [`Self::kind`] names, as it appears on the wire.
    pub const KINDS: [&'static str; 19] = [
        "org.genesis",
        "org.settings",
        "org.policy",
        "member.role",
        "device.add",
        "device.revoke",
        "device.keys",
        "recovery.set",
        "team.create",
        "team.member",
        "team.delete",
        "store.create",
        "store.grant",
        "store.epoch",
        "store.delete",
        "spiffe.trust",
        "member.workload",
        "keyholder.add",
        "keyholder.remove",
    ];

    /// The kind as it appears on the wire.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Genesis { .. } => "org.genesis",
            Self::OrgSettings { .. } => "org.settings",
            Self::OrgPolicy { .. } => "org.policy",
            Self::MemberRole { .. } => "member.role",
            Self::DeviceAdd { .. } => "device.add",
            Self::DeviceRevoke { .. } => "device.revoke",
            Self::DeviceKeys { .. } => "device.keys",
            Self::RecoverySet { .. } => "recovery.set",
            Self::TeamCreate { .. } => "team.create",
            Self::TeamMember { .. } => "team.member",
            Self::TeamDelete { .. } => "team.delete",
            Self::StoreCreate { .. } => "store.create",
            Self::StoreGrant { .. } => "store.grant",
            Self::StoreEpoch { .. } => "store.epoch",
            Self::StoreDelete { .. } => "store.delete",
            Self::SpiffeTrust(_) => "spiffe.trust",
            Self::MemberWorkload(_) => "member.workload",
            Self::KeyholderAdd { .. } => "keyholder.add",
            Self::KeyholderRemove { .. } => "keyholder.remove",
        }
    }

    /// The store an entry concerns, if any.
    #[must_use]
    pub const fn store(&self) -> Option<Id> {
        match self {
            Self::StoreCreate { store }
            | Self::StoreGrant { store, .. }
            | Self::StoreEpoch { store, .. }
            | Self::StoreDelete { store }
            | Self::KeyholderAdd { store, .. }
            | Self::KeyholderRemove { store, .. } => Some(*store),
            _ => None,
        }
    }
}

/// The signed payload of a log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub org: Id,
    pub seq: u64,
    pub prev: Option<Hash>,
    pub time: Millis,
    pub author: Id,
    #[serde(flatten)]
    pub body: Body,
}

/// Opens the entry an envelope signs.
///
/// An entry whose kind is a string no variant of [`Body`] names is
/// [`Rejection::UnknownKind`], so a release can tell an organization that
/// uses a newer pasejo from a broken entry.
///
/// # Errors
///
/// Fails for a payload that is no entry of a known kind.
pub fn open_entry(envelope: &Envelope) -> Result<Entry, Rejection> {
    envelope.open().map_err(|_| {
        #[derive(Deserialize)]
        struct Tagged {
            kind: String,
        }
        match envelope.open::<Tagged>() {
            Ok(Tagged { kind }) if !Body::KINDS.contains(&kind.as_str()) => {
                Rejection::UnknownKind(kind)
            }
            _ => Rejection::Malformed,
        }
    })
}

/// Why the log refused an entry.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Rejection {
    #[error("the entry is not valid JSON of a known kind")]
    Malformed,
    /// An entry of a kind this release does not know, written by a newer
    /// one; the organization needs this release upgraded.
    #[error("the entry's kind {0} is unknown to this release")]
    UnknownKind(String),
    #[error("the entry belongs to another organization")]
    WrongOrganization,
    #[error("the entry's sequence number is not the next one")]
    WrongSequence,
    #[error("the entry does not chain to the current head")]
    WrongPredecessor,
    #[error("the entry is older than its predecessor")]
    TimeWentBackwards,
    #[error("the author is not the first signer")]
    AuthorNotFirstSigner,
    #[error("a signer is not an active device")]
    InactiveSigner,
    #[error("a device signed twice")]
    DuplicateSigner,
    #[error("a signature does not verify")]
    BadSignature,
    #[error("the first entry must be the genesis, and only the first")]
    Genesis,
    #[error("the author may not make this change: {0}")]
    Unauthorized(&'static str),
    #[error("this change needs a second admin's signature")]
    SecondAdminRequired,
    #[error("unknown user")]
    UnknownUser,
    #[error("unknown device")]
    UnknownDevice,
    #[error("unknown team")]
    UnknownTeam,
    #[error("unknown or deleted store")]
    UnknownStore,
    #[error("the identifier is already in use")]
    DuplicateIdentifier,
    #[error("the change would leave the organization without an admin")]
    LastAdmin,
    #[error("the change would leave the store without an admin")]
    LastStoreAdmin,
    #[error("the user is already a member")]
    AlreadyMember,
    #[error("the device record is invalid")]
    InvalidDevice,
    #[error("the team name is invalid")]
    InvalidName,
    #[error("the grant does not exist")]
    UnknownGrant,
    #[error("the expiry lies in the past")]
    ExpiryInPast,
    #[error("the epoch is not the next one")]
    WrongEpoch,
    #[error("the epoch wraps keys for a device that is not entitled to them")]
    UnentitledRecipient,
    #[error("the recovery recipient is invalid")]
    InvalidRecovery,
    #[error("the organization requires post-quantum recipients")]
    ClassicRecipient,
    /// The SPIFFE ID belongs to a trust domain the organization does not
    /// trust.
    #[error("the organization does not trust the SPIFFE trust domain {0}")]
    UntrustedDomain(TrustDomain),
    #[error("another user has this SPIFFE ID")]
    SpiffeIdInUse,
    /// A recorded machine is a plain member: admins and approvers could add
    /// devices of their own, and auditors receive every store's names key.
    #[error("a recorded machine has no role but member")]
    WorkloadRole,
    /// The record of the device's user does not list the device. Carries its
    /// digest, which is what an admin has to list.
    #[error("no admin listed device {} for this machine", digest_text(.0))]
    UnlistedDevice(Hash),
    #[error("another active device of this machine has the same keys")]
    DuplicateDevice,
    #[error("unknown keyholder")]
    UnknownKeyholder,
}

/// A device, whether it is still active, and when the log added it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceState {
    pub record: DeviceRecord,
    pub active: bool,
    pub added: Millis,
    /// The sequence number of the last `device.keys` entry that changed the
    /// device's recipient. Wrappings stored before it went to the old one.
    pub keys_seq: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Team {
    pub name: String,
    pub members: BTreeSet<Id>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant {
    pub role: StoreRole,
    pub expires: Option<Millis>,
}

impl Grant {
    #[must_use]
    pub fn effective(&self, now: Millis) -> bool {
        self.expires.is_none_or(|expires| expires > now)
    }
}

/// What a `store.epoch` entry recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EpochRecord {
    pub names_commit: Hash,
    pub data_commit: Hash,
    pub full: BTreeSet<Id>,
    pub names_only: BTreeSet<Id>,
    pub seq: u64,
    pub time: Millis,
}

/// A keyholder of a store: an age recipient that receives full keys and
/// holds no signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keyholder {
    pub recipient: String,
    pub label: String,
    pub added: Millis,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StoreState {
    pub grants: BTreeMap<Principal, Grant>,
    pub epochs: Vec<EpochRecord>,
    pub deleted: bool,
    pub created_seq: u64,
    /// Keyholders by [`keyholder_id`].
    pub keyholders: BTreeMap<Id, Keyholder>,
}

impl StoreState {
    #[must_use]
    pub const fn current_epoch(&self) -> Option<u64> {
        (self.epochs.len() as u64).checked_sub(1)
    }
}

/// What the log records of a machine user.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Workload {
    pub spiffe_id: Option<SpiffeId>,
    /// The digests of the devices the machine may have.
    pub devices: BTreeSet<Hash>,
    /// The sequence number of the entry that set the current SPIFFE ID.
    /// Restating the ID keeps it, and it goes with the ID, so a session that
    /// remembers it can tell whether the binding it started under stands.
    pub bound_seq: Option<u64>,
}

/// The devices that should hold an epoch's keys.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Recipients {
    pub full: BTreeSet<Id>,
    pub names_only: BTreeSet<Id>,
}

/// The state the log describes after some prefix of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgState {
    pub org: Id,
    pub name: String,
    pub settings: Settings,
    pub members: BTreeMap<Id, Role>,
    pub devices: BTreeMap<Id, DeviceState>,
    pub recovery: Option<String>,
    pub teams: BTreeMap<Id, Team>,
    pub stores: BTreeMap<Id, StoreState>,
    /// The policy keys the organization holds; values stay unparsed.
    pub policy: BTreeMap<String, PolicyState>,
    /// The SPIFFE trust domains the organization trusts.
    pub trust_domains: BTreeSet<TrustDomain>,
    /// The machine users, whose devices the log admits only when listed.
    pub workloads: BTreeMap<Id, Workload>,
    /// The sequence number of the first `spiffe.trust` or
    /// `member.workload` entry. Releases that know neither kind refuse the
    /// log from there on.
    pub spiffe_since: Option<u64>,
    /// Identifiers ever used for devices, teams or stores; never reused.
    used: BTreeSet<Id>,
    /// Identifiers of every keyholder any store has or had. No device, team
    /// or store takes one, or it would pass for the keyholder wherever
    /// holders of keys are told apart by identifier. The same recipient may
    /// become a keyholder again.
    keyholder_ids: BTreeSet<Id>,
    pub next_seq: u64,
    pub head: Hash,
    pub last_time: Millis,
}

impl OrgState {
    /// The active device `device`, if any.
    #[must_use]
    pub fn active_device(&self, device: Id) -> Option<&DeviceRecord> {
        self.devices
            .get(&device)
            .filter(|state| state.active)
            .map(|state| &state.record)
    }

    /// The organization role of the user owning active device `device`.
    #[must_use]
    pub fn device_role(&self, device: Id) -> Option<Role> {
        self.active_device(device)
            .and_then(|record| self.members.get(&record.user).copied())
    }

    /// Active devices of `user`.
    pub fn devices_of(&self, user: Id) -> impl Iterator<Item = &DeviceRecord> {
        self.devices
            .values()
            .filter(move |state| state.active && state.record.user == user)
            .map(|state| &state.record)
    }

    /// Whether `id` names or named anything in this organization.
    fn taken(&self, id: &Id) -> bool {
        self.used.contains(id) || self.keyholder_ids.contains(id)
    }

    /// The active devices whose users hold a writer or admin grant on
    /// `store` at the time of the last entry. Paper devices write nothing.
    #[must_use]
    pub fn writers(&self, store: Id) -> BTreeSet<Id> {
        self.devices
            .values()
            .filter(|device| device.active)
            .map(|device| &device.record)
            .filter(|record| !record.is_paper())
            .filter(|record| {
                matches!(
                    self.store_role(store, record.user, self.last_time),
                    Some(StoreRole::Writer | StoreRole::Admin)
                )
            })
            .map(|record| record.id)
            .collect()
    }

    /// Whether `user` belongs to team `team`.
    #[must_use]
    pub fn in_team(&self, team: Id, user: Id) -> bool {
        self.teams
            .get(&team)
            .is_some_and(|team| team.members.contains(&user))
    }

    /// The strongest effective grant `user` holds on `store` at `now`,
    /// directly or through a team. Non-members hold nothing.
    #[must_use]
    pub fn store_role(&self, store: Id, user: Id, now: Millis) -> Option<StoreRole> {
        if !self.members.contains_key(&user) {
            return None;
        }
        let state = self.stores.get(&store).filter(|state| !state.deleted)?;
        state
            .grants
            .iter()
            .filter(|(_, grant)| grant.effective(now))
            .filter(|(principal, _)| match principal {
                Principal::User(id) => *id == user,
                Principal::Team(team) => self.in_team(*team, user),
            })
            .map(|(_, grant)| grant.role)
            .max()
    }

    /// Whether any member holds an effective admin grant on `store`.
    #[must_use]
    pub fn store_has_admin(&self, store: Id, now: Millis) -> bool {
        self.members
            .keys()
            .any(|user| self.store_role(store, *user, now) == Some(StoreRole::Admin))
    }

    /// Users with an effective grant on `store`.
    #[must_use]
    pub fn store_users(&self, store: Id, now: Millis) -> BTreeSet<Id> {
        self.members
            .keys()
            .copied()
            .filter(|user| self.store_role(store, *user, now).is_some())
            .collect()
    }

    /// How many people read `store`: members with an effective grant and
    /// keyholders, each of which counts as somebody of their own.
    #[must_use]
    pub fn store_readers(&self, store: Id, now: Millis) -> usize {
        let keyholders = self
            .stores
            .get(&store)
            .map_or(0, |store| store.keyholders.len());
        self.store_users(store, now).len() + keyholders
    }

    /// The devices entitled to `store`'s keys at `now`: age devices of users
    /// with a grant, the store's keyholders and the recovery recipient
    /// receive full keys; browser devices of those users and every device of
    /// organization admins and auditors receive names only.
    #[must_use]
    pub fn entitled(&self, store: Id, now: Millis) -> Recipients {
        self.entitled_with(store, now, self.recovery.as_deref())
    }

    /// [`Self::entitled`] without the recovery recipient. A device may bear
    /// that recipient's identifier, and only here does the identifier stand
    /// for the device alone.
    pub(crate) fn entitled_besides_recovery(&self, store: Id, now: Millis) -> Recipients {
        self.entitled_with(store, now, None)
    }

    fn entitled_with(&self, store: Id, now: Millis, recovery: Option<&str>) -> Recipients {
        let mut recipients = Recipients::default();
        let Some(store_state) = self.stores.get(&store).filter(|state| !state.deleted) else {
            return recipients;
        };
        for (id, keyholder) in &store_state.keyholders {
            if !self.settings.pq_wrappings || post_quantum(DeviceKind::Age, &keyholder.recipient) {
                recipients.full.insert(*id);
            }
        }
        for user in self.store_users(store, now) {
            for device in self
                .devices_of(user)
                .filter(|device| self.may_receive(device))
            {
                match device.kind {
                    DeviceKind::Age => recipients.full.insert(device.id),
                    DeviceKind::Hpke => recipients.names_only.insert(device.id),
                };
            }
        }
        if let Some(recipient) = recovery
            && (!self.settings.pq_wrappings || post_quantum(DeviceKind::Age, recipient))
        {
            recipients.full.insert(recovery_id(recipient));
        }
        for (user, role) in &self.members {
            if matches!(role, Role::Admin | Role::Auditor) {
                for device in self
                    .devices_of(*user)
                    .filter(|device| self.may_receive(device))
                {
                    if !recipients.full.contains(&device.id) {
                        recipients.names_only.insert(device.id);
                    }
                }
            }
        }
        recipients
    }

    /// Whether `device` may receive store keys under the organization's
    /// settings: always, unless post-quantum wrappings are required and its
    /// recipient is classic.
    #[must_use]
    pub fn may_receive(&self, device: &DeviceRecord) -> bool {
        !self.settings.pq_wrappings || device.post_quantum()
    }

    /// Whether `device` changed its recipient after entry `seq`, so a
    /// wrapping stored then went to its old recipient.
    #[must_use]
    pub fn rekeyed_after(&self, device: Id, seq: u64) -> bool {
        self.devices
            .get(&device)
            .and_then(|state| state.keys_seq)
            .is_some_and(|keys_seq| keys_seq > seq)
    }

    /// The keyholder `id` of `store`, if the store holds one.
    #[must_use]
    pub fn keyholder(&self, store: Id, id: Id) -> Option<&Keyholder> {
        self.stores
            .get(&store)
            .and_then(|state| state.keyholders.get(&id))
    }

    /// Whether `id` names the current recovery recipient.
    #[must_use]
    pub fn is_recovery(&self, id: Id) -> bool {
        self.recovery
            .as_deref()
            .is_some_and(|recipient| recovery_id(recipient) == id)
    }

    /// Checks a device of `user` with `digest` against the user's record:
    /// a recorded machine has listed devices only, and no two with the same
    /// digest. `replaced` is the device that changes its keys to `digest`.
    /// Users without a record pass.
    fn check_listed(&self, user: Id, digest: &Hash, replaced: Option<Id>) -> Result<(), Rejection> {
        let Some(workload) = self.workloads.get(&user) else {
            return Ok(());
        };
        if !workload.devices.contains(digest) {
            return Err(Rejection::UnlistedDevice(*digest));
        }
        if self
            .devices_of(user)
            .any(|device| Some(device.id) != replaced && device.digest() == *digest)
        {
            return Err(Rejection::DuplicateDevice);
        }
        Ok(())
    }

    /// Takes `digest` off the record of `user`, so the device it names does
    /// not come back before an admin lists it again.
    fn unlist(&mut self, user: Id, digest: &Hash) {
        if let Some(workload) = self.workloads.get_mut(&user) {
            workload.devices.remove(digest);
        }
    }

    fn admin_count(&self) -> usize {
        self.members
            .values()
            .filter(|role| **role == Role::Admin)
            .count()
    }
}

/// A replayed log: its entries, their hashes and the resulting state.
#[derive(Debug, Clone)]
pub struct OrgLog {
    entries: Vec<Envelope>,
    hashes: Vec<Hash>,
    state: OrgState,
}

impl OrgLog {
    /// Starts a log from its genesis entry.
    ///
    /// # Errors
    ///
    /// Fails when the genesis entry is malformed or badly signed.
    pub fn genesis(envelope: Envelope) -> Result<Self, Rejection> {
        Self::found(envelope, Signatures::Verify)
    }

    /// [`Self::genesis`] for a caller that remembers signatures.
    pub(crate) fn genesis_remembered(
        envelope: Envelope,
        verified: &mut Verified,
    ) -> Result<Self, Rejection> {
        Self::found(envelope, Signatures::Remember(verified))
    }

    fn found(envelope: Envelope, mut signatures: Signatures<'_>) -> Result<Self, Rejection> {
        let entry = open_entry(&envelope)?;
        let Body::Genesis {
            name,
            founder,
            device,
            settings,
        } = &entry.body
        else {
            return Err(Rejection::Genesis);
        };
        if entry.seq != 0 || entry.prev.is_some() {
            return Err(Rejection::Genesis);
        }
        if device.user != *founder || entry.author != device.id {
            return Err(Rejection::Genesis);
        }
        device.validate().map_err(|_| Rejection::InvalidDevice)?;
        if device.is_paper() {
            return Err(Rejection::Genesis);
        }
        if settings.pq_wrappings && !device.post_quantum() {
            return Err(Rejection::ClassicRecipient);
        }
        if name.trim().is_empty() || name.len() > 200 {
            return Err(Rejection::InvalidName);
        }
        if envelope.signatures.len() != 1 || envelope.signatures[0].device != device.id {
            return Err(Rejection::AuthorNotFirstSigner);
        }
        signatures.check(&envelope, &device.signing_key, &envelope.signatures[0])?;
        let hash = envelope.hash();
        let mut members = BTreeMap::new();
        members.insert(*founder, Role::Admin);
        let mut devices = BTreeMap::new();
        devices.insert(
            device.id,
            DeviceState {
                record: device.clone(),
                active: true,
                added: entry.time,
                keys_seq: None,
            },
        );
        let state = OrgState {
            org: entry.org,
            name: name.clone(),
            settings: *settings,
            members,
            devices,
            recovery: None,
            teams: BTreeMap::new(),
            stores: BTreeMap::new(),
            policy: BTreeMap::new(),
            trust_domains: BTreeSet::new(),
            workloads: BTreeMap::new(),
            spiffe_since: None,
            used: BTreeSet::from([device.id]),
            keyholder_ids: BTreeSet::new(),
            next_seq: 1,
            head: hash,
            last_time: entry.time,
        };
        Ok(Self {
            entries: vec![envelope],
            hashes: vec![hash],
            state,
        })
    }

    /// Replays a whole log.
    ///
    /// # Errors
    ///
    /// Fails with the sequence number and reason of the first entry that
    /// does not replay.
    pub fn replay(entries: impl IntoIterator<Item = Envelope>) -> Result<Self, (u64, Rejection)> {
        let mut entries = entries.into_iter();
        let first = entries.next().ok_or((0, Rejection::Genesis))?;
        let mut log = Self::genesis(first).map_err(|rejection| (0, rejection))?;
        for envelope in entries {
            let seq = log.state.next_seq;
            log.append(envelope).map_err(|rejection| (seq, rejection))?;
        }
        Ok(log)
    }

    #[must_use]
    pub const fn state(&self) -> &OrgState {
        &self.state
    }

    #[must_use]
    pub fn entries(&self) -> &[Envelope] {
        &self.entries
    }

    #[must_use]
    pub const fn head(&self) -> Hash {
        self.state.head
    }

    #[must_use]
    pub fn genesis_hash(&self) -> Hash {
        self.hashes[0]
    }

    /// The hash members compare when they join, as
    /// [`crate::device::org_fingerprint`] groups it: the genesis entry's.
    #[must_use]
    pub fn fingerprint_hash(&self) -> Hash {
        self.genesis_hash()
    }

    /// Checks that the log holds `hash` at `seq`, which a member pinned.
    ///
    /// # Errors
    ///
    /// Fails when the log is shorter or holds another entry there.
    pub fn check_pin(&self, seq: u64, hash: &Hash) -> Result<(), Error> {
        let index = usize::try_from(seq).map_err(|_| Error::Invalid("pinned entry"))?;
        if self.hashes.get(index) == Some(hash) {
            Ok(())
        } else {
            Err(Error::Invalid(
                "the membership log does not hold the pinned entry",
            ))
        }
    }

    /// The sequence number of the entry with hash `hash`.
    #[must_use]
    pub fn seq_of(&self, hash: &Hash) -> Option<u64> {
        self.hashes
            .iter()
            .position(|candidate| candidate == hash)
            .map(|index| index as u64)
    }

    /// The periods in which the organization allowed offline reads, from
    /// the time of the entry that allowed them to the time of the entry that
    /// stopped them; the last period is open while they are still allowed.
    #[must_use]
    pub fn offline_read_periods(&self) -> Vec<(Millis, Option<Millis>)> {
        let mut periods: Vec<(Millis, Option<Millis>)> = Vec::new();
        for envelope in &self.entries {
            let Ok(entry) = envelope.open::<Entry>() else {
                continue;
            };
            let (Body::Genesis { settings, .. } | Body::OrgSettings { settings }) = entry.body
            else {
                continue;
            };
            match periods.last_mut() {
                Some((_, end @ None)) if !settings.offline_reads => *end = Some(entry.time),
                Some((_, None)) => {}
                _ if settings.offline_reads => periods.push((entry.time, None)),
                _ => {}
            }
        }
        periods
    }

    /// Every `org.policy` entry in log order.
    #[must_use]
    pub fn policy_history(&self) -> Vec<PolicyChange> {
        let mut held: BTreeMap<String, PolicySetting> = BTreeMap::new();
        self.entries
            .iter()
            .filter_map(|envelope| {
                let entry = envelope.open::<Entry>().ok()?;
                let Body::OrgPolicy { set, unset } = entry.body else {
                    return None;
                };
                let mut directions = BTreeMap::new();
                for key in &unset {
                    let before = held.remove(key);
                    directions.insert(
                        key.clone(),
                        crate::policy::direction(key, before.as_ref(), None),
                    );
                }
                for (key, setting) in &set {
                    let before = held.insert(key.clone(), setting.clone());
                    directions.insert(
                        key.clone(),
                        crate::policy::direction(key, before.as_ref(), Some(setting)),
                    );
                }
                Some(PolicyChange {
                    seq: entry.seq,
                    time: entry.time,
                    signers: envelope.signers().collect(),
                    set,
                    unset,
                    directions,
                })
            })
            .collect()
    }

    /// Whether the organization allowed offline reads at `time`.
    #[must_use]
    pub fn offline_reads_allowed_at(&self, time: Millis) -> bool {
        self.offline_read_periods()
            .iter()
            .any(|(from, until)| *from <= time && until.is_none_or(|until| time < until))
    }

    /// The state after entry `seq`.
    ///
    /// # Errors
    ///
    /// Fails when `seq` is beyond the log.
    pub fn state_at(&self, seq: u64) -> Result<OrgState, Rejection> {
        let end = usize::try_from(seq).map_err(|_| Rejection::WrongSequence)? + 1;
        if end > self.entries.len() {
            return Err(Rejection::WrongSequence);
        }
        if end == self.entries.len() {
            return Ok(self.state.clone());
        }
        let mut state = Self::found(self.entries[0].clone(), Signatures::Verified)?.state;
        for envelope in &self.entries[1..end] {
            (_, state) = step(&state, envelope, Signatures::Verified)?;
        }
        Ok(state)
    }

    /// Calls `visit` with every position of the log and the state after its
    /// entry, in order.
    ///
    /// The rules run again over entries whose signatures this log checked
    /// when it took them in.
    pub(crate) fn walk(&self, mut visit: impl FnMut(u64, &OrgState)) {
        let Ok(log) = Self::found(self.entries[0].clone(), Signatures::Verified) else {
            return;
        };
        let mut state = log.state;
        visit(0, &state);
        for (seq, envelope) in (1..).zip(&self.entries[1..]) {
            let Ok((_, next)) = step(&state, envelope, Signatures::Verified) else {
                return;
            };
            state = next;
            visit(seq, &state);
        }
    }

    /// The devices that may write `store` at the head, each with the
    /// position since which it has been allowed to without a break.
    ///
    /// A device may write while it is active and its user holds a writer or
    /// admin grant. Rights are read at each entry's own time, so an expiry
    /// counts from the next entry on.
    #[must_use]
    pub fn writers_since(&self, store: Id) -> BTreeMap<Id, u64> {
        let mut since: BTreeMap<Id, u64> = BTreeMap::new();
        self.walk(|seq, state| {
            let writers = state.writers(store);
            since.retain(|device, _| writers.contains(device));
            for device in writers {
                since.entry(device).or_insert(seq);
            }
        });
        since
    }

    /// A log from a chain of entries that [`step`] admitted one after the
    /// other, ending in `state`.
    pub(crate) fn from_steps(entries: Vec<Envelope>, state: OrgState) -> Self {
        Self {
            hashes: entries.iter().map(Envelope::hash).collect(),
            entries,
            state,
        }
    }

    /// Appends an entry after checking its chain, signatures and the
    /// author's rights. A refused entry leaves the log unchanged.
    ///
    /// # Errors
    ///
    /// Returns the reason the entry was refused.
    pub fn append(&mut self, envelope: Envelope) -> Result<Entry, Rejection> {
        let (entry, next) = step(&self.state, &envelope, Signatures::Verify)?;
        self.hashes.push(next.head);
        self.entries.push(envelope);
        self.state = next;
        Ok(entry)
    }

    /// Runs the rules [`Self::append`] applies to `entry` as if the active
    /// devices `signers` had signed it, author first, and returns the state
    /// the entry would lead to. No signature is checked or needed, so a
    /// client asks before it signs: a change the log refuses never reaches
    /// a key that may ask the person to authenticate, and
    /// [`Rejection::SecondAdminRequired`] tells it to propose the entry.
    ///
    /// # Errors
    ///
    /// Returns the reason [`Self::append`] would refuse the entry signed by
    /// exactly `signers`, signatures aside.
    pub fn trial(&self, entry: &Entry, signers: &[Id]) -> Result<OrgState, Rejection> {
        check_position(&self.state, entry)?;
        if signers.first() != Some(&entry.author) {
            return Err(Rejection::AuthorNotFirstSigner);
        }
        let mut seen = BTreeSet::new();
        let mut users = Vec::new();
        for device in signers {
            if !seen.insert(*device) {
                return Err(Rejection::DuplicateSigner);
            }
            let record = self
                .state
                .active_device(*device)
                .ok_or(Rejection::InactiveSigner)?;
            users.push((*device, record.user));
        }
        let payload = serde_json::to_vec(entry).map_err(|_| Rejection::Malformed)?;
        let mut next = admit(&self.state, entry, &users, payload.len())?;
        next.next_seq += 1;
        next.head = Hash::of(&payload);
        next.last_time = entry.time;
        Ok(next)
    }

    /// Checks an index version against the log: its signature by an author
    /// device that was active and held a writer or admin grant at the log
    /// head the version names, and its epoch.
    ///
    /// # Errors
    ///
    /// Fails when the index cannot be attributed to an authorized writer.
    pub fn check_index(&self, envelope: &Envelope) -> Result<IndexPayload, Error> {
        let payload: IndexPayload = envelope.open()?;
        let author = envelope.signatures.first().ok_or(Error::Signature)?.device;
        let seq = self
            .seq_of(&payload.log_head)
            .ok_or(Error::UnknownLogHead)?;
        let state = self.state_at(seq)?;
        check_index_at(&state, author, &payload, |key| {
            envelope.verify_by(Context::Index, author, key)
        })?;
        Ok(payload)
    }

    /// The epoch record that commits to `store`'s keys of `epoch`.
    #[must_use]
    pub fn epoch(&self, store: Id, epoch: u64) -> Option<&EpochRecord> {
        self.state
            .stores
            .get(&store)
            .and_then(|state| state.epochs.get(usize::try_from(epoch).ok()?))
    }
}

/// The entry in `envelope` and the state it leads to, when it is the next
/// one after `state` and its chain, signatures and author's rights hold.
pub(crate) fn step(
    state: &OrgState,
    envelope: &Envelope,
    mut signatures: Signatures<'_>,
) -> Result<(Entry, OrgState), Rejection> {
    let entry = open_entry(envelope)?;
    check_position(state, &entry)?;
    let signers = signers_of(state, envelope, &entry, &mut signatures)?;
    let mut next = admit(state, &entry, &signers, envelope.payload.0.len())?;
    next.next_seq += 1;
    next.head = envelope.hash();
    next.last_time = entry.time;
    Ok((entry, next))
}

/// Whether `entry` is the next entry after `state`.
fn check_position(state: &OrgState, entry: &Entry) -> Result<(), Rejection> {
    if entry.org != state.org {
        return Err(Rejection::WrongOrganization);
    }
    if matches!(entry.body, Body::Genesis { .. }) {
        return Err(Rejection::Genesis);
    }
    if entry.seq != state.next_seq {
        return Err(Rejection::WrongSequence);
    }
    if entry.prev != Some(state.head) {
        return Err(Rejection::WrongPredecessor);
    }
    if entry.time < state.last_time {
        return Err(Rejection::TimeWentBackwards);
    }
    Ok(())
}

/// The rules of the entry's kind for its signers (device and user, author
/// first), and the state it leads to before the chain fields move.
/// [`step`] and [`OrgLog::trial`] share them, so a trial never admits what
/// an append refuses.
fn admit(
    state: &OrgState,
    entry: &Entry,
    signers: &[(Id, Id)],
    payload_len: usize,
) -> Result<OrgState, Rejection> {
    if let Body::OrgPolicy { set, unset } = &entry.body {
        check_policy_patch(set, unset, payload_len)?;
    }
    check_paper(state, &entry.body, signers)?;
    let mut next = state.clone();
    apply(&mut next, entry, signers)?;
    Ok(next)
}

/// Checks an index version by `author` against `state`, the one at the log
/// head it names; `verify` checks the author's signature with their key.
pub(crate) fn check_index_at(
    state: &OrgState,
    author: Id,
    payload: &IndexPayload,
    verify: impl FnOnce(&PublicKey) -> Result<(), Error>,
) -> Result<(), Error> {
    let device = state
        .active_device(author)
        .ok_or(Error::Invalid("index author is not an active device"))?;
    verify(&device.signing_key)?;
    match state.store_role(payload.store, device.user, payload.time) {
        Some(StoreRole::Writer | StoreRole::Admin) => {}
        _ => return Err(Error::Invalid("index author may not write the store")),
    }
    let epochs = state
        .stores
        .get(&payload.store)
        .map_or(0, |store| store.epochs.len() as u64);
    if payload.epoch >= epochs {
        return Err(Error::Invalid("index names an unknown epoch"));
    }
    Ok(())
}

/// What replaying an entry does about its signatures.
#[derive(Debug)]
pub(crate) enum Signatures<'a> {
    Verify,
    /// An [`OrgLog`] holds the entry, so it verified them already.
    Verified,
    /// Checks those the memory does not hold and adds them to it.
    Remember(&'a mut Verified),
}

impl Signatures<'_> {
    fn check(
        &mut self,
        envelope: &Envelope,
        key: &PublicKey,
        signature: &Signature,
    ) -> Result<(), Rejection> {
        match self {
            Self::Verify => {
                verify_signature(Context::LogEntry, &envelope.payload.0, key, signature)
                    .map_err(|_| Rejection::BadSignature)
            }
            Self::Verified => Ok(()),
            Self::Remember(verified) => verified
                .check(Context::LogEntry, &envelope.payload.0, key, signature)
                .map_err(|_| Rejection::BadSignature),
        }
    }
}

/// Checks who signed `envelope` and returns the signers' users, author
/// first.
fn signers_of(
    state: &OrgState,
    envelope: &Envelope,
    entry: &Entry,
    signatures: &mut Signatures<'_>,
) -> Result<Vec<(Id, Id)>, Rejection> {
    if envelope
        .signatures
        .first()
        .map(|signature| signature.device)
        != Some(entry.author)
    {
        return Err(Rejection::AuthorNotFirstSigner);
    }
    let mut seen = BTreeSet::new();
    let mut signers = Vec::new();
    for signature in &envelope.signatures {
        if !seen.insert(signature.device) {
            return Err(Rejection::DuplicateSigner);
        }
        let device = state
            .active_device(signature.device)
            .ok_or(Rejection::InactiveSigner)?;
        signatures.check(envelope, &device.signing_key, signature)?;
        signers.push((signature.device, device.user));
    }
    Ok(signers)
}

const fn author_user(signers: &[(Id, Id)]) -> Id {
    signers[0].1
}

fn require_admin(state: &OrgState, user: Id, what: &'static str) -> Result<(), Rejection> {
    if state.members.get(&user) == Some(&Role::Admin) {
        Ok(())
    } else {
        Err(Rejection::Unauthorized(what))
    }
}

/// Requires signatures of two distinct users holding `qualifies`.
fn require_two(signers: &[(Id, Id)], qualifies: impl Fn(Id) -> bool) -> Result<(), Rejection> {
    let users: BTreeSet<Id> = signers
        .iter()
        .map(|(_, user)| *user)
        .filter(|user| qualifies(*user))
        .collect();
    if users.len() >= 2 {
        Ok(())
    } else {
        Err(Rejection::SecondAdminRequired)
    }
}

/// The rules of paper devices. A paper device signs only as the author of
/// a `device.add` of a device of its own user that is no paper device, or
/// of a `device.revoke` of a device of its own user: its keys exist to let
/// a person who lost every other device get a new one approved, and every
/// client refuses anything else it signs, whatever the server lets through.
/// A paper device is an age device of an admin.
fn check_paper(state: &OrgState, body: &Body, signers: &[(Id, Id)]) -> Result<(), Rejection> {
    for (index, (device, user)) in signers.iter().enumerate() {
        if !state
            .active_device(*device)
            .is_some_and(DeviceRecord::is_paper)
        {
            continue;
        }
        if index > 0 {
            return Err(Rejection::Unauthorized("co-sign with a paper device"));
        }
        let allowed = match body {
            Body::DeviceAdd { device } => device.user == *user && !device.is_paper(),
            Body::DeviceRevoke { device } => state
                .active_device(*device)
                .is_some_and(|target| target.user == *user),
            _ => false,
        };
        if !allowed {
            return Err(Rejection::Unauthorized(
                "make this change with a paper device",
            ));
        }
    }
    if let Body::DeviceAdd { device } = body
        && device.is_paper()
    {
        if device.kind != DeviceKind::Age {
            return Err(Rejection::InvalidDevice);
        }
        if state.members.get(&device.user) != Some(&Role::Admin) {
            return Err(Rejection::Unauthorized(
                "add a paper device for a non-admin",
            ));
        }
    }
    Ok(())
}

fn require_member(state: &OrgState, user: Id) -> Result<(), Rejection> {
    if state.members.contains_key(&user) {
        Ok(())
    } else {
        Err(Rejection::UnknownUser)
    }
}

fn live_store(state: &OrgState, store: Id) -> Result<&StoreState, Rejection> {
    state
        .stores
        .get(&store)
        .filter(|store| !store.deleted)
        .ok_or(Rejection::UnknownStore)
}

/// Checks the structure of an `org.policy` patch: at least one and at most
/// [`MAX_KEYS`] keys, each well formed and named once, in a payload below
/// [`MAX_PAYLOAD`] bytes. Values are never looked at.
fn check_policy_patch(
    set: &BTreeMap<String, PolicySetting>,
    unset: &[String],
    payload_len: usize,
) -> Result<(), Rejection> {
    let count = set.len() + unset.len();
    let mut seen = BTreeSet::new();
    let unique = unset.iter().all(|key| seen.insert(key)) && set.keys().all(|key| seen.insert(key));
    if count == 0
        || count > MAX_KEYS
        || payload_len >= MAX_PAYLOAD
        || !unique
        || !seen.iter().all(|key| valid_key(key))
    {
        return Err(Rejection::Malformed);
    }
    Ok(())
}

/// Requires two admins' signatures where the organization asks for them.
fn require_second_admin(state: &OrgState, signers: &[(Id, Id)]) -> Result<(), Rejection> {
    if state.settings.two_admin {
        require_two(signers, |user| {
            state.members.get(&user) == Some(&Role::Admin)
        })?;
    }
    Ok(())
}

fn apply_trust(
    state: &mut OrgState,
    seq: u64,
    trust: &SpiffeTrust,
    signers: &[(Id, Id)],
) -> Result<(), Rejection> {
    require_admin(state, author_user(signers), "change trusted SPIFFE domains")?;
    require_second_admin(state, signers)?;
    if trust.trusted {
        state.trust_domains.insert(trust.trust_domain.clone());
    } else {
        state.trust_domains.remove(&trust.trust_domain);
        for workload in state.workloads.values_mut() {
            if workload
                .spiffe_id
                .as_ref()
                .is_some_and(|id| id.trust_domain() == trust.trust_domain)
            {
                workload.spiffe_id = None;
                workload.bound_seq = None;
            }
        }
    }
    state.spiffe_since.get_or_insert(seq);
    Ok(())
}

/// Every check of the record's content comes before the second signature:
/// [`Rejection::SecondAdminRequired`] makes a client propose the entry, and a
/// proposal whose content is refused would fail only once co-signed.
fn apply_workload(
    state: &mut OrgState,
    seq: u64,
    record: &MemberWorkload,
    signers: &[(Id, Id)],
) -> Result<(), Rejection> {
    let MemberWorkload {
        user,
        spiffe_id,
        devices,
    } = record;
    require_admin(state, author_user(signers), "record machine users")?;
    if devices.len() > MAX_WORKLOAD_DEVICES || !devices.is_sorted_by(|a, b| a < b) {
        return Err(Rejection::Malformed);
    }
    match state.members.get(user) {
        None => return Err(Rejection::UnknownUser),
        Some(Role::Member) => {}
        Some(_) => return Err(Rejection::WorkloadRole),
    }
    if let Some(id) = spiffe_id {
        let domain = id.trust_domain();
        if !state.trust_domains.contains(&domain) {
            return Err(Rejection::UntrustedDomain(domain));
        }
        if state
            .workloads
            .iter()
            .any(|(other, workload)| other != user && workload.spiffe_id.as_ref() == Some(id))
        {
            return Err(Rejection::SpiffeIdInUse);
        }
    }
    let devices: BTreeSet<Hash> = devices.iter().copied().collect();
    let mut active = BTreeSet::new();
    for device in state.devices_of(*user) {
        let digest = device.digest();
        if !devices.contains(&digest) {
            return Err(Rejection::UnlistedDevice(digest));
        }
        if !active.insert(digest) {
            return Err(Rejection::DuplicateDevice);
        }
    }
    require_second_admin(state, signers)?;
    let bound_seq = spiffe_id.as_ref().map(|id| {
        state
            .workloads
            .get(user)
            .filter(|current| current.spiffe_id.as_ref() == Some(id))
            .and_then(|current| current.bound_seq)
            .unwrap_or(seq)
    });
    state.workloads.insert(
        *user,
        Workload {
            spiffe_id: spiffe_id.clone(),
            devices,
            bound_seq,
        },
    );
    state.spiffe_since.get_or_insert(seq);
    Ok(())
}

fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 200 && !name.chars().any(char::is_control)
}

#[allow(clippy::too_many_lines)]
fn apply(state: &mut OrgState, entry: &Entry, signers: &[(Id, Id)]) -> Result<(), Rejection> {
    let author = author_user(signers);
    let now = entry.time;
    match &entry.body {
        Body::Genesis { .. } => return Err(Rejection::Genesis),
        Body::OrgSettings { settings } => {
            require_admin(state, author, "change settings")?;
            if state.settings.two_admin || settings.two_admin {
                require_two(signers, |user| {
                    state.members.get(&user) == Some(&Role::Admin)
                })?;
            }
            if settings.pq_wrappings
                && state
                    .recovery
                    .as_deref()
                    .is_some_and(|recipient| !post_quantum(DeviceKind::Age, recipient))
            {
                return Err(Rejection::ClassicRecipient);
            }
            state.settings = *settings;
        }
        Body::OrgPolicy { set, unset } => {
            require_admin(state, author, "change policies")?;
            require_second_admin(state, signers)?;
            for key in unset {
                state.policy.remove(key);
            }
            for (key, setting) in set {
                state.policy.insert(
                    key.clone(),
                    PolicyState {
                        scope: setting.scope,
                        value: setting.value.clone(),
                        seq: entry.seq,
                        time: entry.time,
                        author: entry.author,
                    },
                );
            }
        }
        Body::MemberRole { user, role } => {
            require_admin(state, author, "change roles")?;
            if state.workloads.contains_key(user)
                && !matches!(role, RoleChange::Member | RoleChange::None)
            {
                return Err(Rejection::WorkloadRole);
            }
            let current = state.members.get(user).copied();
            if current.is_none() && role.role().is_none() {
                return Err(Rejection::UnknownUser);
            }
            if state.settings.two_admin
                && (role.role() == Some(Role::Admin) || current == Some(Role::Admin))
            {
                require_two(signers, |signer| {
                    state.members.get(&signer) == Some(&Role::Admin)
                })?;
            }
            if current == Some(Role::Admin)
                && role.role() != Some(Role::Admin)
                && state.admin_count() == 1
            {
                return Err(Rejection::LastAdmin);
            }
            if let Some(new) = role.role() {
                state.members.insert(*user, new);
            } else {
                state.members.remove(user);
                state.workloads.remove(user);
                for device in state.devices.values_mut() {
                    if device.record.user == *user {
                        device.active = false;
                    }
                }
                for team in state.teams.values_mut() {
                    team.members.remove(user);
                }
                for store in state.stores.values_mut() {
                    store.grants.remove(&Principal::User(*user));
                }
            }
        }
        Body::DeviceAdd { device } => {
            device.validate().map_err(|_| Rejection::InvalidDevice)?;
            if !state.may_receive(device) {
                return Err(Rejection::ClassicRecipient);
            }
            require_member(state, device.user)?;
            if state.taken(&device.id) {
                return Err(Rejection::DuplicateIdentifier);
            }
            let role = state.members.get(&author).copied();
            let approver = matches!(role, Some(Role::Admin | Role::Approver));
            if !approver && author != device.user {
                return Err(Rejection::Unauthorized("add devices of other users"));
            }
            if !approver && state.workloads.contains_key(&device.user) {
                return Err(Rejection::Unauthorized("add devices of a recorded machine"));
            }
            state.check_listed(device.user, &device.digest(), None)?;
            state.used.insert(device.id);
            state.devices.insert(
                device.id,
                DeviceState {
                    record: device.clone(),
                    active: true,
                    added: entry.time,
                    keys_seq: None,
                },
            );
        }
        Body::DeviceRevoke { device } => {
            let target = state
                .active_device(*device)
                .ok_or(Rejection::UnknownDevice)?;
            if target.user != author {
                require_admin(state, author, "revoke devices of other users")?;
            }
            let (user, digest) = (target.user, target.digest());
            state.unlist(user, &digest);
            if let Some(device) = state.devices.get_mut(device) {
                device.active = false;
            }
        }
        Body::DeviceKeys {
            device,
            recipient,
            attestation,
        } => {
            let target = state
                .active_device(*device)
                .ok_or(Rejection::UnknownDevice)?;
            if entry.author != *device {
                return Err(Rejection::Unauthorized("change the keys of another device"));
            }
            validate_recipient(target.kind, recipient).map_err(|_| Rejection::InvalidDevice)?;
            if *recipient == target.recipient {
                return Err(Rejection::InvalidDevice);
            }
            if state.settings.pq_wrappings && !post_quantum(target.kind, recipient) {
                return Err(Rejection::ClassicRecipient);
            }
            let (user, digest) = (target.user, target.digest());
            let changed = DeviceRecord {
                recipient: recipient.clone(),
                ..target.clone()
            };
            state.check_listed(user, &changed.digest(), Some(*device))?;
            state.unlist(user, &digest);
            if let Some(device) = state.devices.get_mut(device) {
                device.record.recipient.clone_from(recipient);
                device.record.attestation.clone_from(attestation);
                device.keys_seq = Some(entry.seq);
            }
        }
        Body::RecoverySet { recipient } => {
            require_admin(state, author, "set the recovery recipient")?;
            require_second_admin(state, signers)?;
            if let Some(recipient) = recipient {
                validate_recipient(DeviceKind::Age, recipient)
                    .map_err(|_| Rejection::InvalidRecovery)?;
                if state.settings.pq_wrappings && !post_quantum(DeviceKind::Age, recipient) {
                    return Err(Rejection::ClassicRecipient);
                }
            }
            state.recovery.clone_from(recipient);
        }
        Body::TeamCreate { team, name } => {
            require_admin(state, author, "create teams")?;
            if !valid_name(name) {
                return Err(Rejection::InvalidName);
            }
            if state.taken(team) {
                return Err(Rejection::DuplicateIdentifier);
            }
            state.used.insert(*team);
            state.teams.insert(
                *team,
                Team {
                    name: name.clone(),
                    members: BTreeSet::new(),
                },
            );
        }
        Body::TeamMember { team, user, member } => {
            require_admin(state, author, "change teams")?;
            if !state.teams.contains_key(team) {
                return Err(Rejection::UnknownTeam);
            }
            if *member {
                require_member(state, *user)?;
            }
            let members = &mut state
                .teams
                .get_mut(team)
                .ok_or(Rejection::UnknownTeam)?
                .members;
            if *member {
                members.insert(*user);
            } else if !members.remove(user) {
                return Err(Rejection::UnknownUser);
            }
        }
        Body::TeamDelete { team } => {
            require_admin(state, author, "delete teams")?;
            if state.teams.remove(team).is_none() {
                return Err(Rejection::UnknownTeam);
            }
            for store in state.stores.values_mut() {
                store.grants.remove(&Principal::Team(*team));
            }
        }
        Body::StoreCreate { store } => {
            require_member(state, author)?;
            if state.taken(store) {
                return Err(Rejection::DuplicateIdentifier);
            }
            state.used.insert(*store);
            let mut grants = BTreeMap::new();
            grants.insert(
                Principal::User(author),
                Grant {
                    role: StoreRole::Admin,
                    expires: None,
                },
            );
            state.stores.insert(
                *store,
                StoreState {
                    grants,
                    epochs: Vec::new(),
                    deleted: false,
                    created_seq: entry.seq,
                    keyholders: BTreeMap::new(),
                },
            );
        }
        Body::StoreGrant {
            store,
            principal,
            role,
            expires,
        } => {
            live_store(state, *store)?;
            let store_admin = state.store_role(*store, author, now) == Some(StoreRole::Admin);
            let orphan_rescue = state.members.get(&author) == Some(&Role::Admin)
                && !state.store_has_admin(*store, now);
            if !store_admin && !orphan_rescue {
                return Err(Rejection::Unauthorized("change grants of this store"));
            }
            match principal {
                Principal::User(user) => {
                    if role.role().is_some() {
                        require_member(state, *user)?;
                    }
                }
                Principal::Team(team) => {
                    if !state.teams.contains_key(team) {
                        return Err(Rejection::UnknownTeam);
                    }
                }
            }
            if let Some(expires) = expires
                && *expires <= now
            {
                return Err(Rejection::ExpiryInPast);
            }
            let grants = &state
                .stores
                .get(store)
                .ok_or(Rejection::UnknownStore)?
                .grants;
            let is_last_admin_grant = grants.get(principal).map(|grant| grant.role)
                == Some(StoreRole::Admin)
                && grants
                    .iter()
                    .filter(|(_, grant)| grant.role == StoreRole::Admin)
                    .count()
                    == 1;
            if is_last_admin_grant && role.role() != Some(StoreRole::Admin) {
                return Err(Rejection::LastStoreAdmin);
            }
            let grants = &mut state
                .stores
                .get_mut(store)
                .ok_or(Rejection::UnknownStore)?
                .grants;
            match role.role() {
                Some(role) => {
                    grants.insert(
                        *principal,
                        Grant {
                            role,
                            expires: *expires,
                        },
                    );
                }
                None => {
                    if grants.remove(principal).is_none() {
                        return Err(Rejection::UnknownGrant);
                    }
                }
            }
        }
        Body::StoreEpoch {
            store,
            epoch,
            names_commit,
            data_commit,
            full,
            names_only,
        } => {
            let current = live_store(state, *store)?.epochs.len() as u64;
            if state.store_role(*store, author, now) != Some(StoreRole::Admin) {
                return Err(Rejection::Unauthorized("rotate this store's keys"));
            }
            if *epoch != current {
                return Err(Rejection::WrongEpoch);
            }
            let entitled = state.entitled(*store, now);
            let full: BTreeSet<Id> = full.iter().copied().collect();
            let names_only: BTreeSet<Id> = names_only.iter().copied().collect();
            let allowed_names: BTreeSet<Id> =
                entitled.full.union(&entitled.names_only).copied().collect();
            if !full.is_subset(&entitled.full)
                || !names_only.is_subset(&allowed_names)
                || !full.is_disjoint(&names_only)
            {
                return Err(Rejection::UnentitledRecipient);
            }
            state
                .stores
                .get_mut(store)
                .ok_or(Rejection::UnknownStore)?
                .epochs
                .push(EpochRecord {
                    names_commit: *names_commit,
                    data_commit: *data_commit,
                    full,
                    names_only,
                    seq: entry.seq,
                    time: entry.time,
                });
        }
        Body::StoreDelete { store } => {
            live_store(state, *store)?;
            if state.store_role(*store, author, now) != Some(StoreRole::Admin) {
                return Err(Rejection::Unauthorized("delete this store"));
            }
            if state.settings.two_admin {
                require_two(signers, |user| {
                    state.members.get(&user) == Some(&Role::Admin)
                        || state.store_role(*store, user, now) == Some(StoreRole::Admin)
                })?;
            }
            if let Some(store) = state.stores.get_mut(store) {
                store.deleted = true;
            }
        }
        Body::SpiffeTrust(trust) => apply_trust(state, entry.seq, trust, signers)?,
        Body::MemberWorkload(record) => apply_workload(state, entry.seq, record, signers)?,
        Body::KeyholderAdd {
            store,
            recipient,
            label,
        } => {
            live_store(state, *store)?;
            if state.store_role(*store, author, now) != Some(StoreRole::Admin) {
                return Err(Rejection::Unauthorized("add keyholders to this store"));
            }
            validate_recipient(DeviceKind::Age, recipient).map_err(|_| Rejection::InvalidDevice)?;
            if !valid_name(label) {
                return Err(Rejection::InvalidName);
            }
            if state.settings.pq_wrappings && !post_quantum(DeviceKind::Age, recipient) {
                return Err(Rejection::ClassicRecipient);
            }
            let id = keyholder_id(*store, recipient);
            if state.used.contains(&id) {
                return Err(Rejection::DuplicateIdentifier);
            }
            let keyholders = &mut state
                .stores
                .get_mut(store)
                .ok_or(Rejection::UnknownStore)?
                .keyholders;
            if keyholders.contains_key(&id) {
                return Err(Rejection::DuplicateIdentifier);
            }
            keyholders.insert(
                id,
                Keyholder {
                    recipient: recipient.clone(),
                    label: label.clone(),
                    added: entry.time,
                },
            );
            state.keyholder_ids.insert(id);
        }
        Body::KeyholderRemove { store, keyholder } => {
            live_store(state, *store)?;
            if state.store_role(*store, author, now) != Some(StoreRole::Admin) {
                return Err(Rejection::Unauthorized("remove keyholders of this store"));
            }
            let keyholders = &mut state
                .stores
                .get_mut(store)
                .ok_or(Rejection::UnknownStore)?
                .keyholders;
            if keyholders.remove(keyholder).is_none() {
                return Err(Rejection::UnknownKeyholder);
            }
        }
    }
    Ok(())
}

/// Builds the next entry of `log` for `body`, authored by `author` at
/// `time`. The time never goes below the head's, so entries made on a
/// client whose clock lags still chain.
#[must_use]
pub fn next_entry(log: &OrgLog, author: Id, time: Millis, body: Body) -> Entry {
    let state = log.state();
    Entry {
        org: state.org,
        seq: state.next_seq,
        prev: Some(state.head),
        time: time.max(state.last_time),
        author,
        body,
    }
}

/// Signs an entry as its author.
///
/// # Errors
///
/// Fails only if the entry cannot be serialized.
pub fn seal_entry<S: crate::envelope::Signer + ?Sized>(
    entry: &Entry,
    key: &S,
) -> Result<Envelope, Error> {
    Envelope::seal(Context::LogEntry, entry, entry.author, key)
}

/// Builds and signs a genesis entry.
///
/// # Errors
///
/// Fails only if the entry cannot be serialized.
pub fn genesis<S: crate::envelope::Signer + ?Sized>(
    org: Id,
    name: &str,
    device: DeviceRecord,
    settings: Settings,
    time: Millis,
    key: &S,
) -> Result<Envelope, Error> {
    let entry = Entry {
        org,
        seq: 0,
        prev: None,
        time,
        author: device.id,
        body: Body::Genesis {
            name: name.to_owned(),
            founder: device.user,
            device,
            settings,
        },
    };
    seal_entry(&entry, key)
}
