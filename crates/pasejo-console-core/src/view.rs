// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the console reads of a replayed log, a policy and a refusal, as
//! JSON. Identifiers, hashes and keys travel in the protocol's own forms.

use std::collections::BTreeMap;

use pasejo_admin::{ChangeWarning, Consequence, Draft, Refusal, Route};
use pasejo_protocol::attestation::requirement::Shortfall;
use pasejo_protocol::device::{DeviceRecord, digest_text, recovery_id};
use pasejo_protocol::encoding::{Bytes, Hash, Id};
use pasejo_protocol::log::{
    Entry, EpochRecord, Grant, OrgLog, OrgState, PolicyChange, PolicySetting, Principal, Rejection,
    Role, Settings, StoreRole, StoreState, Workload,
};
use pasejo_protocol::policy::{Denial, DenialReason, Direction, Policy, Scope, Source};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_protocol::{Error, Millis};
use serde::Serialize;
use serde_json::{Value, json};

/// The state a log describes.
#[derive(Serialize)]
pub struct StateView<'a> {
    org: Id,
    name: &'a str,
    settings: Settings,
    members: &'a BTreeMap<Id, Role>,
    devices: BTreeMap<Id, DeviceView<'a>>,
    recovery: Option<&'a str>,
    /// The identifier the recovery recipient's wrappings are stored under.
    recovery_device: Option<Id>,
    teams: BTreeMap<Id, TeamView<'a>>,
    stores: BTreeMap<Id, StoreView<'a>>,
    policy: BTreeMap<&'a str, PolicyView<'a>>,
    trust_domains: Vec<&'a TrustDomain>,
    workloads: BTreeMap<Id, WorkloadView<'a>>,
    spiffe_since: Option<u64>,
    next_seq: u64,
    head: Hash,
    last_time: Millis,
}

#[derive(Serialize)]
struct DeviceView<'a> {
    record: &'a DeviceRecord,
    /// What a machine's record lists the device by.
    digest: Hash,
    active: bool,
    added: Millis,
    keys_seq: Option<u64>,
}

#[derive(Serialize)]
struct TeamView<'a> {
    name: &'a str,
    members: Vec<Id>,
}

#[derive(Serialize)]
struct StoreView<'a> {
    /// By holder, as `user:<id>` or `team:<id>`.
    grants: BTreeMap<String, GrantView>,
    epochs: Vec<EpochView<'a>>,
    deleted: bool,
    created_seq: u64,
}

#[derive(Serialize)]
struct GrantView {
    role: StoreRole,
    expires: Option<Millis>,
}

/// An epoch of a store: its keys' commitments and who received them.
#[derive(Serialize)]
pub struct EpochView<'a> {
    names_commit: Hash,
    data_commit: Hash,
    full: Vec<&'a Id>,
    names_only: Vec<&'a Id>,
    seq: u64,
    time: Millis,
}

#[derive(Serialize)]
struct PolicyView<'a> {
    scope: Scope,
    value: &'a Value,
    seq: u64,
    time: Millis,
    author: Id,
}

/// What the log records of a machine user.
#[derive(Serialize)]
struct WorkloadView<'a> {
    spiffe_id: Option<&'a SpiffeId>,
    devices: Vec<&'a Hash>,
    bound_seq: Option<u64>,
}

impl<'a> From<&'a Workload> for WorkloadView<'a> {
    fn from(workload: &'a Workload) -> Self {
        Self {
            spiffe_id: workload.spiffe_id.as_ref(),
            devices: workload.devices.iter().collect(),
            bound_seq: workload.bound_seq,
        }
    }
}

fn principal_key(principal: &Principal) -> String {
    match principal {
        Principal::User(id) => format!("user:{id}"),
        Principal::Team(id) => format!("team:{id}"),
    }
}

impl<'a> From<&'a EpochRecord> for EpochView<'a> {
    fn from(epoch: &'a EpochRecord) -> Self {
        Self {
            names_commit: epoch.names_commit,
            data_commit: epoch.data_commit,
            full: epoch.full.iter().collect(),
            names_only: epoch.names_only.iter().collect(),
            seq: epoch.seq,
            time: epoch.time,
        }
    }
}

impl<'a> From<&'a StoreState> for StoreView<'a> {
    fn from(store: &'a StoreState) -> Self {
        let grant = |(principal, grant): (&Principal, &Grant)| {
            (
                principal_key(principal),
                GrantView {
                    role: grant.role,
                    expires: grant.expires,
                },
            )
        };
        Self {
            grants: store.grants.iter().map(grant).collect(),
            epochs: store.epochs.iter().map(EpochView::from).collect(),
            deleted: store.deleted,
            created_seq: store.created_seq,
        }
    }
}

impl<'a> From<&'a OrgState> for StateView<'a> {
    fn from(state: &'a OrgState) -> Self {
        Self {
            org: state.org,
            name: &state.name,
            settings: state.settings,
            members: &state.members,
            devices: state
                .devices
                .iter()
                .map(|(id, device)| {
                    (
                        *id,
                        DeviceView {
                            record: &device.record,
                            digest: device.record.digest(),
                            active: device.active,
                            added: device.added,
                            keys_seq: device.keys_seq,
                        },
                    )
                })
                .collect(),
            recovery: state.recovery.as_deref(),
            recovery_device: state.recovery.as_deref().map(recovery_id),
            teams: state
                .teams
                .iter()
                .map(|(id, team)| {
                    (
                        *id,
                        TeamView {
                            name: &team.name,
                            members: team.members.iter().copied().collect(),
                        },
                    )
                })
                .collect(),
            stores: state
                .stores
                .iter()
                .map(|(id, store)| (*id, StoreView::from(store)))
                .collect(),
            policy: state
                .policy
                .iter()
                .map(|(key, held)| {
                    (
                        key.as_str(),
                        PolicyView {
                            scope: held.scope,
                            value: &held.value,
                            seq: held.seq,
                            time: held.time,
                            author: held.author,
                        },
                    )
                })
                .collect(),
            trust_domains: state.trust_domains.iter().collect(),
            workloads: state
                .workloads
                .iter()
                .map(|(user, workload)| (*user, workload.into()))
                .collect(),
            spiffe_since: state.spiffe_since,
            next_seq: state.next_seq,
            head: state.head,
            last_time: state.last_time,
        }
    }
}

/// A log: its state, its entries and their hashes. The envelopes stay with
/// script, which sent them.
#[derive(Serialize)]
pub struct LogView<'a> {
    state: StateView<'a>,
    entries: Vec<Entry>,
    genesis_hash: Hash,
}

impl<'a> From<&'a OrgLog> for LogView<'a> {
    fn from(log: &'a OrgLog) -> Self {
        Self {
            state: log.state().into(),
            entries: log
                .entries()
                .iter()
                .filter_map(|envelope| envelope.open().ok())
                .collect(),
            genesis_hash: log.genesis_hash(),
        }
    }
}

/// One change of the organization's policy.
#[derive(Serialize)]
pub struct PolicyChangeView {
    seq: u64,
    time: Millis,
    signers: Vec<Id>,
    set: BTreeMap<String, PolicySetting>,
    unset: Vec<String>,
    directions: BTreeMap<String, &'static str>,
}

impl From<PolicyChange> for PolicyChangeView {
    fn from(change: PolicyChange) -> Self {
        let direction = |direction| match direction {
            Direction::Tightened => "tightened",
            Direction::Loosened => "loosened",
            Direction::Unchanged => "unchanged",
            Direction::Unknown => "unknown",
        };
        Self {
            seq: change.seq,
            time: change.time,
            signers: change.signers,
            set: change.set,
            unset: change.unset,
            directions: change
                .directions
                .into_iter()
                .map(|(key, moved)| (key, direction(moved)))
                .collect(),
        }
    }
}

/// What a client signs for a change, where the signed change goes, and what
/// its author should know before signing it.
#[derive(Serialize)]
pub struct DraftView {
    entry: Entry,
    payload: Bytes,
    message: Bytes,
    route: &'static str,
    consequences: Vec<Consequence>,
    warnings: Vec<ChangeWarning>,
}

impl DraftView {
    #[must_use]
    pub fn new(draft: Draft, consequences: Vec<Consequence>, warnings: Vec<ChangeWarning>) -> Self {
        Self {
            entry: draft.entry,
            payload: Bytes(draft.payload),
            message: Bytes(draft.message),
            route: match draft.route {
                Route::Append => "append",
                Route::Propose => "propose",
            },
            consequences,
            warnings,
        }
    }
}

fn source(source: &Source) -> Value {
    match source {
        Source::Organization { seq, time, author } => {
            json!({"organization": {"seq": seq, "time": time, "author": author}})
        }
        Source::Device => json!("device"),
        Source::Operator => json!("operator"),
    }
}

/// A policy in the summary form of the console's vectors.
#[must_use]
pub fn policy(policy: &Policy) -> Value {
    json!({
        "unlock_max_seconds": policy.unlock_max_seconds,
        "key_protection": policy.key_protection.as_str(),
        "clipboard_allowed": policy.clipboard_allowed,
        "clipboard_clear_seconds": policy.clipboard_clear_seconds,
        "export_allowed": policy.export_allowed,
        "file_stores_allowed": policy.file_stores_allowed,
        "stdout_reveal_allowed": policy.stdout_reveal_allowed,
        "offline_reads": policy.offline_reads,
        "device_approval": policy.device_approval.as_str(),
        "min_client_version": policy.min_client_version.map(|version| version.to_string()),
        "unsupported": policy.unsupported,
        "server_only": policy.server_only,
        "sources": policy
            .sources
            .iter()
            .map(|(key, set_by)| (key.as_str(), source(set_by)))
            .collect::<BTreeMap<_, _>>(),
    })
}

/// A denial: the key, the reason and the layer whose value is in force.
#[must_use]
pub fn denial(denial: &Denial) -> Value {
    let reason = match denial.reason {
        DenialReason::Forbidden => json!("forbidden"),
        DenialReason::Limit(limit) => json!({"limit": limit}),
        DenialReason::Unsupported => json!("unsupported"),
        DenialReason::Outdated(version) => json!({"outdated": version.to_string()}),
        DenialReason::Protection(level) => json!({"protection": level.as_str()}),
        DenialReason::NotCompared => json!("not_compared"),
    };
    json!({
        "key": denial.key,
        "reason": reason,
        "source": denial.source.as_ref().map(source),
    })
}

/// A rejection by its variant's name, with what it names beside it.
#[must_use]
pub fn rejection(rejection: &Rejection, seq: Option<u64>) -> Value {
    let name = format!("{rejection:?}");
    let code = name.split('(').next().unwrap_or_default();
    let detail = match rejection {
        Rejection::UnknownKind(kind) => kind.clone(),
        Rejection::Unauthorized(what) => (*what).to_owned(),
        Rejection::UntrustedDomain(domain) => domain.to_string(),
        Rejection::UnlistedDevice(digest) => digest_text(digest),
        _ => String::new(),
    };
    json!({"kind": "rejection", "code": code, "detail": detail, "seq": seq})
}

/// A failure outside the log's own rules; one within them stays a
/// rejection.
#[must_use]
pub fn protocol(error: &Error) -> Value {
    let message = match error {
        Error::Log(refused) => return rejection(refused, None),
        Error::Signature => "signature".to_owned(),
        Error::Json(_) => "json".to_owned(),
        other => other.to_string(),
    };
    json!({"kind": "protocol", "message": message})
}

/// Why a change was refused. A refusal by the log's rules is the same
/// rejection a replay answers.
#[must_use]
pub fn refusal(refusal: &Refusal) -> Value {
    let message = refusal.to_string();
    let (name, data) = match refusal {
        Refusal::Log(refused) => return rejection(refused, None),
        Refusal::Policy(denied) => ("policy", denial(denied)),
        Refusal::Unchanged => ("unchanged", Value::Null),
        Refusal::UnknownDevice(id) => ("unknown_device", json!(id)),
        Refusal::NotMember(id) => ("not_member", json!(id)),
        Refusal::Attestation(shortfall) => (
            "attestation",
            json!(match shortfall {
                Shortfall::Missing => "missing",
                Shortfall::Invalid(_) => "invalid",
                Shortfall::ForeignKeys => "foreign",
                Shortfall::Unbound => "unbound",
                Shortfall::Software => "software",
                Shortfall::Boot => "boot",
            }),
        ),
        Refusal::NotAdmin => ("not_admin", Value::Null),
        Refusal::NotPaper => ("not_paper", Value::Null),
        Refusal::UnknownTeam(id) => ("unknown_team", json!(id)),
        Refusal::UnknownStore(id) => ("unknown_store", json!(id)),
        Refusal::TeamExists(team) => ("team_exists", json!(team)),
        Refusal::InvalidPolicyKey(key) => ("invalid_policy_key", json!(key)),
        Refusal::UnknownPolicyKey(key) => ("unknown_policy_key", json!(key)),
        Refusal::InvalidPolicyValue(key) => ("invalid_policy_value", json!(key)),
        Refusal::RepeatedPolicyKey(key) => ("repeated_policy_key", json!(key)),
        Refusal::ClassicKeys(keys) => ("classic_keys", json!(keys)),
        Refusal::InvalidTrustDomain(typed) => ("invalid_trust_domain", json!(typed)),
        Refusal::InvalidSpiffeId(typed) => ("invalid_spiffe_id", json!(typed)),
        Refusal::UnlistedDevice(digest) => ("unlisted_device", json!(digest_text(digest))),
        Refusal::ListedDevice(digest) => ("listed_device", json!(digest_text(digest))),
        Refusal::RevokedDevice(digest) => ("revoked_device", json!(digest_text(digest))),
        Refusal::NotWorkload(user) => ("not_workload", json!(user)),
        Refusal::UnknownFingerprint(typed) => ("unknown_fingerprint", json!(typed)),
        Refusal::BadSignature => ("bad_signature", Value::Null),
    };
    json!({"kind": "refusal", "refusal": name, "data": data, "message": message})
}
