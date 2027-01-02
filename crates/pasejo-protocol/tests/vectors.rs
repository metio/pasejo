// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Vectors shared with the browser console's JavaScript implementation.
//!
//! `vectors/console.json` holds membership-log scenarios with the verdict on
//! every entry and the resulting state, a store with two epochs, its index
//! versions and a browser wrapping, audit events, a checkpoint, a request
//! proof, a session claim and padding lengths. This test verifies the
//! committed file with this crate, and `crates/pasejo-server/web/tests`
//! verifies the same file with the console's modules, so both
//! implementations agree on every case. `PASEJO_WRITE_VECTORS=1` rewrites
//! the file before verifying it.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_protocol::api::ChainLink;
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::audit::Chain;
use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint, CheckpointPayload, verify_chain};
use pasejo_protocol::crypto::{
    EpochKeys, Key, data_commitment, derive, names_commitment, open_chain, seal_chain,
};
use pasejo_protocol::device::{
    ApprovalLink, DeviceKind, DeviceRecord, digest_text, org_fingerprint, recovery_id,
};
use pasejo_protocol::encoding::{Hash, Id, b64, unb64};
use pasejo_protocol::envelope::{
    Context, Envelope, PublicKey, Signature, Signer, TokenClaim, sign,
};
use pasejo_protocol::log::{
    Approval, Body, MemberWorkload, OrgLog, OrgState, PolicySetting, Principal, Rejection,
    RoleChange, Settings, SpiffeTrust, StoreRoleChange, genesis, next_entry, seal_entry,
};
use pasejo_protocol::padding::padme;
use pasejo_protocol::policy::{
    Action, CalVer, ClientFacts, Denial, DenialReason, Policy, Protection, Scope, Source,
};
use pasejo_protocol::request::message;
use pasejo_protocol::store::{
    IndexEntry, IndexPayload, IndexPlain, Pin, StoreSettings, check_chain, open_index, seal_index,
    sign_index,
};
use pasejo_protocol::tree::{
    InclusionProof, TreeHead, TreeHeadPayload, TreeLeaf, TreePin, check_anchor, prove, root,
    verify_inclusion,
};
use pasejo_protocol::wrapping::{
    hpke_keypair, unwrap_hpke, unwrap_xwing, wrap_hpke, wrap_hpke_with_rng,
};
use pasejo_protocol::{Bytes, Error};
use rand_core::{CryptoRng, RngCore};
use serde_json::{Value, json};

const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/console.json");
const AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
const RECOVERY: &str = "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg";
/// A post-quantum age recipient; the log checks only its form.
const PQ_AGE: &str = "age1pq1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

#[test]
fn the_committed_vectors_verify() {
    if std::env::var_os("PASEJO_WRITE_VECTORS").is_some() {
        let text = serde_json::to_string_pretty(&generate()).unwrap();
        std::fs::write(PATH, text + "\n").unwrap();
    }
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap();
    verify_scenarios(&vectors["scenarios"]);
    verify_policy_vectors(&vectors["policy"]);
    assert_eq!(
        serde_json::from_value::<Settings>(vectors["founding_settings"].clone()).unwrap(),
        Settings::founding()
    );
    verify_geneses(&vectors["geneses"]);
    verify_browser_genesis(&vectors["browser_genesis"]);
    verify_store(&vectors["store"]);
    verify_audit(&vectors["audit"]);
    verify_tree(&vectors["tree"]);
    verify_request(&vectors["request"]);
    verify_claim(&vectors["claim"]);
    verify_padding(&vectors["padding"]);
    verify_derive(&vectors["derive"]);
    verify_hpke(&vectors["hpke"]);
    verify_xwing(&vectors["xwing"]);
    verify_fingerprints(&vectors["fingerprints"]);
    verify_attestation(&vectors["attestation"]);
    verify_composite(&vectors["composite"]);
}

// ---------------------------------------------------------------------------
// Shared helpers

fn rejection_code(rejection: &Rejection) -> String {
    let debug = format!("{rejection:?}");
    debug.split('(').next().unwrap_or_default().to_owned()
}

fn error_code(error: &Error) -> String {
    match error {
        Error::Invalid(message) => (*message).to_owned(),
        Error::UnknownLogHead => Error::UnknownLogHead.to_string(),
        Error::Signature => "signature".into(),
        Error::Log(rejection) => rejection_code(rejection),
        other => format!("{other:?}"),
    }
}

fn envelope(value: &Value) -> Envelope {
    serde_json::from_value(value.clone()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    unb64(value.as_str().unwrap()).unwrap()
}

fn key32(value: &Value) -> [u8; 32] {
    bytes(value).try_into().unwrap()
}

fn public_key(value: &Value) -> PublicKey {
    serde_json::from_value(value.clone()).unwrap()
}

fn id(value: &Value) -> Id {
    value.as_str().unwrap().parse().unwrap()
}

fn sorted(ids: impl IntoIterator<Item = Id>) -> Vec<String> {
    let mut list: Vec<String> = ids.into_iter().map(|id| id.to_string()).collect();
    list.sort();
    list
}

fn principal_key(principal: &Principal) -> String {
    match principal {
        Principal::User(id) => format!("user:{id}"),
        Principal::Team(id) => format!("team:{id}"),
    }
}

/// The state as both implementations summarize it.
fn summary(state: &OrgState) -> Value {
    let members: BTreeMap<String, Value> = state
        .members
        .iter()
        .map(|(user, role)| (user.to_string(), serde_json::to_value(role).unwrap()))
        .collect();
    let devices: BTreeMap<String, Value> = state
        .devices
        .iter()
        .map(|(id, device)| {
            (
                id.to_string(),
                json!({
                    "active": device.active,
                    "user": device.record.user.to_string(),
                    "kind": device.record.kind,
                }),
            )
        })
        .collect();
    let teams: BTreeMap<String, Value> = state
        .teams
        .iter()
        .map(|(id, team)| {
            (
                id.to_string(),
                json!({"name": team.name, "members": sorted(team.members.iter().copied())}),
            )
        })
        .collect();
    let stores: BTreeMap<String, Value> = state
        .stores
        .iter()
        .map(|(id, store)| {
            let grants: BTreeMap<String, Value> = store
                .grants
                .iter()
                .map(|(principal, grant)| {
                    (
                        principal_key(principal),
                        json!({"role": grant.role, "expires": grant.expires}),
                    )
                })
                .collect();
            let epochs: Vec<Value> = store
                .epochs
                .iter()
                .map(|epoch| {
                    json!({
                        "names_commit": epoch.names_commit,
                        "data_commit": epoch.data_commit,
                        "full": sorted(epoch.full.iter().copied()),
                        "names_only": sorted(epoch.names_only.iter().copied()),
                        "seq": epoch.seq,
                        "time": epoch.time,
                    })
                })
                .collect();
            let entitled = state.entitled(*id, state.last_time);
            (
                id.to_string(),
                json!({
                    "deleted": store.deleted,
                    "created_seq": store.created_seq,
                    "grants": grants,
                    "epochs": epochs,
                    "entitled": {
                        "full": sorted(entitled.full.iter().copied()),
                        "names_only": sorted(entitled.names_only.iter().copied()),
                    },
                }),
            )
        })
        .collect();
    json!({
        "org": state.org.to_string(),
        "name": state.name,
        "settings": state.settings,
        "members": members,
        "devices": devices,
        "recovery": state.recovery,
        "teams": teams,
        "stores": stores,
        "policy": state
            .policy
            .iter()
            .map(|(key, held)| {
                (
                    key.clone(),
                    json!({
                        "scope": held.scope,
                        "value": held.value,
                        "seq": held.seq,
                        "time": held.time,
                        "author": held.author.to_string(),
                    }),
                )
            })
            .collect::<BTreeMap<_, _>>(),
        "trust_domains": state.trust_domains,
        "workloads": state
            .workloads
            .iter()
            .map(|(user, workload)| {
                (
                    user.to_string(),
                    json!({
                        "spiffe_id": workload.spiffe_id,
                        "devices": workload.devices,
                        "bound_seq": workload.bound_seq,
                    }),
                )
            })
            .collect::<BTreeMap<_, _>>(),
        "spiffe_since": state.spiffe_since,
        "next_seq": state.next_seq,
        "head": state.head,
        "last_time": state.last_time,
    })
}

fn source_json(source: &Source) -> Value {
    match source {
        Source::Organization { seq, time, author } => {
            json!({"organization": {"seq": seq, "time": time, "author": author.to_string()}})
        }
        Source::Device => json!("device"),
        Source::Operator => json!("operator"),
    }
}

fn policy_summary(policy: &Policy) -> Value {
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
            .map(|(key, source)| (key.clone(), source_json(source)))
            .collect::<BTreeMap<_, _>>(),
    })
}

fn action_json(action: Action) -> Value {
    match action {
        Action::Reveal => json!({"action": "reveal"}),
        Action::Copy => json!({"action": "copy"}),
        Action::Fill => json!({"action": "fill"}),
        Action::Export => json!({"action": "export"}),
        Action::Print => json!({"action": "print"}),
        Action::UseFileStore => json!({"action": "use_file_store"}),
        Action::OfflineWrite => json!({"action": "offline_write"}),
        Action::OfflineRead => json!({"action": "offline_read"}),
        Action::Unlock { seconds } => json!({"action": "unlock", "seconds": seconds}),
        Action::Approve { compared } => json!({"action": "approve", "compared": compared}),
        Action::Administer => json!({"action": "administer"}),
    }
}

fn client_json(client: &ClientFacts) -> Value {
    let protection = client.protection.as_str();
    json!({
        "kind": client.kind.as_str(),
        "version": client.version.to_string(),
        "protection": protection,
        "machine": client.machine,
    })
}

fn verdict_json(verdict: &Result<(), Denial>) -> Value {
    match verdict {
        Ok(()) => json!("ok"),
        Err(denial) => {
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
                "source": denial.source.as_ref().map(source_json),
            })
        }
    }
}

type Layer = (Source, Vec<(&'static str, Scope, Value)>);

/// Layer sets with their merged policy and `decide`'s verdicts on it,
/// which the console's `core.wasm` must reproduce.
fn policy_vectors() -> Value {
    let org = Source::Organization {
        seq: 4,
        time: 1_040,
        author: Id([1; 16]),
    };
    let cases: Vec<(&str, Vec<Layer>)> = vec![
        ("no layers", vec![]),
        (
            "every known key in the organization",
            vec![(
                org,
                vec![
                    ("unlock_max_seconds", Scope::Client, json!(300)),
                    ("key_protection", Scope::Client, json!("verified")),
                    ("clipboard_allowed", Scope::Client, json!(false)),
                    ("clipboard_clear_seconds", Scope::Client, json!(20.0)),
                    ("export_allowed", Scope::Client, json!(false)),
                    ("file_stores_allowed", Scope::Client, json!(false)),
                    ("stdout_reveal_allowed", Scope::Client, json!(false)),
                    ("approval_compare", Scope::Client, json!(true)),
                    ("min_client_version", Scope::Client, json!("2026.6.1")),
                ],
            )],
        ),
        (
            "unknown keys of both scopes and values that do not parse",
            vec![(
                org,
                vec![
                    ("org_future", Scope::Client, json!({"a": 1})),
                    ("unlock_max_seconds", Scope::Client, json!(5)),
                    ("clipboard_allowed", Scope::Server, json!(false)),
                    ("min_client_version", Scope::Client, json!("1.0.0")),
                    ("allowed_networks", Scope::Server, json!(["10.0.0.0/8"])),
                ],
            )],
        ),
        (
            "a device layer tightens and loses ties to the organization",
            vec![
                (
                    org,
                    vec![
                        ("unlock_max_seconds", Scope::Client, json!(300)),
                        ("export_allowed", Scope::Client, json!(false)),
                    ],
                ),
                (
                    Source::Device,
                    vec![
                        ("unlock_max_seconds", Scope::Client, json!(60)),
                        ("export_allowed", Scope::Client, json!(false)),
                        ("offline_reads", Scope::Client, json!(false)),
                        ("clipboard_clear_seconds", Scope::Client, json!(30)),
                    ],
                ),
            ],
        ),
        (
            "an operator layer raises approval and the minimum version",
            vec![
                (
                    org,
                    vec![("min_client_version", Scope::Client, json!("2026.6.1"))],
                ),
                (
                    Source::Operator,
                    vec![
                        ("device_approval", Scope::Client, json!("manual")),
                        ("min_client_version", Scope::Client, json!("2026.11.1")),
                        ("key_protection", Scope::Client, json!("hardware")),
                    ],
                ),
            ],
        ),
    ];
    let clients = [
        ClientFacts {
            kind: ClientKind::Cli,
            version: CalVer(2026, 11, 30),
            protection: Protection::File,
            machine: false,
        },
        ClientFacts {
            kind: ClientKind::Mobile,
            version: CalVer(2026, 7, 1),
            protection: Protection::Sealed,
            machine: false,
        },
        ClientFacts {
            kind: ClientKind::Bridge,
            version: CalVer(1, 0, 0),
            protection: Protection::File,
            machine: true,
        },
        ClientFacts {
            kind: ClientKind::BrowserHost,
            version: CalVer(2026, 11, 30),
            protection: Protection::Hardware,
            machine: false,
        },
    ];
    let actions = [
        Action::Reveal,
        Action::Copy,
        Action::Fill,
        Action::Export,
        Action::Print,
        Action::UseFileStore,
        Action::OfflineWrite,
        Action::OfflineRead,
        Action::Unlock { seconds: 120 },
        Action::Approve { compared: false },
        Action::Approve { compared: true },
        Action::Administer,
    ];
    let cases: Vec<Value> = cases
        .into_iter()
        .map(|(name, layers)| {
            let built: Vec<Policy> = layers
                .iter()
                .map(|(source, entries)| {
                    let map = entries
                        .iter()
                        .map(|(key, scope, value)| ((*key).to_owned(), (*scope, value.clone())))
                        .collect();
                    Policy::from_entries(&map, *source)
                })
                .collect();
            let merged = Policy::merge(&built);
            let decisions: Vec<Value> = clients
                .iter()
                .flat_map(|client| {
                    actions.iter().map(|action| {
                        json!({
                            "action": action_json(*action),
                            "client": client_json(client),
                            "verdict": verdict_json(&merged.decide(*action, client)),
                        })
                    })
                })
                .collect();
            json!({
                "name": name,
                "layers": layers
                    .iter()
                    .zip(&built)
                    .map(|((source, entries), policy)| json!({
                        "source": source_json(source),
                        "entries": entries
                            .iter()
                            .map(|(key, scope, value)| ((*key).to_owned(), json!({"scope": scope, "value": value})))
                            .collect::<BTreeMap<_, _>>(),
                        "policy": policy_summary(policy),
                    }))
                    .collect::<Vec<_>>(),
                "merged": policy_summary(&merged),
                "decisions": decisions,
            })
        })
        .collect();
    json!(cases)
}

fn verify_policy_vectors(vectors: &Value) {
    assert_eq!(vectors, &policy_vectors());
}

// ---------------------------------------------------------------------------
// Generation

#[derive(Clone)]
struct Dev {
    record: DeviceRecord,
    key: Det,
}

impl Dev {
    fn new(seed: u8, user: Id, kind: DeviceKind) -> Self {
        let key = det(seed);
        let recipient = match kind {
            DeviceKind::Age => AGE.to_owned(),
            DeviceKind::Hpke => b64(&[seed; 32]),
        };
        Self {
            record: DeviceRecord {
                id: Id([seed; 16]),
                user,
                kind,
                recipient,
                signing_key: key.public_key(),
                label: format!("device {seed}"),
                protection: None,
                attestation: None,
            },
            key,
        }
    }

    const fn id(&self) -> Id {
        self.record.id
    }

    const fn user(&self) -> Id {
        self.record.user
    }
}

const fn user(n: u8) -> Id {
    Id([0xa0 + n; 16])
}

struct Scenario {
    name: &'static str,
    genesis: Envelope,
    log: OrgLog,
    time: u64,
    steps: Vec<Value>,
}

impl Scenario {
    fn new(name: &'static str, founder: &Dev, settings: Settings) -> Self {
        let envelope = genesis(
            Id([0x0f; 16]),
            "Example",
            founder.record.clone(),
            settings,
            1_000,
            &founder.key,
        )
        .unwrap();
        Self {
            name,
            genesis: envelope.clone(),
            log: OrgLog::genesis(envelope).unwrap(),
            time: 1_000,
            steps: Vec::new(),
        }
    }

    fn sealed(&mut self, author: &Dev, cosigners: &[&Dev], body: Body) -> Envelope {
        self.time += 10;
        let entry = next_entry(&self.log, author.id(), self.time, body);
        let mut envelope = seal_entry(&entry, &author.key).unwrap();
        for cosigner in cosigners {
            envelope
                .add_signature(Context::LogEntry, cosigner.id(), &cosigner.key)
                .unwrap();
        }
        envelope
    }

    fn raw(&mut self, note: &str, envelope: &Envelope) -> bool {
        self.record(note, envelope, true)
    }

    /// Records an entry with the log's verdict on it. `serialized` is false
    /// for a payload built from a JSON value, whose keys are sorted, so the
    /// console test does not expect its own serialization to reproduce it.
    fn record(&mut self, note: &str, envelope: &Envelope, serialized: bool) -> bool {
        let result = self.log.append(envelope.clone());
        let verdict = match &result {
            Ok(_) => "ok".to_owned(),
            Err(rejection) => rejection_code(rejection),
        };
        self.steps.push(json!({
            "note": note,
            "envelope": envelope,
            "result": verdict,
            "serialized": serialized,
        }));
        result.is_ok()
    }

    fn step(&mut self, note: &str, author: &Dev, body: Body) -> bool {
        self.cosigned(note, author, &[], body)
    }

    fn ok(&mut self, note: &str, author: &Dev, body: Body) {
        assert!(self.step(note, author, body), "{}: {note}", self.name);
    }

    fn refused(&mut self, note: &str, author: &Dev, body: Body) {
        assert!(!self.step(note, author, body), "{}: {note}", self.name);
    }

    fn cosigned(&mut self, note: &str, author: &Dev, cosigners: &[&Dev], body: Body) -> bool {
        let envelope = self.sealed(author, cosigners, body);
        self.raw(note, &envelope)
    }

    /// Adds a member with one age device.
    fn member(&mut self, admin: &Dev, seed: u8, role: RoleChange) -> Dev {
        let device = Dev::new(seed, user(seed), DeviceKind::Age);
        self.ok(
            "add member",
            admin,
            Body::MemberRole {
                user: device.user(),
                role,
            },
        );
        self.ok(
            "add member device",
            admin,
            Body::DeviceAdd {
                device: device.record.clone(),
            },
        );
        device
    }

    fn finish(self) -> Value {
        json!({
            "name": self.name,
            "genesis": self.genesis,
            "steps": self.steps,
            "state": summary(self.log.state()),
            "policy": policy_summary(&Policy::from_log(&self.log)),
        })
    }
}

fn founder() -> Dev {
    Dev::new(1, user(1), DeviceKind::Age)
}

fn epoch_body(store: Id, epoch: u64, full: Vec<Id>, names_only: Vec<Id>) -> Body {
    let keys = EpochKeys::generate();
    Body::StoreEpoch {
        store,
        epoch,
        names_commit: names_commitment(store, epoch, &keys.names),
        data_commit: data_commitment(store, epoch, keys.data().unwrap()),
        full,
        names_only,
    }
}

fn roles_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("roles", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    let approver = s.member(&admin, 3, RoleChange::Approver);
    let auditor = s.member(&admin, 4, RoleChange::Auditor);
    s.refused(
        "members cannot change roles",
        &member,
        Body::MemberRole {
            user: auditor.user(),
            role: RoleChange::Admin,
        },
    );
    s.refused(
        "approvers cannot change roles",
        &approver,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Approver,
        },
    );
    s.refused(
        "the last admin cannot step down",
        &admin,
        Body::MemberRole {
            user: admin.user(),
            role: RoleChange::Member,
        },
    );
    s.refused(
        "removing a non-member",
        &admin,
        Body::MemberRole {
            user: user(9),
            role: RoleChange::None,
        },
    );
    s.ok(
        "promote a second admin",
        &admin,
        Body::MemberRole {
            user: auditor.user(),
            role: RoleChange::Admin,
        },
    );
    s.ok(
        "the founder steps down",
        &admin,
        Body::MemberRole {
            user: admin.user(),
            role: RoleChange::Member,
        },
    );
    s.refused(
        "a former admin cannot change roles",
        &admin,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    );
    let team = Id([0x71; 16]);
    s.ok(
        "create a team",
        &auditor,
        Body::TeamCreate {
            team,
            name: "Ops".into(),
        },
    );
    s.ok(
        "add the member to the team",
        &auditor,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    let store = Id([0x51; 16]);
    s.ok(
        "the member creates a store",
        &member,
        Body::StoreCreate { store },
    );
    s.ok(
        "the member grants the team",
        &member,
        Body::StoreGrant {
            store,
            principal: Principal::Team(team),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.ok(
        "the member grants the approver",
        &member,
        Body::StoreGrant {
            store,
            principal: Principal::User(approver.user()),
            role: StoreRoleChange::Admin,
            expires: None,
        },
    );
    s.ok(
        "remove the member",
        &auditor,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::None,
        },
    );
    s.refused(
        "a removed member's device cannot sign",
        &member,
        Body::StoreCreate {
            store: Id([0x52; 16]),
        },
    );
    s.ok(
        "re-add the member",
        &auditor,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Member,
        },
    );
    s.finish()
}

fn devices_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("devices", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    let approver = s.member(&admin, 3, RoleChange::Approver);
    let laptop = Dev::new(20, member.user(), DeviceKind::Age);
    s.ok(
        "approvers add devices of other members",
        &approver,
        Body::DeviceAdd {
            device: laptop.record.clone(),
        },
    );
    let browser = Dev::new(21, member.user(), DeviceKind::Hpke);
    s.ok(
        "members add their own devices",
        &member,
        Body::DeviceAdd {
            device: browser.record.clone(),
        },
    );
    let foreign = Dev::new(22, approver.user(), DeviceKind::Age);
    s.refused(
        "members cannot add devices of others",
        &member,
        Body::DeviceAdd {
            device: foreign.record,
        },
    );
    let stranger = Dev::new(23, user(9), DeviceKind::Age);
    s.refused(
        "devices of non-members",
        &admin,
        Body::DeviceAdd {
            device: stranger.record,
        },
    );
    let mut unlabelled = Dev::new(24, member.user(), DeviceKind::Age);
    unlabelled.record.label = " \t".into();
    s.refused(
        "a blank label",
        &admin,
        Body::DeviceAdd {
            device: unlabelled.record,
        },
    );
    let mut controlled = Dev::new(25, member.user(), DeviceKind::Age);
    controlled.record.label = "line\u{85}break".into();
    s.refused(
        "a label with a control character",
        &admin,
        Body::DeviceAdd {
            device: controlled.record,
        },
    );
    let mut long = Dev::new(26, member.user(), DeviceKind::Age);
    long.record.label = "ä".repeat(101);
    s.refused(
        "a label longer than 200 bytes",
        &admin,
        Body::DeviceAdd {
            device: long.record,
        },
    );
    let mut bom = Dev::new(27, member.user(), DeviceKind::Age);
    bom.record.label = "\u{feff}".into();
    s.ok(
        "a byte order mark is no whitespace",
        &admin,
        Body::DeviceAdd { device: bom.record },
    );
    let mut bad_hpke = Dev::new(28, member.user(), DeviceKind::Hpke);
    bad_hpke.record.recipient = b64(&[1; 31]);
    s.refused(
        "an hpke recipient of the wrong length",
        &admin,
        Body::DeviceAdd {
            device: bad_hpke.record,
        },
    );
    let mut bad_age = Dev::new(29, member.user(), DeviceKind::Age);
    bad_age.record.recipient = "rsa-key".into();
    s.refused(
        "an age recipient of the wrong shape",
        &admin,
        Body::DeviceAdd {
            device: bad_age.record,
        },
    );
    let mut ssh = Dev::new(30, member.user(), DeviceKind::Age);
    ssh.record.recipient = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGl1".into();
    s.ok(
        "an ssh recipient",
        &admin,
        Body::DeviceAdd { device: ssh.record },
    );
    let mut reused = Dev::new(31, member.user(), DeviceKind::Age);
    reused.record.id = laptop.id();
    s.refused(
        "a device identifier in use",
        &admin,
        Body::DeviceAdd {
            device: reused.record,
        },
    );
    s.ok(
        "a device revokes itself",
        &laptop,
        Body::DeviceRevoke {
            device: laptop.id(),
        },
    );
    s.refused(
        "a revoked device cannot sign",
        &laptop,
        Body::DeviceRevoke {
            device: browser.id(),
        },
    );
    s.refused(
        "revoking a revoked device",
        &admin,
        Body::DeviceRevoke {
            device: laptop.id(),
        },
    );
    s.refused(
        "members cannot revoke devices of others",
        &member,
        Body::DeviceRevoke {
            device: approver.id(),
        },
    );
    s.ok(
        "admins revoke devices of others",
        &admin,
        Body::DeviceRevoke {
            device: browser.id(),
        },
    );
    let mut again = Dev::new(32, member.user(), DeviceKind::Age);
    again.record.id = laptop.id();
    s.refused(
        "revoked identifiers are never reused",
        &admin,
        Body::DeviceAdd {
            device: again.record,
        },
    );
    s.finish()
}

fn signatures_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("signatures", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    let store = Id([0x51; 16]);

    let entry = next_entry(&s.log, admin.id(), s.time + 10, Body::StoreCreate { store });
    let mut wrong_seq = entry.clone();
    wrong_seq.seq += 1;
    let envelope = seal_entry(&wrong_seq, &admin.key).unwrap();
    s.raw("a skipped sequence number", &envelope);

    let mut wrong_prev = entry.clone();
    wrong_prev.prev = Some(Hash([7; 32]));
    let envelope = seal_entry(&wrong_prev, &admin.key).unwrap();
    s.raw("a wrong predecessor", &envelope);

    let mut no_prev = entry.clone();
    no_prev.prev = None;
    let envelope = seal_entry(&no_prev, &admin.key).unwrap();
    s.raw("a missing predecessor", &envelope);

    let mut backwards = entry.clone();
    backwards.time = 5;
    let envelope = seal_entry(&backwards, &admin.key).unwrap();
    s.raw("time going backwards", &envelope);

    let mut other_org = entry.clone();
    other_org.org = Id([0x0e; 16]);
    let envelope = seal_entry(&other_org, &admin.key).unwrap();
    s.raw("another organization", &envelope);

    let mut stolen = seal_entry(&entry, &admin.key).unwrap();
    stolen.signatures[0].signature.0[3] ^= 1;
    s.raw("a bad signature", &stolen);

    let mut swapped = seal_entry(&entry, &admin.key).unwrap();
    swapped.signatures.insert(
        0,
        Signature {
            device: member.id(),
            signature: Bytes(sign(Context::LogEntry, &swapped.payload.0, &member.key).unwrap()),
        },
    );
    s.raw("the author signs second", &swapped);

    let mut twice = seal_entry(&entry, &admin.key).unwrap();
    twice
        .add_signature(Context::LogEntry, admin.id(), &admin.key)
        .unwrap();
    s.raw("a device signing twice", &twice);

    let stranger = Dev::new(40, user(1), DeviceKind::Age);
    let mut unknown = seal_entry(&entry, &admin.key).unwrap();
    unknown
        .add_signature(Context::LogEntry, stranger.id(), &stranger.key)
        .unwrap();
    s.raw("an unknown cosigner", &unknown);

    let mut wrong_context = seal_entry(&entry, &admin.key).unwrap();
    wrong_context.signatures[0].signature =
        Bytes(sign(Context::Index, &wrong_context.payload.0, &admin.key).unwrap());
    s.raw("a signature for another context", &wrong_context);

    let unsigned = Envelope {
        payload: seal_entry(&entry, &admin.key).unwrap().payload,
        signatures: Vec::new(),
    };
    s.raw("no signature", &unsigned);

    for (note, payload) in [
        ("payload that is not JSON", b"not json".to_vec()),
        ("an unknown kind", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["kind"] = json!("store.paint");
            serde_json::to_vec(&value).unwrap()
        }),
        ("a kind that is not a string", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["kind"] = json!(7);
            serde_json::to_vec(&value).unwrap()
        }),
        ("a missing field", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["body"].as_object_mut().unwrap().remove("store");
            serde_json::to_vec(&value).unwrap()
        }),
        ("an identifier in upper case", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["body"]["store"] = json!(Id([0xab; 16]).to_string().to_uppercase());
            serde_json::to_vec(&value).unwrap()
        }),
        ("a sequence number that is a string", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["seq"] = json!(entry.seq.to_string());
            serde_json::to_vec(&value).unwrap()
        }),
        ("a negative time", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["time"] = json!(-1);
            serde_json::to_vec(&value).unwrap()
        }),
        ("unknown fields are ignored", {
            let mut value = serde_json::to_value(&entry).unwrap();
            value["extra"] = json!(true);
            value["body"]["extra"] = json!([1, 2]);
            serde_json::to_vec(&value).unwrap()
        }),
    ] {
        let mut envelope = Envelope {
            payload: Bytes(payload),
            signatures: Vec::new(),
        };
        envelope
            .add_signature(Context::LogEntry, admin.id(), &admin.key)
            .unwrap();
        s.record(note, &envelope, false);
    }

    let second_genesis = Body::Genesis {
        name: "Again".into(),
        founder: admin.user(),
        device: admin.record.clone(),
        settings: Settings::default(),
    };
    s.refused("a second genesis", &admin, second_genesis);
    s.ok(
        "the next valid entry",
        &member,
        Body::StoreCreate {
            store: Id([0x53; 16]),
        },
    );
    s.finish()
}

fn policy_body(set: &[(&str, Scope, Value)], unset: &[&str]) -> Body {
    Body::OrgPolicy {
        set: set
            .iter()
            .map(|(key, scope, value)| {
                (
                    (*key).to_owned(),
                    PolicySetting {
                        scope: *scope,
                        value: value.clone(),
                    },
                )
            })
            .collect(),
        unset: unset.iter().map(|key| (*key).to_owned()).collect(),
    }
}

fn policies_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("policies", &admin, Settings::default());
    let second = s.member(&admin, 2, RoleChange::Admin);
    let member = s.member(&admin, 3, RoleChange::Member);
    s.ok(
        "an admin sets keys of both scopes, unknown keys and a value of the wrong type",
        &admin,
        policy_body(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                ("clipboard_clear_seconds", Scope::Client, json!("twenty")),
                ("export_allowed", Scope::Client, json!(false)),
                ("allowed_networks", Scope::Server, json!(["10.0.0.0/8"])),
                ("org_future", Scope::Client, json!({"nested": [1, 2]})),
            ],
            &[],
        ),
    );
    s.ok(
        "an admin unsets a key and one that was never set",
        &admin,
        policy_body(&[], &["org_future", "never_set"]),
    );
    s.refused(
        "a member may not change policies",
        &member,
        policy_body(&[("export_allowed", Scope::Client, json!(true))], &[]),
    );
    for (note, body) in [
        ("an empty patch", policy_body(&[], &[])),
        (
            "a key in both set and unset",
            policy_body(
                &[("export_allowed", Scope::Client, json!(true))],
                &["export_allowed"],
            ),
        ),
        ("a key unset twice", policy_body(&[], &["a", "a"])),
        ("a key breaking the grammar", policy_body(&[], &["Export"])),
        (
            "too many keys",
            Body::OrgPolicy {
                set: BTreeMap::new(),
                unset: (0..65).map(|index| format!("key_{index}")).collect(),
            },
        ),
        (
            "a payload over the limit",
            policy_body(&[("big", Scope::Client, json!("x".repeat(16 * 1024)))], &[]),
        ),
    ] {
        s.refused(note, &admin, body);
    }

    let mut raw = |note: &str, body: Value| {
        let entry = next_entry(
            &s.log,
            admin.id(),
            s.time + 10,
            Body::StoreDelete { store: Id([0; 16]) },
        );
        let mut value = serde_json::to_value(&entry).unwrap();
        value["kind"] = json!("org.policy");
        value["body"] = body;
        let mut envelope = Envelope {
            payload: Bytes(serde_json::to_vec(&value).unwrap()),
            signatures: Vec::new(),
        };
        envelope
            .add_signature(Context::LogEntry, admin.id(), &admin.key)
            .unwrap();
        s.time += 10;
        s.record(note, &envelope, false)
    };
    assert!(raw(
        "a value without a scope is a client key",
        json!({"set": {"approval_compare": {"value": true}}})
    ));
    assert!(!raw(
        "a setting without a value",
        json!({"set": {"approval_compare": {"scope": "client"}}})
    ));
    assert!(!raw(
        "an unknown scope",
        json!({"set": {"approval_compare": {"scope": "device", "value": true}}})
    ));
    assert!(!raw(
        "unset that is not a list",
        json!({"unset": "approval_compare"})
    ));

    assert!(s.cosigned(
        "two admins turn two-admin on",
        &admin,
        &[&second],
        Body::OrgSettings {
            settings: Settings {
                two_admin: true,
                ..Settings::default()
            },
        },
    ));
    s.refused(
        "under two-admin one admin may not change a policy",
        &admin,
        policy_body(&[], &["export_allowed"]),
    );
    assert!(s.cosigned(
        "under two-admin two admins change a policy",
        &admin,
        &[&second],
        policy_body(&[], &["export_allowed"]),
    ));
    s.finish()
}

fn two_admin_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("two_admin", &admin, Settings::default());
    let second = s.member(&admin, 2, RoleChange::Admin);
    let member = s.member(&admin, 3, RoleChange::Member);
    let two_admin = Settings {
        device_approval: Approval::Automatic,
        two_admin: true,
        auto_join: true,
        offline_reads: false,
        pq_wrappings: false,
    };
    s.refused(
        "enabling two-admin alone",
        &admin,
        Body::OrgSettings {
            settings: two_admin,
        },
    );
    assert!(s.cosigned(
        "enabling two-admin with a cosigner",
        &admin,
        &[&second],
        Body::OrgSettings {
            settings: two_admin,
        },
    ));
    s.refused(
        "promoting an admin alone",
        &admin,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    );
    assert!(!s.cosigned(
        "a cosigning member does not count",
        &admin,
        &[&member],
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    ));
    let second_device = Dev::new(33, admin.user(), DeviceKind::Age);
    s.ok(
        "a second device of the founder",
        &admin,
        Body::DeviceAdd {
            device: second_device.record.clone(),
        },
    );
    assert!(!s.cosigned(
        "two devices of one admin are one admin",
        &admin,
        &[&second_device],
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    ));
    s.ok(
        "promoting to a non-admin role alone",
        &admin,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Approver,
        },
    );
    s.refused(
        "setting recovery alone",
        &admin,
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    );
    assert!(s.cosigned(
        "setting recovery with a cosigner",
        &admin,
        &[&second],
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    ));
    let store = Id([0x51; 16]);
    s.ok("a store", &member, Body::StoreCreate { store });
    s.refused(
        "deleting a store alone",
        &member,
        Body::StoreDelete { store },
    );
    assert!(s.cosigned(
        "deleting a store with an org admin",
        &member,
        &[&second],
        Body::StoreDelete { store },
    ));
    assert!(s.cosigned(
        "disabling two-admin needs two admins too",
        &admin,
        &[&second],
        Body::OrgSettings {
            settings: Settings::default(),
        },
    ));
    s.finish()
}

fn recovery_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("recovery", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    s.refused(
        "an invalid recipient",
        &admin,
        Body::RecoverySet {
            recipient: Some("nonsense".into()),
        },
    );
    s.refused(
        "members cannot set recovery",
        &member,
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    );
    s.ok(
        "set recovery",
        &admin,
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    );
    let store = Id([0x51; 16]);
    s.ok("a store", &member, Body::StoreCreate { store });
    s.ok(
        "an epoch with the recovery recipient",
        &member,
        epoch_body(
            store,
            0,
            vec![member.id(), recovery_id(RECOVERY)],
            vec![admin.id()],
        ),
    );
    s.ok(
        "clear recovery",
        &admin,
        Body::RecoverySet { recipient: None },
    );
    s.refused(
        "an epoch with a cleared recovery recipient",
        &member,
        epoch_body(store, 1, vec![member.id(), recovery_id(RECOVERY)], vec![]),
    );
    s.finish()
}

fn paper_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("paper", &admin, Settings::default());
    let second = s.member(&admin, 2, RoleChange::Admin);
    let member = s.member(&admin, 3, RoleChange::Member);
    let mut sheet = Dev::new(30, admin.user(), DeviceKind::Age);
    sheet.record.protection = Some(Protection::Paper);
    s.ok(
        "an admin adds a paper device of their own",
        &admin,
        Body::DeviceAdd {
            device: sheet.record.clone(),
        },
    );
    let mut foreign = Dev::new(31, member.user(), DeviceKind::Age);
    foreign.record.protection = Some(Protection::Paper);
    s.refused(
        "no paper device for a non-admin",
        &admin,
        Body::DeviceAdd {
            device: foreign.record,
        },
    );
    let mut browser = Dev::new(32, second.user(), DeviceKind::Hpke);
    browser.record.protection = Some(Protection::Paper);
    s.refused(
        "a paper device is an age device",
        &second,
        Body::DeviceAdd {
            device: browser.record,
        },
    );
    let phone = Dev::new(33, admin.user(), DeviceKind::Age);
    s.ok(
        "the paper device adds a device of its user",
        &sheet,
        Body::DeviceAdd {
            device: phone.record.clone(),
        },
    );
    let other = Dev::new(34, member.user(), DeviceKind::Age);
    s.refused(
        "the paper device adds no device of another user",
        &sheet,
        Body::DeviceAdd {
            device: other.record,
        },
    );
    s.refused(
        "the paper device revokes no device of another user",
        &sheet,
        Body::DeviceRevoke {
            device: member.id(),
        },
    );
    s.refused(
        "the paper device changes no role",
        &sheet,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    );
    let laptop = Dev::new(35, second.user(), DeviceKind::Age);
    assert!(!s.cosigned(
        "the paper device co-signs nothing",
        &second,
        &[&sheet],
        Body::DeviceAdd {
            device: laptop.record,
        },
    ));
    s.ok(
        "the paper device revokes a device of its user",
        &sheet,
        Body::DeviceRevoke { device: admin.id() },
    );
    s.finish()
}

/// Trusted SPIFFE domains and the records of machine users, whose devices
/// the log admits only when an admin listed them.
fn spiffe_scenario() -> Value {
    let trust = |domain: &str, trusted| {
        Body::SpiffeTrust(SpiffeTrust {
            trust_domain: domain.parse().unwrap(),
            trusted,
        })
    };
    let record = |user, spiffe_id: Option<&str>, devices: &[&DeviceRecord]| {
        let mut devices: Vec<Hash> = devices.iter().map(|device| device.digest()).collect();
        devices.sort_unstable();
        Body::MemberWorkload(MemberWorkload {
            user,
            spiffe_id: spiffe_id.map(|id| id.parse().unwrap()),
            devices,
        })
    };
    let add = |device: &Dev| Body::DeviceAdd {
        device: device.record.clone(),
    };
    let ci = Some("spiffe://example.org/ci");
    let admin = founder();
    let mut s = Scenario::new("spiffe", &admin, Settings::default());
    let machine = s.member(&admin, 2, RoleChange::Member);
    let approver = s.member(&admin, 3, RoleChange::Approver);
    let user = machine.user();
    s.refused(
        "no ID of a domain nobody trusts",
        &admin,
        record(user, ci, &[&machine.record]),
    );
    s.refused(
        "approvers trust no domain",
        &approver,
        trust("example.org", true),
    );
    s.ok("trust a domain", &admin, trust("example.org", true));
    s.ok("trust another", &admin, trust("other.org", true));
    s.refused(
        "a record leaves no active device out",
        &admin,
        record(user, ci, &[]),
    );
    s.refused(
        "no record of an approver",
        &admin,
        record(approver.user(), None, &[&approver.record]),
    );
    s.ok(
        "record a machine",
        &admin,
        record(user, ci, &[&machine.record]),
    );
    let other = s.member(&admin, 4, RoleChange::Member);
    s.refused(
        "no second user with the ID",
        &admin,
        record(other.user(), ci, &[&other.record]),
    );
    s.refused(
        "a recorded machine is no auditor",
        &admin,
        Body::MemberRole {
            user,
            role: RoleChange::Auditor,
        },
    );
    let second = Dev::new(40, user, DeviceKind::Age);
    s.refused("an unlisted device", &admin, add(&second));
    s.ok(
        "list it",
        &admin,
        record(user, ci, &[&machine.record, &second.record]),
    );
    s.refused("the machine adds no device", &machine, add(&second));
    s.ok("an approver adds the listed one", &approver, add(&second));
    let keys = Body::DeviceKeys {
        device: second.id(),
        recipient: RECOVERY.into(),
        attestation: None,
    };
    s.refused("unlisted new keys", &second, keys.clone());
    let changed = DeviceRecord {
        recipient: RECOVERY.into(),
        ..second.record.clone()
    };
    s.ok(
        "list the new keys",
        &admin,
        record(user, ci, &[&machine.record, &second.record, &changed]),
    );
    s.ok("change the keys", &second, keys);
    s.ok(
        "revoke the first device",
        &admin,
        Body::DeviceRevoke {
            device: machine.id(),
        },
    );
    let mut again = Dev::new(2, user, DeviceKind::Age);
    again.record.id = Id([0x41; 16]);
    s.refused("a revoked device stays away", &admin, add(&again));
    s.ok(
        "record a second machine",
        &admin,
        record(
            other.user(),
            Some("spiffe://other.org/build"),
            &[&other.record],
        ),
    );
    s.ok("distrust a domain", &admin, trust("example.org", false));
    s.ok("trust it again", &admin, trust("example.org", true));
    s.finish()
}

/// Devices changing their own keys, and an organization moving to
/// post-quantum wrappings: classic devices and recovery recipients lose
/// their entitlement and cannot be added.
fn post_quantum_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("post-quantum", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    let mut browser = Dev::new(3, member.user(), DeviceKind::Hpke);
    browser.record.recipient = b64(&[3; 1216]);
    s.ok(
        "an X-Wing browser device",
        &admin,
        Body::DeviceAdd {
            device: browser.record.clone(),
        },
    );
    let keys = |device: &Dev, recipient: &str| Body::DeviceKeys {
        device: device.id(),
        recipient: recipient.to_owned(),
        attestation: None,
    };
    s.refused(
        "an admin cannot change the keys of another device",
        &admin,
        keys(&member, PQ_AGE),
    );
    s.refused("an unchanged recipient", &member, keys(&member, AGE));
    s.refused(
        "an X25519 key of the wrong length",
        &browser,
        Body::DeviceKeys {
            device: browser.id(),
            recipient: b64(&[3; 33]),
            attestation: None,
        },
    );
    s.ok(
        "a device changes its own keys",
        &member,
        keys(&member, PQ_AGE),
    );
    s.ok(
        "set a classic recovery recipient",
        &admin,
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    );
    let required = Settings {
        pq_wrappings: true,
        ..Settings::default()
    };
    s.refused(
        "post-quantum wrappings with a classic recovery recipient",
        &admin,
        Body::OrgSettings { settings: required },
    );
    s.ok(
        "a post-quantum recovery recipient",
        &admin,
        Body::RecoverySet {
            recipient: Some(PQ_AGE.into()),
        },
    );
    s.ok(
        "require post-quantum wrappings",
        &admin,
        Body::OrgSettings { settings: required },
    );
    s.refused(
        "a classic recovery recipient",
        &admin,
        Body::RecoverySet {
            recipient: Some(RECOVERY.into()),
        },
    );
    s.refused(
        "a classic device",
        &admin,
        Body::DeviceAdd {
            device: Dev::new(4, member.user(), DeviceKind::Age).record,
        },
    );
    s.refused(
        "a device changes to a classic recipient",
        &member,
        keys(&member, AGE),
    );
    let store = Id([0x52; 16]);
    s.ok("a store", &member, Body::StoreCreate { store });
    s.refused(
        "an epoch for the classic founder",
        &member,
        epoch_body(
            store,
            0,
            vec![member.id(), recovery_id(PQ_AGE)],
            vec![admin.id(), browser.id()],
        ),
    );
    s.ok(
        "an epoch for post-quantum recipients",
        &member,
        epoch_body(
            store,
            0,
            vec![member.id(), recovery_id(PQ_AGE)],
            vec![browser.id()],
        ),
    );
    s.ok(
        "the founder moves to a post-quantum recipient",
        &admin,
        keys(
            &admin,
            "age1tagpq1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs",
        ),
    );
    s.finish()
}

fn teams_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("teams", &admin, Settings::default());
    let member = s.member(&admin, 2, RoleChange::Member);
    let team = Id([0x71; 16]);
    s.refused(
        "members cannot create teams",
        &member,
        Body::TeamCreate {
            team,
            name: "Ops".into(),
        },
    );
    s.refused(
        "a blank name",
        &admin,
        Body::TeamCreate {
            team,
            name: "  ".into(),
        },
    );
    s.refused(
        "a name with a newline",
        &admin,
        Body::TeamCreate {
            team,
            name: "a\nb".into(),
        },
    );
    s.ok(
        "create a team",
        &admin,
        Body::TeamCreate {
            team,
            name: "Ops".into(),
        },
    );
    s.refused(
        "a team identifier in use",
        &admin,
        Body::TeamCreate {
            team,
            name: "Dev".into(),
        },
    );
    s.refused(
        "a store identifier taken by a team",
        &member,
        Body::StoreCreate { store: team },
    );
    s.refused(
        "adding a non-member",
        &admin,
        Body::TeamMember {
            team,
            user: user(9),
            member: true,
        },
    );
    s.refused(
        "an unknown team",
        &admin,
        Body::TeamMember {
            team: Id([0x72; 16]),
            user: member.user(),
            member: true,
        },
    );
    s.refused(
        "removing someone absent",
        &admin,
        Body::TeamMember {
            team,
            user: member.user(),
            member: false,
        },
    );
    s.ok(
        "add a member",
        &admin,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    let store = Id([0x51; 16]);
    s.ok("a store", &admin, Body::StoreCreate { store });
    s.ok(
        "grant the team",
        &admin,
        Body::StoreGrant {
            store,
            principal: Principal::Team(team),
            role: StoreRoleChange::Writer,
            expires: None,
        },
    );
    s.ok("delete the team", &admin, Body::TeamDelete { team });
    s.refused("delete it again", &admin, Body::TeamDelete { team });
    s.refused(
        "a deleted team's identifier",
        &admin,
        Body::TeamCreate {
            team,
            name: "Ops".into(),
        },
    );
    s.finish()
}

fn stores_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("stores", &admin, Settings::default());
    let owner = s.member(&admin, 2, RoleChange::Member);
    let reader = s.member(&admin, 3, RoleChange::Member);
    let writer = s.member(&admin, 4, RoleChange::Member);
    let store = Id([0x51; 16]);
    s.ok(
        "the owner creates a store",
        &owner,
        Body::StoreCreate { store },
    );
    s.ok(
        "grant a reader",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(reader.user()),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.refused(
        "readers cannot grant",
        &reader,
        Body::StoreGrant {
            store,
            principal: Principal::User(writer.user()),
            role: StoreRoleChange::Writer,
            expires: None,
        },
    );
    s.refused(
        "org admins cannot grant into a store with an admin",
        &admin,
        Body::StoreGrant {
            store,
            principal: Principal::User(admin.user()),
            role: StoreRoleChange::Admin,
            expires: None,
        },
    );
    s.refused(
        "grants to non-members",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(user(9)),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.refused(
        "grants to unknown teams",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::Team(Id([0x79; 16])),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    let past = s.time;
    s.refused(
        "an expiry in the past",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(writer.user()),
            role: StoreRoleChange::Writer,
            expires: Some(past),
        },
    );
    let expires = s.time + 25;
    s.ok(
        "an expiring writer grant",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(writer.user()),
            role: StoreRoleChange::Writer,
            expires: Some(expires),
        },
    );
    s.refused(
        "revoking an absent grant",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(admin.user()),
            role: StoreRoleChange::None,
            expires: None,
        },
    );
    s.refused(
        "removing the last store admin",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(owner.user()),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.ok(
        "time passes",
        &admin,
        Body::TeamCreate {
            team: Id([0x71; 16]),
            name: "Clock".into(),
        },
    );
    s.ok(
        "the owner leaves",
        &admin,
        Body::MemberRole {
            user: owner.user(),
            role: RoleChange::None,
        },
    );
    s.ok(
        "an org admin rescues the orphaned store",
        &admin,
        Body::StoreGrant {
            store,
            principal: Principal::User(admin.user()),
            role: StoreRoleChange::Admin,
            expires: None,
        },
    );
    s.ok(
        "revoke the reader",
        &admin,
        Body::StoreGrant {
            store,
            principal: Principal::User(reader.user()),
            role: StoreRoleChange::None,
            expires: None,
        },
    );
    s.ok("delete the store", &admin, Body::StoreDelete { store });
    s.refused(
        "a deleted store accepts no grants",
        &admin,
        Body::StoreGrant {
            store,
            principal: Principal::User(reader.user()),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.refused(
        "a deleted store cannot be deleted again",
        &admin,
        Body::StoreDelete { store },
    );
    s.refused(
        "a deleted store's identifier",
        &admin,
        Body::StoreCreate { store },
    );
    s.finish()
}

fn epochs_scenario() -> Value {
    let admin = founder();
    let mut s = Scenario::new("epochs", &admin, Settings::default());
    let owner = s.member(&admin, 2, RoleChange::Member);
    let reader = s.member(&admin, 3, RoleChange::Member);
    let auditor = s.member(&admin, 4, RoleChange::Auditor);
    let outsider = s.member(&admin, 5, RoleChange::Member);
    let browser = Dev::new(21, owner.user(), DeviceKind::Hpke);
    s.ok(
        "the owner's browser",
        &owner,
        Body::DeviceAdd {
            device: browser.record.clone(),
        },
    );
    let store = Id([0x51; 16]);
    s.ok("a store", &owner, Body::StoreCreate { store });
    s.ok(
        "a reader",
        &owner,
        Body::StoreGrant {
            store,
            principal: Principal::User(reader.user()),
            role: StoreRoleChange::Reader,
            expires: None,
        },
    );
    s.refused(
        "an epoch that skips a number",
        &owner,
        epoch_body(store, 1, vec![owner.id()], vec![]),
    );
    s.refused(
        "an outsider in the full set",
        &owner,
        epoch_body(store, 0, vec![owner.id(), outsider.id()], vec![]),
    );
    s.refused(
        "a browser in the full set",
        &owner,
        epoch_body(store, 0, vec![owner.id(), browser.id()], vec![]),
    );
    s.refused(
        "an auditor in the full set",
        &owner,
        epoch_body(store, 0, vec![auditor.id()], vec![]),
    );
    s.refused(
        "a device in both sets",
        &owner,
        epoch_body(store, 0, vec![owner.id()], vec![owner.id()]),
    );
    s.refused(
        "a reader cannot rotate",
        &reader,
        epoch_body(store, 0, vec![owner.id()], vec![]),
    );
    s.ok(
        "epoch 0",
        &owner,
        epoch_body(
            store,
            0,
            vec![owner.id(), reader.id()],
            vec![browser.id(), auditor.id(), admin.id()],
        ),
    );
    s.ok(
        "epoch 1 with fewer recipients",
        &owner,
        epoch_body(store, 1, vec![owner.id()], vec![browser.id()]),
    );
    s.ok("delete the store", &owner, Body::StoreDelete { store });
    s.refused(
        "a deleted store takes no epochs",
        &owner,
        epoch_body(store, 2, vec![owner.id()], vec![]),
    );
    s.finish()
}

fn geneses() -> Value {
    let admin = founder();
    let org = Id([0x0f; 16]);
    let good = |name: &str, settings: Settings| {
        genesis(org, name, admin.record.clone(), settings, 1_000, &admin.key).unwrap()
    };
    let mut cases = vec![
        ("a valid genesis", good("Example", Settings::default())),
        (
            "a genesis with settings",
            good(
                "Example",
                Settings {
                    device_approval: Approval::Automatic,
                    two_admin: true,
                    auto_join: true,
                    offline_reads: false,
                    pq_wrappings: false,
                },
            ),
        ),
        ("an empty name", good(" ", Settings::default())),
        (
            "a name of 201 bytes",
            good(&"x".repeat(201), Settings::default()),
        ),
    ];
    let other = Dev::new(2, user(2), DeviceKind::Age);
    let mut forged = good("Example", Settings::default());
    forged.signatures[0].signature =
        Bytes(sign(Context::LogEntry, &forged.payload.0, &other.key).unwrap());
    cases.push(("signed by another key", forged));
    let mut cosigned = good("Example", Settings::default());
    cosigned
        .add_signature(Context::LogEntry, other.id(), &other.key)
        .unwrap();
    cases.push(("a second signature", cosigned));
    let mut stranger = admin.record.clone();
    stranger.user = user(2);
    cases.push((
        "a device of someone else",
        seal_entry(
            &pasejo_protocol::log::Entry {
                org,
                seq: 0,
                prev: None,
                time: 1_000,
                author: admin.id(),
                body: Body::Genesis {
                    name: "Example".into(),
                    founder: user(1),
                    device: stranger,
                    settings: Settings::default(),
                },
            },
            &admin.key,
        )
        .unwrap(),
    ));
    cases.push((
        "a first entry that is no genesis",
        seal_entry(
            &pasejo_protocol::log::Entry {
                org,
                seq: 0,
                prev: None,
                time: 1_000,
                author: admin.id(),
                body: Body::StoreCreate {
                    store: Id([0x51; 16]),
                },
            },
            &admin.key,
        )
        .unwrap(),
    ));
    cases.push((
        "a genesis with a sequence number",
        seal_entry(
            &pasejo_protocol::log::Entry {
                org,
                seq: 1,
                prev: None,
                time: 1_000,
                author: admin.id(),
                body: Body::Genesis {
                    name: "Example".into(),
                    founder: admin.user(),
                    device: admin.record.clone(),
                    settings: Settings::default(),
                },
            },
            &admin.key,
        )
        .unwrap(),
    ));
    let mut bad_device = admin.record.clone();
    bad_device.label = String::new();
    cases.push((
        "a genesis device without a label",
        genesis(
            org,
            "Example",
            bad_device,
            Settings::default(),
            1_000,
            &admin.key,
        )
        .unwrap(),
    ));
    Value::Array(
        cases
            .into_iter()
            .map(|(name, envelope)| {
                let result = match OrgLog::genesis(envelope.clone()) {
                    Ok(_) => "ok".to_owned(),
                    Err(rejection) => rejection_code(&rejection),
                };
                json!({"name": name, "genesis": envelope, "result": result})
            })
            .collect(),
    )
}

/// A genesis founded by a browser device, as the console builds it: a classic
/// HPKE device declaring browser protection, which the console founds without
/// post-quantum wrappings, under the default settings.
fn browser_genesis() -> Value {
    let mut browser = Dev::new(21, user(1), DeviceKind::Hpke);
    browser.record.label = "Firefox".into();
    browser.record.protection = Some(Protection::Browser);
    let org = Id([0x0f; 16]);
    let envelope = genesis(
        org,
        "Example",
        browser.record.clone(),
        Settings::default(),
        1_000,
        &browser.key,
    )
    .unwrap();
    json!({
        "seed": key_json(21),
        "device": browser.record,
        "org": org,
        "name": "Example",
        "time": 1_000,
        "envelope": envelope,
    })
}

/// A store with two epochs, a chain link, a browser wrapping per epoch and
/// index versions by authorized and unauthorized authors.
fn store() -> Value {
    let admin = founder();
    let mut s = Scenario::new("store", &admin, Settings::default());
    let writer = s.member(&admin, 2, RoleChange::Member);
    let reader = s.member(&admin, 3, RoleChange::Member);
    let (hpke_private, hpke_public) = hpke_keypair();
    let browser_key = det(21);
    let browser = DeviceRecord {
        id: Id([21; 16]),
        user: admin.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: browser_key.public_key(),
        label: "Firefox".into(),
        protection: None,
        attestation: None,
    };
    s.ok(
        "the admin's browser",
        &admin,
        Body::DeviceAdd {
            device: browser.clone(),
        },
    );
    let store = Id([0x51; 16]);
    s.ok("a store", &admin, Body::StoreCreate { store });
    for (who, role) in [
        (&writer, StoreRoleChange::Writer),
        (&reader, StoreRoleChange::Reader),
    ] {
        s.ok(
            "a grant",
            &admin,
            Body::StoreGrant {
                store,
                principal: Principal::User(who.user()),
                role,
                expires: None,
            },
        );
    }
    let keys0 = EpochKeys::generate();
    let keys1 = EpochKeys::generate();
    for (epoch, keys) in [(0, &keys0), (1, &keys1)] {
        s.ok(
            "an epoch",
            &admin,
            Body::StoreEpoch {
                store,
                epoch,
                names_commit: names_commitment(store, epoch, &keys.names),
                data_commit: data_commitment(store, epoch, keys.data().unwrap()),
                full: vec![admin.id(), writer.id(), reader.id()],
                names_only: vec![browser.id],
            },
        );
    }
    let chain = seal_chain(store, 1, &keys1, &keys0).unwrap();
    let wrappings: Vec<Value> = [(0, &keys0), (1, &keys1)]
        .into_iter()
        .map(|(epoch, keys)| {
            json!({
                "epoch": epoch,
                "device": browser.id,
                "full": false,
                "ciphertext": b64(&wrap_hpke(store, epoch, browser.id, &hpke_public, &keys.names_only()).unwrap()),
            })
        })
        .collect();
    let head = s.log.head();
    let time = s.time + 5;
    let plain = IndexPlain {
        label: "Production — prod".into(),
        settings: StoreSettings::default(),
        secrets: BTreeMap::from([
            (
                "db/password".to_owned(),
                IndexEntry {
                    id: Id([0x61; 16]),
                    version: 1,
                    hash: Hash([1; 32]),
                },
            ),
            (
                "mail".to_owned(),
                IndexEntry {
                    id: Id([0x62; 16]),
                    version: 3,
                    hash: Hash([2; 32]),
                },
            ),
        ]),
        otp: BTreeMap::from([(
            "github".to_owned(),
            IndexEntry {
                id: Id([0x63; 16]),
                version: 1,
                hash: Hash([3; 32]),
            },
        )]),
        // A passkey seals the index in format 2.
        passkeys: BTreeMap::from([(
            "example".to_owned(),
            IndexEntry {
                id: Id([0x64; 16]),
                version: 1,
                hash: Hash([4; 32]),
            },
        )]),
    };
    let index = |author: &Dev, version: u64, epoch: u64, prev: Option<Hash>, keys: &EpochKeys| {
        let payload = IndexPayload {
            store,
            version,
            prev,
            merges: Vec::new(),
            epoch,
            log_head: head,
            time,
            index: Bytes(seal_index(store, epoch, version, &keys.names, &plain).unwrap()),
            lookup_hash: None,
            changed: vec![Id([0x61; 16])],
            deleted: vec![],
        };
        sign_index(&payload, author.id(), &author.key).unwrap()
    };
    let v1 = index(&writer, 1, 0, None, &keys0);
    let v2 = index(&admin, 2, 1, Some(v1.hash()), &keys1);
    let by_reader = index(&reader, 2, 1, Some(v1.hash()), &keys1);
    let unknown_epoch = index(&writer, 2, 2, Some(v1.hash()), &keys1);
    let forked = index(&writer, 2, 1, Some(Hash([9; 32])), &keys1);
    let unknown_head = {
        let mut payload: IndexPayload = v2.open().unwrap();
        payload.log_head = Hash([8; 32]);
        sign_index(&payload, admin.id(), &admin.key).unwrap()
    };
    let unsigned = {
        let mut envelope = v2.clone();
        envelope.signatures[0].signature.0[0] ^= 1;
        envelope
    };
    let pin = Pin {
        version: 1,
        hash: v1.hash(),
    };
    let checks: Vec<Value> = [
        ("version 1 by a writer", &v1, None),
        ("version 2 by the store admin", &v2, Some(pin)),
        ("version 2 by a reader", &by_reader, Some(pin)),
        ("an unknown epoch", &unknown_epoch, Some(pin)),
        ("a fork of the pinned version", &forked, Some(pin)),
        ("an unknown log head", &unknown_head, None),
        ("a bad signature", &unsigned, None),
        (
            "version 1 against a pin of version 2",
            &v1,
            Some(Pin {
                version: 2,
                hash: v2.hash(),
            }),
        ),
    ]
    .into_iter()
    .map(|(name, envelope, pin)| {
        let result = s
            .log
            .check_index(envelope)
            .and_then(|payload| check_chain(envelope, &payload, store, pin).map(|()| payload));
        json!({
            "name": name,
            "index": envelope,
            "pin": pin,
            "result": match result {
                Ok(_) => "ok".to_owned(),
                Err(error) => error_code(&error),
            },
        })
    })
    .collect();
    json!({
        "log": s.finish(),
        "store": store,
        "browser": {
            "id": browser.id,
            "signing_seed": key_json(21),
            "hpke_private": b64(&hpke_private),
            "hpke_public": b64(&hpke_public),
        },
        "names_keys": [b64(&keys0.names.0), b64(&keys1.names.0)],
        "keys": {
            "wrappings": wrappings,
            "chain": [ChainLink {
                epoch: 1,
                prev_names: Bytes(chain.prev_names),
                prev_data: Bytes(chain.prev_data),
            }],
        },
        "index_plain": plain,
        "checks": checks,
    })
}

fn audit_event(seq: u64, prev: Hash, detail: Option<&str>, org: Option<Id>) -> AuditEvent {
    let mut event = AuditEvent {
        seq,
        time: 1_700_000_000_000 + seq,
        org,
        actor_user: seq.is_multiple_of(2).then_some(user(1)),
        actor_device: seq.is_multiple_of(3).then_some(Id([1; 16])),
        session_kind: Some("person".into()),
        ip: Some("2001:db8::1".into()),
        user_agent: (seq % 2 == 1).then(|| "pasejo/1.0 (Linux)".into()),
        action: "object.read".into(),
        store: Some(Id([0x51; 16])),
        object: Some(Id([0x61; 16])),
        version: Some(seq),
        outcome: "ok".into(),
        detail: detail.map(str::to_owned),
        prev_hash: prev,
        hash: Hash::default(),
    };
    event.hash = event.compute_hash();
    event
}

/// The audit chain of a user's account: events outside organizations and a
/// checkpoint that names the chain instead of an organization.
fn account_audit(server: &Det) -> Value {
    let user = user(1);
    let mut events = Vec::new();
    let mut prev = Hash([0; 32]);
    for (offset, (action, detail)) in [
        ("auth.device", None),
        ("auth.session", Some("person")),
        ("audit.read", Some("2 events")),
    ]
    .into_iter()
    .enumerate()
    {
        let mut event = audit_event(offset as u64 + 1, prev, detail, None);
        event.actor_user = Some(user);
        event.action = action.into();
        event.store = None;
        event.object = None;
        event.version = None;
        event.hash = event.compute_hash();
        prev = event.hash;
        events.push(event);
    }
    let payload = CheckpointPayload {
        chain: Some(format!("account:{user}")),
        org: None,
        seq: events.len() as u64,
        hash: prev,
        log_head: None,
        time: 1_700_000_000_100,
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    json!({
        "user": user,
        "events": events,
        "checkpoint": Checkpoint {
            payload: Bytes(payload_bytes.clone()),
            server_signature: Bytes(sign(Context::Checkpoint, &payload_bytes, server).unwrap()),
            cosignatures: Vec::new(),
        },
        "checkpoint_payload": payload,
    })
}

fn audit() -> Value {
    let server = det(0x5e);
    let founder = founder();
    let org = Some(Id([0x0f; 16]));
    let start = Hash([0; 32]);
    let details = [
        None,
        Some("tenant team-a/prod"),
        Some("quote \" backslash \\ slash / tab \t newline \n"),
        Some("controls \u{1} \u{1f} \u{7f} \u{85}"),
        Some("unicode ü ß 東京 🙂 \u{2028}"),
        Some(""),
    ];
    let mut events = Vec::new();
    let mut prev = start;
    for (offset, detail) in details.iter().enumerate() {
        let event = audit_event(offset as u64 + 1, prev, *detail, org);
        prev = event.hash;
        events.push(event);
    }
    let payload = CheckpointPayload {
        chain: None,
        org,
        seq: events.len() as u64,
        hash: prev,
        log_head: Some(Hash([4; 32])),
        time: 1_700_000_000_100,
    };
    let payload_bytes = serde_json::to_vec(&payload).unwrap();
    let checkpoint = Checkpoint {
        payload: Bytes(payload_bytes.clone()),
        server_signature: Bytes(sign(Context::Checkpoint, &payload_bytes, &server).unwrap()),
        cosignatures: vec![Signature {
            device: founder.id(),
            signature: Bytes(sign(Context::Checkpoint, &payload_bytes, &founder.key).unwrap()),
        }],
    };
    json!({
        "start": start,
        "first_seq": 1,
        "events": events,
        "server_key": json!(server.public_key()),
        "checkpoint": checkpoint,
        "checkpoint_payload": payload,
        "cosigner": {"device": founder.id(), "key": founder.record.signing_key},
        "account": account_audit(&server),
    })
}

fn tree_leaves() -> Vec<TreeLeaf> {
    let mut leaves = vec![
        TreeLeaf {
            chain: "server".into(),
            seq: 41,
            hash: Hash([0x41; 32]),
        },
        TreeLeaf {
            chain: format!("account:{}", Id([0xa1; 16])),
            seq: 3,
            hash: Hash([0x03; 32]),
        },
        TreeLeaf {
            chain: format!("account:{}", Id([0xa2; 16])),
            seq: 1,
            hash: Hash([0x01; 32]),
        },
        TreeLeaf {
            chain: Id([0x0f; 16]).to_string(),
            seq: 6,
            hash: Hash([0x06; 32]),
        },
        TreeLeaf {
            chain: Id([0x1f; 16]).to_string(),
            seq: 1_000_000_007,
            hash: Hash([0xff; 32]),
        },
    ];
    leaves.sort_by(|a, b| a.chain.cmp(&b.chain));
    leaves
}

fn tree_head(server: &Det, payload: &TreeHeadPayload) -> TreeHead {
    let bytes = serde_json::to_vec(payload).unwrap();
    TreeHead {
        signature: Bytes(sign(Context::TreeHead, &bytes, server).unwrap()),
        payload: Bytes(bytes),
    }
}

/// Merkle roots and inclusion proofs over chain heads, signed tree heads
/// linked by `prev`, and anchor checks with their verdicts.
fn tree() -> Value {
    let server = det(0x7e);
    let leaves = tree_leaves();
    let roots: Vec<Value> = (1..=leaves.len())
        .map(|size| json!({"size": size, "root": root(&leaves[..size])}))
        .collect();
    let proofs: Vec<InclusionProof> = (0..leaves.len())
        .map(|index| prove(&leaves, index).unwrap())
        .collect();
    let first = tree_head(
        &server,
        &TreeHeadPayload {
            seq: 1,
            time: 1_700_000_000_000,
            size: leaves.len() as u64,
            root: root(&leaves),
            prev: Hash::default(),
        },
    );
    let mut moved = leaves.clone();
    moved[0].seq = 7;
    moved[0].hash = Hash([0x07; 32]);
    let second = tree_head(
        &server,
        &TreeHeadPayload {
            seq: 2,
            time: 1_700_000_060_000,
            size: moved.len() as u64,
            root: root(&moved),
            prev: first.digest(),
        },
    );
    let mut rolled = leaves.clone();
    rolled[0].seq = 5;
    rolled[0].hash = Hash([0x05; 32]);
    let rollback = tree_head(
        &server,
        &TreeHeadPayload {
            seq: 2,
            time: 1_700_000_060_000,
            size: rolled.len() as u64,
            root: root(&rolled),
            prev: first.digest(),
        },
    );
    let mut dropped = leaves.clone();
    dropped.remove(0);
    let omission = tree_head(
        &server,
        &TreeHeadPayload {
            seq: 2,
            time: 1_700_000_060_000,
            size: dropped.len() as u64,
            root: root(&dropped),
            prev: first.digest(),
        },
    );
    let unlinked = tree_head(
        &server,
        &TreeHeadPayload {
            seq: 2,
            time: 1_700_000_060_000,
            size: moved.len() as u64,
            root: root(&moved),
            prev: Hash::default(),
        },
    );
    // The organization chain sorts first.
    let chain = leaves[0].chain.clone();
    let pin = TreePin {
        tree: 1,
        digest: first.digest(),
        leaf: Some((leaves[0].seq, leaves[0].hash)),
    };
    let mut forged = prove(&moved, 0).unwrap();
    forged.path[0] = Hash([0xee; 32]);
    let cases = [
        ("first sight", None, vec![first.clone()], prove(&leaves, 0)),
        (
            "moved forward",
            Some(&pin),
            vec![second.clone()],
            prove(&moved, 0),
        ),
        (
            "the pinned head again",
            Some(&pin),
            vec![first.clone()],
            prove(&leaves, 0),
        ),
        ("a rollback", Some(&pin), vec![rollback], prove(&rolled, 0)),
        ("an omitted chain", Some(&pin), vec![omission.clone()], None),
        (
            "another chain's proof",
            Some(&pin),
            vec![omission],
            prove(&dropped, 0),
        ),
        (
            "an unlinked head",
            Some(&pin),
            vec![unlinked],
            prove(&moved, 0),
        ),
        ("a forged proof", Some(&pin), vec![second], Some(forged)),
        ("withheld heads", Some(&pin), vec![], None),
        ("a young chain", None, vec![first], None),
    ];
    let anchors: Vec<Value> = cases
        .into_iter()
        .map(|(name, pin, heads, proof)| {
            let verdict =
                match check_anchor(&chain, &server.public_key(), pin, &heads, proof.as_ref()) {
                    Ok(anchor) => json!({"ok": anchor.pin}),
                    Err(error) => json!({"error": error_code(&error)}),
                };
            json!({"name": name, "pin": pin, "heads": heads, "proof": proof, "verdict": verdict})
        })
        .collect();
    json!({
        "server_key": json!(server.public_key()),
        "chain": chain,
        "leaves": leaves,
        "leaf_hashes": leaves.iter().map(TreeLeaf::hash).collect::<Vec<_>>(),
        "roots": roots,
        "proofs": proofs,
        "anchors": anchors,
    })
}

fn request() -> Value {
    let key = det(21);
    let body = br#"{"objects":[]}"#;
    let token = "token-value";
    let nonce = b64(&[7; 16]);
    let message = message(
        "post",
        "/v1/orgs/0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f/log?since=3",
        1_700_000_000_000,
        &nonce,
        body,
        token,
    );
    json!({
        "seed": key_json(21),
        "method": "post",
        "path": "/v1/orgs/0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f/log?since=3",
        "timestamp": 1_700_000_000_000_u64,
        "nonce": nonce,
        "body": b64(body),
        "token": token,
        "message": b64(&message),
        "signature": b64(&sign(Context::Request, &message, &key).unwrap()),
    })
}

fn claim() -> Value {
    let key = det(21);
    let claim = TokenClaim {
        purpose: "web".into(),
        value: String::new(),
        signing_key: key.public_key(),
        time: 1_700_000_000_000,
        org: None,
    };
    json!({
        "seed": key_json(21),
        "device": Id([21; 16]),
        "claim": claim,
        "envelope": Envelope::seal(Context::Token, &claim, Id([21; 16]), &key).unwrap(),
    })
}

fn padding() -> Value {
    Value::Array(
        [
            0_u64,
            1,
            2,
            3,
            4,
            5,
            7,
            8,
            9,
            15,
            16,
            17,
            31,
            32,
            33,
            63,
            64,
            65,
            100,
            255,
            256,
            257,
            1000,
            1023,
            1024,
            1025,
            4096,
            65_535,
            65_536,
            65_537,
            1_000_000,
            4_294_967_295,
        ]
        .into_iter()
        .map(|length| json!([length, padme(length).unwrap()]))
        .collect(),
    )
}

fn derive_vectors() -> Value {
    let ikm = Key([0x33; 32]);
    let store = Id([0x51; 16]);
    let names = Key([0x44; 32]);
    json!({
        "ikm": b64(&ikm.0),
        "store": store,
        "derived": [
            {"info": b64(b"pasejo index v1"), "okm": b64(&derive(&ikm, store, b"pasejo index v1").0)},
            {"info": b64(b"pasejo previous names v1"), "okm": b64(&derive(&ikm, store, b"pasejo previous names v1").0)},
            {"info": b64(&[]), "okm": b64(&derive(&ikm, store, &[]).0)},
        ],
        "names_key": b64(&names.0),
        "names_commitment": names_commitment(store, 7, &names),
        "data_commitment": data_commitment(store, 7, &names),
    })
}

/// A random generator that counts up from a start byte, so the HPKE
/// ephemeral key is reproducible.
struct Counting(u8);

impl RngCore for Counting {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for byte in dest {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for Counting {}

fn hpke_wrapped(start: u8, public: &[u8; 32], names: &Key) -> Vec<u8> {
    let keys = EpochKeys {
        names: names.clone(),
        data: None,
    };
    wrap_hpke_with_rng(
        Id([0x51; 16]),
        3,
        Id([21; 16]),
        public,
        &keys,
        &mut Counting(start),
    )
    .unwrap()
}

fn hpke_vectors() -> Value {
    let (private, public) = hpke_keypair();
    let names = Key([0x44; 32]);
    let ikm: Vec<u8> = (0..32).map(|offset| 0x42_u8.wrapping_add(offset)).collect();
    json!({
        "private": b64(&private),
        "public": b64(&public),
        "store": Id([0x51; 16]),
        "epoch": 3,
        "device": Id([21; 16]),
        "names_key": b64(&names.0),
        "ikm": b64(&ikm),
        "wrapped": b64(&hpke_wrapped(0x42, &public, &names)),
    })
}

/// The `Counting` generator behind the `rand_core` 0.10 traits HPKE takes.
struct Counting10(Counting);

impl hpke::rand_core::TryRng for Counting10 {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_u32())
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64())
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dst);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for Counting10 {}

const XWING_SEED: [u8; 32] = [0x61; 32];
const XWING_STORE: Id = Id([0x52; 16]);
const XWING_EPOCH: u64 = 4;
const XWING_DEVICE: Id = Id([22; 16]);

/// The two halves of an X-Wing seed as section 5.2 of
/// draft-connolly-cfrg-xwing-kem-11 expands them: the 64-byte ML-KEM-768
/// seed and the X25519 secret.
fn xwing_expand(seed: &[u8; 32]) -> ([u8; 64], [u8; 32]) {
    use shake::{ExtendableOutput, Update, XofReader};
    let mut shake = shake::Shake256::default();
    shake.update(seed);
    let mut reader = shake.finalize_xof();
    let mut mlkem = [0u8; 64];
    let mut x25519 = [0u8; 32];
    reader.read(&mut mlkem);
    reader.read(&mut x25519);
    (mlkem, x25519)
}

fn xwing_public(seed: &[u8; 32]) -> Vec<u8> {
    use hpke::{Deserializable, Kem, Serializable};
    let private = <hpke::kem::XWingRejectNonContrib as Kem>::PrivateKey::from_bytes(seed).unwrap();
    hpke::kem::XWingRejectNonContrib::sk_to_pk(&private)
        .to_bytes()
        .to_vec()
}

fn xwing_wrapped(public: &[u8], names: &Key) -> Vec<u8> {
    let keys = EpochKeys {
        names: names.clone(),
        data: None,
    };
    wrap_hpke_with_rng(
        XWING_STORE,
        XWING_EPOCH,
        XWING_DEVICE,
        public,
        &keys,
        &mut Counting(0x24),
    )
    .unwrap()
}

/// An X-Wing wrapping that carries a data key as well, which `wrap_hpke`
/// refuses to build and every browser must refuse to open.
fn xwing_wrapped_with_data_key(public: &[u8], names: &Key, data: &Key) -> Vec<u8> {
    use hpke::{Deserializable, Serializable};
    let plain = json!({
        "store": XWING_STORE,
        "epoch": XWING_EPOCH,
        "names_key": b64(&names.0),
        "data_key": b64(&data.0),
    });
    let aad = [
        XWING_STORE.as_bytes().as_slice(),
        &XWING_EPOCH.to_be_bytes(),
        XWING_DEVICE.as_bytes(),
    ]
    .concat();
    let recipient =
        <hpke::kem::XWingRejectNonContrib as hpke::Kem>::PublicKey::from_bytes(public).unwrap();
    let (encapped, ciphertext) = hpke::single_shot_seal_with_rng::<
        hpke::aead::AesGcm256,
        hpke::kdf::HkdfSha256,
        hpke::kem::XWingRejectNonContrib,
    >(
        &hpke::OpModeS::Base,
        &recipient,
        b"pasejo wrapping v2",
        &serde_json::to_vec(&plain).unwrap(),
        &aad,
        &mut Counting10(Counting(0x35)),
    )
    .unwrap();
    [
        b"pasejo wrapping v2\n".as_slice(),
        &encapped.to_bytes(),
        &ciphertext,
    ]
    .concat()
}

/// An X-Wing browser key and wrappings to it. The key is given as its
/// 32-byte seed and as the split halves a browser holds (the ML-KEM seed
/// and the X25519 secret), expanded from that seed, so the browser's split
/// key is the draft's key.
fn xwing_vectors() -> Value {
    let (mlkem, x25519) = xwing_expand(&XWING_SEED);
    let public = xwing_public(&XWING_SEED);
    let names = Key([0x45; 32]);
    json!({
        "seed": b64(&XWING_SEED),
        "mlkem_seed": b64(&mlkem),
        "x25519_private": b64(&x25519),
        "public": b64(&public),
        "store": XWING_STORE,
        "epoch": XWING_EPOCH,
        "device": XWING_DEVICE,
        "names_key": b64(&names.0),
        "wrapped": b64(&xwing_wrapped(&public, &names)),
        "with_data_key": b64(&xwing_wrapped_with_data_key(&public, &names, &Key([0x46; 32]))),
    })
}

/// The organization the approval link of the fingerprint vectors names.
const APPROVAL_ORG: Id = Id([0x5a; 16]);

/// Seeds a device whose approval code holds both a `0` and a `1`, the
/// characters people type as `O`, `I` and `L`.
const LOOKALIKE_SEED: u8 = 5;

fn fingerprints() -> Value {
    let device = Dev::new(LOOKALIKE_SEED, user(1), DeviceKind::Age).record;
    let hash = Hash([0xab; 32]);
    json!({
        "device": device,
        "fingerprint": device.fingerprint(),
        "digest": device.digest(),
        "digest_text": digest_text(&device.digest()),
        "approval_code": device.approval_code(),
        "approval_org": APPROVAL_ORG,
        "approval_link": ApprovalLink::for_record(APPROVAL_ORG, &device).to_string(),
        "genesis": hash,
        "org_fingerprint": org_fingerprint(&hash),
        "recovery": RECOVERY,
        "recovery_id": recovery_id(RECOVERY),
    })
}

fn generate() -> Value {
    json!({
        "scenarios": [
            roles_scenario(),
            devices_scenario(),
            signatures_scenario(),
            two_admin_scenario(),
            recovery_scenario(),
            teams_scenario(),
            stores_scenario(),
            epochs_scenario(),
            policies_scenario(),
            paper_scenario(),
            spiffe_scenario(),
            post_quantum_scenario(),
        ],
        "policy": policy_vectors(),
        "founding_settings": Settings::founding(),
        "geneses": geneses(),
        "browser_genesis": browser_genesis(),
        "store": store(),
        "audit": audit(),
        "tree": tree(),
        "request": request(),
        "claim": claim(),
        "padding": padding(),
        "derive": derive_vectors(),
        "hpke": hpke_vectors(),
        "xwing": xwing_vectors(),
        "fingerprints": fingerprints(),
        "attestation": attestation_vectors(),
        "composite": composite_vectors(),
    })
}

/// Seconds since the Unix epoch at which the attestation vectors are
/// checked: 2026-11-29.
const ATTESTATION_NOW: u64 = 1_795_910_400;

/// Devices against attestation requirements, with the shortfall each
/// meets: Android chains of the right and of other keys, software keys,
/// boots, X-Wing keys with and without their binding, YubiKey PIV chains, a
/// machine and an expired chain.
fn attestation_vectors() -> Value {
    use p256::elliptic_curve::sec1::ToEncodedPoint as _;
    use pasejo_protocol::attestation::requirement::xwing_challenge;
    use pasejo_protocol::attestation::testing::{
        Authority, Description, LeafKey, hybrid_recipient,
    };
    use pasejo_protocol::attestation::{BootState, DeviceAttestation, SecurityLevel, hex};
    use pasejo_protocol::device::{agreement_key, xwing_halves};

    const DAY: u64 = 86_400;
    let now = ATTESTATION_NOW;
    let authority = Authority::new();
    let mut seed = 40u8;
    let mut person = |protection: Option<Protection>| {
        seed += 1;
        let signing = det(seed);
        let agreement = [seed.wrapping_add(100); 32];
        DeviceRecord {
            id: Id([seed; 16]),
            user: Id([1; 16]),
            kind: DeviceKind::Age,
            recipient: bech32::encode::<bech32::Bech32>(
                bech32::Hrp::parse("age").unwrap(),
                &agreement,
            )
            .unwrap(),
            signing_key: signing.public_key(),
            label: format!("device {seed}"),
            protection,
            attestation: None,
        }
    };
    let android = |record: &DeviceRecord, description: &Description, from: u64, until: u64| {
        let agreement = agreement_key(record.kind, &record.recipient)
            .or_else(|| xwing_halves(record.kind, &record.recipient).map(|(_, pk_x)| pk_x))
            .unwrap();
        DeviceAttestation {
            platform: "android".into(),
            signing: authority.chain(
                LeafKey::P384(record.signing_key.ecdsa_half().unwrap().try_into().unwrap()),
                description,
                from,
                until,
            ),
            agreement: authority.chain(LeafKey::X25519(agreement), description, from, until),
        }
    };
    let grapheneos = vec![9u8; 32];
    let self_signed = Description {
        boot: Some((grapheneos.clone(), true, BootState::SelfSigned)),
        ..Description::verified()
    };
    let software = Description {
        security: SecurityLevel::Software,
        origin: 0,
        boot: None,
        ..Description::verified()
    };
    let mut cases = Vec::new();
    let mut case =
        |name: &str, record: &DeviceRecord, required: &str, boot_keys: Value, expected: Value| {
            cases.push(json!({
                "name": name,
                "record": record,
                "attestation_required": required,
                "attestation_boot_keys": boot_keys,
                "expected": expected,
            }));
        };

    let mut phone = person(Some(Protection::Hardware));
    phone.attestation = Some(android(
        &phone,
        &Description::verified(),
        now - DAY,
        now + DAY,
    ));
    case(
        "a verified phone under none",
        &phone,
        "none",
        Value::Null,
        Value::Null,
    );
    case(
        "a verified phone under hardware",
        &phone,
        "hardware",
        Value::Null,
        Value::Null,
    );
    case(
        "a verified phone under verified_boot",
        &phone,
        "verified_boot",
        Value::Null,
        Value::Null,
    );

    let mut graphene = person(Some(Protection::Hardware));
    graphene.attestation = Some(android(&graphene, &self_signed, now - DAY, now + DAY));
    case(
        "a self-signed boot without its key",
        &graphene,
        "verified_boot",
        json!(["0".repeat(64)]),
        json!("boot"),
    );
    case(
        "a self-signed boot with its key",
        &graphene,
        "verified_boot",
        json!([hex(&grapheneos)]),
        Value::Null,
    );
    case(
        "a self-signed boot under hardware",
        &graphene,
        "hardware",
        Value::Null,
        Value::Null,
    );

    let mut soft = person(Some(Protection::Hardware));
    soft.attestation = Some(android(&soft, &software, now - DAY, now + DAY));
    case(
        "software keys",
        &soft,
        "hardware",
        Value::Null,
        json!("software"),
    );

    let other = person(None);
    let mut foreign = person(Some(Protection::Hardware));
    foreign.attestation = Some(android(
        &other,
        &Description::verified(),
        now - DAY,
        now + DAY,
    ));
    case(
        "another device's chains",
        &foreign,
        "hardware",
        Value::Null,
        json!("foreign"),
    );

    let bare = person(Some(Protection::Hardware));
    case(
        "no attestation",
        &bare,
        "hardware",
        Value::Null,
        json!("missing"),
    );
    let machine = person(Some(Protection::Machine));
    case(
        "a machine without attestation",
        &machine,
        "verified_boot",
        Value::Null,
        Value::Null,
    );

    let mut expired = person(Some(Protection::Hardware));
    expired.attestation = Some(android(
        &expired,
        &Description::verified(),
        now - 3 * DAY,
        now - DAY,
    ));
    case(
        "an expired chain",
        &expired,
        "hardware",
        Value::Null,
        json!("invalid"),
    );

    let bound = |record: &DeviceRecord| Description {
        challenge: xwing_challenge(&xwing_halves(record.kind, &record.recipient).unwrap().0)
            .to_vec(),
        ..Description::verified()
    };
    let mut xwing = person(Some(Protection::Hardware));
    xwing.recipient = age::pq::Identity::generate().to_public().to_string();
    let mut other = xwing.clone();
    other.recipient = age::pq::Identity::generate().to_public().to_string();
    let challenge = bound(&xwing);
    xwing.attestation = Some(android(&xwing, &challenge, now - DAY, now + DAY));
    case(
        "an X-Wing phone with a bound challenge",
        &xwing,
        "hardware",
        Value::Null,
        Value::Null,
    );
    xwing.attestation = Some(android(
        &xwing,
        &Description::verified(),
        now - DAY,
        now + DAY,
    ));
    case(
        "an X-Wing phone with an unbound challenge",
        &xwing,
        "hardware",
        Value::Null,
        json!("unbound"),
    );
    xwing.attestation = Some(android(&other, &challenge, now - DAY, now + DAY));
    case(
        "an X-Wing phone attesting another X25519 key",
        &xwing,
        "hardware",
        Value::Null,
        json!("foreign"),
    );
    let mut hpke = person(Some(Protection::Hardware));
    hpke.kind = DeviceKind::Hpke;
    hpke.recipient = b64(&[[11; 1184].as_slice(), &[12; 32]].concat());
    hpke.attestation = Some(android(&hpke, &bound(&hpke), now - DAY, now + DAY));
    case(
        "an X-Wing HPKE device with a bound challenge",
        &hpke,
        "hardware",
        Value::Null,
        Value::Null,
    );

    let yubikey_key = |seed: u8| {
        p256::PublicKey::from(
            p256::ecdsa::SigningKey::from_slice(&[seed; 32])
                .unwrap()
                .verifying_key(),
        )
    };
    let mut cli = person(None);
    let key = yubikey_key(7);
    cli.recipient = bech32::encode::<bech32::Bech32>(
        bech32::Hrp::parse("age1yubikey").unwrap(),
        key.to_encoded_point(true).as_bytes(),
    )
    .unwrap();
    let piv = |key: &p256::PublicKey| DeviceAttestation {
        platform: "yubikey-piv".into(),
        signing: Vec::new(),
        agreement: authority.piv_chain(key, now - DAY, now + DAY),
    };
    cli.attestation = Some(piv(&key));
    case(
        "a YubiKey under hardware",
        &cli,
        "hardware",
        Value::Null,
        Value::Null,
    );
    case(
        "a YubiKey under verified_boot",
        &cli,
        "verified_boot",
        Value::Null,
        json!("boot"),
    );
    cli.attestation = Some(piv(&yubikey_key(8)));
    case(
        "another YubiKey's key",
        &cli,
        "hardware",
        Value::Null,
        json!("foreign"),
    );

    let mut tagged = person(None);
    tagged.recipient = bech32::encode::<bech32::Bech32>(
        bech32::Hrp::parse("age1tag").unwrap(),
        key.to_encoded_point(true).as_bytes(),
    )
    .unwrap();
    tagged.attestation = Some(piv(&key));
    case(
        "a YubiKey with a tagged recipient under hardware",
        &tagged,
        "hardware",
        Value::Null,
        Value::Null,
    );

    let mut hybrid = person(None);
    hybrid.recipient = hybrid_recipient(&[13; 1184], &key);
    hybrid.attestation = Some(piv(&key));
    case(
        "a post-quantum YubiKey under hardware",
        &hybrid,
        "hardware",
        Value::Null,
        Value::Null,
    );
    case(
        "a post-quantum YubiKey under verified_boot",
        &hybrid,
        "verified_boot",
        Value::Null,
        json!("boot"),
    );
    hybrid.attestation = Some(piv(&yubikey_key(8)));
    case(
        "a post-quantum YubiKey attesting another P-256 key",
        &hybrid,
        "hardware",
        Value::Null,
        json!("foreign"),
    );
    let chain = |leaf| authority.chain(leaf, &Description::verified(), now - DAY, now + DAY);
    hybrid.attestation = Some(DeviceAttestation {
        platform: "android".into(),
        signing: chain(LeafKey::P384(
            hybrid.signing_key.ecdsa_half().unwrap().try_into().unwrap(),
        )),
        agreement: chain(LeafKey::P256(
            key.to_encoded_point(false).as_bytes().try_into().unwrap(),
        )),
    });
    case(
        "an Android chain over a post-quantum YubiKey's P-256 key",
        &hybrid,
        "hardware",
        Value::Null,
        json!("foreign"),
    );

    json!({
        "now": now,
        "google": [STANDARD.encode(authority.root())],
        "yubico": [STANDARD.encode(authority.root())],
        "cases": cases,
    })
}

// ---------------------------------------------------------------------------
// Verification

fn replay(scenario: &Value) -> OrgLog {
    let mut log = OrgLog::genesis(envelope(&scenario["genesis"])).unwrap();
    for step in scenario["steps"].as_array().unwrap() {
        let result = match log.append(envelope(&step["envelope"])) {
            Ok(_) => "ok".to_owned(),
            Err(rejection) => rejection_code(&rejection),
        };
        assert_eq!(
            result.as_str(),
            step["result"].as_str().unwrap(),
            "{}: {}",
            scenario["name"],
            step["note"]
        );
    }
    log
}

fn verify_scenarios(scenarios: &Value) {
    let scenarios = scenarios.as_array().unwrap();
    assert_eq!(scenarios.len(), 12);
    for scenario in scenarios {
        let log = replay(scenario);
        assert_eq!(
            summary(log.state()),
            scenario["state"],
            "{}",
            scenario["name"]
        );
        assert_eq!(
            policy_summary(&Policy::from_log(&log)),
            scenario["policy"],
            "{}",
            scenario["name"]
        );
        let rejected = scenario["steps"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|step| step["result"] != "ok")
            .count();
        assert!(rejected > 0, "{} rejects something", scenario["name"]);
    }
}

fn verify_geneses(cases: &Value) {
    for case in cases.as_array().unwrap() {
        let result = match OrgLog::genesis(envelope(&case["genesis"])) {
            Ok(_) => "ok".to_owned(),
            Err(rejection) => rejection_code(&rejection),
        };
        assert_eq!(
            result.as_str(),
            case["result"].as_str().unwrap(),
            "{}",
            case["name"]
        );
    }
}

fn verify_browser_genesis(vectors: &Value) {
    let key = key_from(&vectors["seed"]);
    let device: DeviceRecord = serde_json::from_value(vectors["device"].clone()).unwrap();
    assert_eq!(device.kind, DeviceKind::Hpke);
    let sealed = genesis(
        id(&vectors["org"]),
        vectors["name"].as_str().unwrap(),
        device,
        Settings::default(),
        vectors["time"].as_u64().unwrap(),
        &key,
    )
    .unwrap();
    assert_eq!(serde_json::to_value(&sealed).unwrap(), vectors["envelope"]);
    OrgLog::genesis(sealed).unwrap();
}

fn verify_store(vectors: &Value) {
    let log = replay(&vectors["log"]);
    let store = id(&vectors["store"]);
    let browser = id(&vectors["browser"]["id"]);
    let private = key32(&vectors["browser"]["hpke_private"]);
    let mut names = Vec::new();
    for wrapping in vectors["keys"]["wrappings"].as_array().unwrap() {
        let epoch = wrapping["epoch"].as_u64().unwrap();
        let keys = unwrap_hpke(
            store,
            epoch,
            browser,
            &private,
            &bytes(&wrapping["ciphertext"]),
        )
        .unwrap();
        let record = log.epoch(store, epoch).unwrap();
        assert_eq!(
            names_commitment(store, epoch, &keys.names),
            record.names_commit
        );
        assert!(keys.data.is_none());
        names.push(keys.names);
    }
    for (index, key) in names.iter().enumerate() {
        assert_eq!(b64(&key.0), vectors["names_keys"][index].as_str().unwrap());
    }
    let link = &vectors["keys"]["chain"][0];
    let previous = open_chain(
        store,
        1,
        &EpochKeys {
            names: names[1].clone(),
            data: None,
        },
        &pasejo_protocol::crypto::Chain {
            prev_names: bytes(&link["prev_names"]),
            prev_data: bytes(&link["prev_data"]),
        },
    )
    .unwrap();
    assert_eq!(previous.names, names[0]);
    let plain: IndexPlain = serde_json::from_value(vectors["index_plain"].clone()).unwrap();
    for check in vectors["checks"].as_array().unwrap() {
        let index = envelope(&check["index"]);
        let pin: Option<Pin> = serde_json::from_value(check["pin"].clone()).unwrap();
        let result = log
            .check_index(&index)
            .and_then(|payload| check_chain(&index, &payload, store, pin).map(|()| payload));
        match (&result, check["result"].as_str().unwrap()) {
            (Ok(payload), "ok") => {
                let key = &names[usize::try_from(payload.epoch).unwrap()];
                let opened =
                    open_index(store, payload.epoch, payload.version, key, &payload.index.0)
                        .unwrap();
                assert_eq!(opened, plain);
            }
            (Err(error), expected) => assert_eq!(error_code(error), expected, "{}", check["name"]),
            (Ok(_), expected) => panic!("{}: accepted, expected {expected}", check["name"]),
        }
    }
}

fn verify_audit(vectors: &Value) {
    let events: Vec<AuditEvent> = serde_json::from_value(vectors["events"].clone()).unwrap();
    let start: Hash = serde_json::from_value(vectors["start"].clone()).unwrap();
    let end = verify_chain(start, 1, &events).unwrap();
    let checkpoint: Checkpoint = serde_json::from_value(vectors["checkpoint"].clone()).unwrap();
    let payload = checkpoint
        .verify_server(&public_key(&vectors["server_key"]))
        .unwrap();
    assert_eq!(payload.hash, end);
    assert_eq!(
        serde_json::to_value(&payload).unwrap(),
        vectors["checkpoint_payload"]
    );
    checkpoint
        .verify_cosignature(
            id(&vectors["cosigner"]["device"]),
            &public_key(&vectors["cosigner"]["key"]),
        )
        .unwrap();
    verify_account_audit(&vectors["account"], &public_key(&vectors["server_key"]));
}

fn verify_account_audit(vectors: &Value, server_key: &PublicKey) {
    let user = id(&vectors["user"]);
    let events: Vec<AuditEvent> = serde_json::from_value(vectors["events"].clone()).unwrap();
    let end = verify_chain(Hash([0; 32]), 1, &events).unwrap();
    let checkpoint: Checkpoint = serde_json::from_value(vectors["checkpoint"].clone()).unwrap();
    let payload = checkpoint.verify_server(server_key).unwrap();
    assert_eq!(payload.hash, end);
    assert_eq!(
        serde_json::to_value(&payload).unwrap(),
        vectors["checkpoint_payload"]
    );
    let seq = events.len() as u64;
    Chain::Account(user)
        .check_payload(seq, &payload, None)
        .unwrap();
    Chain::Account(Id([0xff; 16]))
        .check_payload(seq, &payload, None)
        .unwrap_err();
}

fn verify_tree(vectors: &Value) {
    let leaves: Vec<TreeLeaf> = serde_json::from_value(vectors["leaves"].clone()).unwrap();
    let hashes: Vec<Hash> = serde_json::from_value(vectors["leaf_hashes"].clone()).unwrap();
    assert_eq!(
        leaves.iter().map(TreeLeaf::hash).collect::<Vec<_>>(),
        hashes
    );
    for entry in vectors["roots"].as_array().unwrap() {
        let size = usize::try_from(entry["size"].as_u64().unwrap()).unwrap();
        assert_eq!(
            serde_json::to_value(root(&leaves[..size])).unwrap(),
            entry["root"]
        );
    }
    let top = root(&leaves);
    let proofs: Vec<InclusionProof> = serde_json::from_value(vectors["proofs"].clone()).unwrap();
    for (index, proof) in proofs.iter().enumerate() {
        assert_eq!(proof, &prove(&leaves, index).unwrap());
        verify_inclusion(proof, leaves.len() as u64, &top).unwrap();
    }
    let key = public_key(&vectors["server_key"]);
    let chain = vectors["chain"].as_str().unwrap();
    for case in vectors["anchors"].as_array().unwrap() {
        let pin: Option<TreePin> = serde_json::from_value(case["pin"].clone()).unwrap();
        let heads: Vec<TreeHead> = serde_json::from_value(case["heads"].clone()).unwrap();
        let proof: Option<InclusionProof> = serde_json::from_value(case["proof"].clone()).unwrap();
        let verdict = match check_anchor(chain, &key, pin.as_ref(), &heads, proof.as_ref()) {
            Ok(anchor) => json!({"ok": anchor.pin}),
            Err(error) => json!({"error": error_code(&error)}),
        };
        assert_eq!(verdict, case["verdict"], "{}", case["name"]);
        let name = case["name"].as_str().unwrap();
        let accepted = [
            "first sight",
            "moved forward",
            "the pinned head again",
            "a young chain",
        ];
        assert_eq!(
            verdict.get("ok").is_some(),
            accepted.contains(&name),
            "{name}: {verdict}"
        );
    }
}

fn verify_request(vectors: &Value) {
    let built = message(
        vectors["method"].as_str().unwrap(),
        vectors["path"].as_str().unwrap(),
        vectors["timestamp"].as_u64().unwrap(),
        vectors["nonce"].as_str().unwrap(),
        &bytes(&vectors["body"]),
        vectors["token"].as_str().unwrap(),
    );
    assert_eq!(b64(&built), vectors["message"].as_str().unwrap());
    let key = key_from(&vectors["seed"]);
    assert_eq!(
        b64(&sign(Context::Request, &built, &key).unwrap()),
        vectors["signature"].as_str().unwrap()
    );
}

fn verify_claim(vectors: &Value) {
    let key = key_from(&vectors["seed"]);
    let claim: TokenClaim = serde_json::from_value(vectors["claim"].clone()).unwrap();
    let sealed = Envelope::seal(Context::Token, &claim, id(&vectors["device"]), &key).unwrap();
    assert_eq!(serde_json::to_value(&sealed).unwrap(), vectors["envelope"]);
}

fn verify_padding(vectors: &Value) {
    for pair in vectors.as_array().unwrap() {
        assert_eq!(padme(pair[0].as_u64().unwrap()), pair[1].as_u64());
    }
}

fn verify_derive(vectors: &Value) {
    let ikm = Key(key32(&vectors["ikm"]));
    let store = id(&vectors["store"]);
    for case in vectors["derived"].as_array().unwrap() {
        assert_eq!(
            b64(&derive(&ikm, store, &bytes(&case["info"])).0),
            case["okm"].as_str().unwrap()
        );
    }
    let names = Key(key32(&vectors["names_key"]));
    assert_eq!(
        serde_json::to_value(names_commitment(store, 7, &names)).unwrap(),
        vectors["names_commitment"]
    );
    assert_eq!(
        serde_json::to_value(data_commitment(store, 7, &names)).unwrap(),
        vectors["data_commitment"]
    );
}

fn verify_hpke(vectors: &Value) {
    let public = key32(&vectors["public"]);
    let names = Key(key32(&vectors["names_key"]));
    assert_eq!(
        b64(&hpke_wrapped(0x42, &public, &names)),
        vectors["wrapped"].as_str().unwrap(),
        "the counting generator reproduces the wrapping"
    );
    let keys = unwrap_hpke(
        id(&vectors["store"]),
        vectors["epoch"].as_u64().unwrap(),
        id(&vectors["device"]),
        &key32(&vectors["private"]),
        &bytes(&vectors["wrapped"]),
    )
    .unwrap();
    assert_eq!(keys.names, names);
}

fn verify_xwing(vectors: &Value) {
    let seed = key32(&vectors["seed"]);
    let (mlkem, x25519) = xwing_expand(&seed);
    assert_eq!(b64(&mlkem), vectors["mlkem_seed"].as_str().unwrap());
    assert_eq!(b64(&x25519), vectors["x25519_private"].as_str().unwrap());
    let public = bytes(&vectors["public"]);
    assert_eq!(public, xwing_public(&seed));
    let names = Key(key32(&vectors["names_key"]));
    assert_eq!(
        b64(&xwing_wrapped(&public, &names)),
        vectors["wrapped"].as_str().unwrap(),
        "the counting generator reproduces the wrapping"
    );
    let store = id(&vectors["store"]);
    let epoch = vectors["epoch"].as_u64().unwrap();
    let device = id(&vectors["device"]);
    let keys = unwrap_xwing(store, epoch, device, &seed, &bytes(&vectors["wrapped"])).unwrap();
    assert_eq!(keys.names, names);
    assert!(
        unwrap_xwing(
            store,
            epoch,
            device,
            &seed,
            &bytes(&vectors["with_data_key"])
        )
        .is_err(),
        "a browser wrapping never carries a data key"
    );
}

fn verify_fingerprints(vectors: &Value) {
    let device: DeviceRecord = serde_json::from_value(vectors["device"].clone()).unwrap();
    assert_eq!(
        device.fingerprint(),
        vectors["fingerprint"].as_str().unwrap()
    );
    let digest: Hash = serde_json::from_value(vectors["digest"].clone()).unwrap();
    assert_eq!(device.digest(), digest);
    assert_eq!(
        digest_text(&digest),
        vectors["digest_text"].as_str().unwrap()
    );
    let code = vectors["approval_code"].as_str().unwrap();
    assert_eq!(device.approval_code(), code);
    assert!(device.confirmed_by(code));
    let org: Id = serde_json::from_value(vectors["approval_org"].clone()).unwrap();
    let link: ApprovalLink = vectors["approval_link"].as_str().unwrap().parse().unwrap();
    assert!(link.confirms(org, &device));
    let genesis: Hash = serde_json::from_value(vectors["genesis"].clone()).unwrap();
    assert_eq!(
        org_fingerprint(&genesis),
        vectors["org_fingerprint"].as_str().unwrap()
    );
    assert_eq!(
        recovery_id(vectors["recovery"].as_str().unwrap()).to_string(),
        vectors["recovery_id"].as_str().unwrap()
    );
}

fn verify_attestation(vectors: &Value) {
    use pasejo_protocol::attestation::Anchors;
    use pasejo_protocol::attestation::requirement::{Requirement, Shortfall, check};

    let certificates = |name: &str| -> Vec<Vec<u8>> {
        vectors[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|text| STANDARD.decode(text.as_str().unwrap()).unwrap())
            .collect()
    };
    let anchors = Anchors::from_certificates(&certificates("google"), &certificates("yubico"));
    let now = vectors["now"].as_u64().unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let record: DeviceRecord = serde_json::from_value(case["record"].clone()).unwrap();
        let requirement = Requirement::from_layers(
            [&case["attestation_required"]],
            [&case["attestation_boot_keys"]],
        );
        let found = check(&requirement, &anchors, &record, now)
            .err()
            .map(|shortfall| match shortfall {
                Shortfall::Missing => "missing",
                Shortfall::Invalid(_) => "invalid",
                Shortfall::ForeignKeys => "foreign",
                Shortfall::Unbound => "unbound",
                Shortfall::Software => "software",
                Shortfall::Boot => "boot",
            });
        assert_eq!(found, case["expected"].as_str(), "{}", case["name"]);
    }
}

// ---------------------------------------------------------------------------
// Composite signatures (RFC 10073, id-MLDSA87-ECDSA-P384-SHA512)

/// A signer whose ML-DSA half signs with `rnd` all zeros, so generated
/// vectors stay the same from one run to the next.
#[derive(Debug, Clone)]
struct Det(pasejo_protocol::composite::CompositeKey);

impl Signer for Det {
    fn public_key(&self) -> PublicKey {
        Signer::public_key(&self.0)
    }

    fn sign_ecdsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.ecdsa.sign(message))
    }

    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.ml_dsa.sign_with(message, &[0; 32]))
    }
}

/// The deterministic signer of `byte`'s composite key.
fn det(byte: u8) -> Det {
    Det(composite_key(byte))
}

/// The private halves of `byte`'s composite key, as the console imports
/// them.
fn key_json(byte: u8) -> Value {
    json!({"ml_dsa_seed": b64(&[byte; 32]), "ecdsa_scalar": b64(&[byte; 48])})
}

fn key_from(value: &Value) -> Det {
    use pasejo_protocol::composite::{CompositeKey, EcdsaKey, MlDsaKey};

    Det(CompositeKey {
        ml_dsa: MlDsaKey::from_seed(&key32(&value["ml_dsa_seed"])),
        ecdsa: EcdsaKey::from_scalar(&bytes(&value["ecdsa_scalar"]).try_into().unwrap()).unwrap(),
    })
}

/// A composite key from a fixed ML-DSA seed and a fixed P-384 scalar.
fn composite_key(byte: u8) -> pasejo_protocol::composite::CompositeKey {
    use pasejo_protocol::composite::{CompositeKey, EcdsaKey, MlDsaKey};

    CompositeKey {
        ml_dsa: MlDsaKey::from_seed(&[byte; 32]),
        ecdsa: EcdsaKey::from_scalar(&[byte; 48]).unwrap(),
    }
}

/// A deterministic composite signature: ML-DSA-87 with `rnd` all zeros,
/// ECDSA with RFC 6979 nonces and a low `s`.
fn composite_signature(
    key: &pasejo_protocol::composite::CompositeKey,
    ctx: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let message = pasejo_protocol::composite::message(ctx, payload);
    let mut signature = key.ml_dsa.sign_with(&message, &[0; 32]);
    signature.extend_from_slice(&key.ecdsa.sign(&message));
    signature
}

/// The same signature with `s` replaced by `n - s`.
fn with_high_s(signature: &[u8]) -> Vec<u8> {
    use p384::ecdsa::Signature as EcdsaSignature;
    use pasejo_protocol::composite::ML_DSA_SIGNATURE_LEN;

    let (ml_dsa, der) = signature.split_at(ML_DSA_SIGNATURE_LEN);
    let ecdsa = EcdsaSignature::from_der(der).unwrap();
    let (r, s) = ecdsa.split_scalars();
    let high = EcdsaSignature::from_scalars(r.to_bytes(), (-*s).to_bytes()).unwrap();
    let mut changed = ml_dsa.to_vec();
    changed.extend_from_slice(high.to_der().as_bytes());
    changed
}

fn composite_case(byte: u8, ctx: &[u8], payload: &[u8]) -> Value {
    let key = composite_key(byte);
    let signature = composite_signature(&key, ctx, payload);
    json!({
        "ctx": b64(ctx),
        "payload": b64(payload),
        "public_key": b64(&key.encoded_public_key()),
        "ml_dsa_seed": b64(&key.ml_dsa.seed()[..]),
        "ecdsa_scalar": b64(&key.ecdsa.scalar()[..]),
        "message": b64(&pasejo_protocol::composite::message(ctx, payload)),
        "signature": b64(&signature),
        "high_s": false,
    })
}

/// Composite signatures from fixed keys, one of them with a high `s`, and
/// signatures under the first case's key that must not verify.
fn composite_vectors() -> Value {
    use pasejo_protocol::composite::ML_DSA_SIGNATURE_LEN;

    let long_ctx = [b'c'; 255];
    let mut cases = vec![
        composite_case(21, b"pasejo:log-entry/v1", b"payload"),
        composite_case(22, b"", b""),
        composite_case(23, &long_ctx, &[7; 1000]),
    ];
    let first = composite_key(21);
    let signature = composite_signature(&first, b"pasejo:log-entry/v1", b"payload");
    let mut high = cases[0].clone();
    high["signature"] = json!(b64(&with_high_s(&signature)));
    high["high_s"] = json!(true);
    high["low_s_signature"] = json!(b64(&signature));
    cases.push(high);

    let (ml_dsa, der) = signature.split_at(ML_DSA_SIGNATURE_LEN);
    let joined = |ml_dsa: &[u8], der: &[u8]| {
        let mut joined = ml_dsa.to_vec();
        joined.extend_from_slice(der);
        joined
    };
    let mut long_form = vec![0x30, 0x81, der[1]];
    long_form.extend_from_slice(&der[2..]);
    let mut padded = vec![0x30, der[1] + 1, 0x02, der[3] + 1, 0x00];
    padded.extend_from_slice(&der[4..]);
    let mut trailing = der.to_vec();
    trailing.push(0);
    let other = composite_key(24);
    let foreign = composite_signature(&other, b"pasejo:log-entry/v1", b"payload");
    let invalid = |name: &str, ctx: &[u8], payload: &[u8], signature: &[u8]| {
        json!({
            "name": name,
            "ctx": b64(ctx),
            "payload": b64(payload),
            "signature": b64(signature),
        })
    };
    let ctx: &[u8] = b"pasejo:log-entry/v1";
    let payload: &[u8] = b"payload";
    json!({
        "cases": cases,
        "invalid": {
            "public_key": b64(&first.encoded_public_key()),
            "cases": [
                invalid("ml_dsa_half_only", ctx, payload, ml_dsa),
                invalid("ecdsa_half_only", ctx, payload, der),
                invalid("swapped_halves", ctx, payload, &joined(der, ml_dsa)),
                invalid("ber_sequence_length", ctx, payload, &joined(ml_dsa, &long_form)),
                invalid("padded_r", ctx, payload, &joined(ml_dsa, &padded)),
                invalid("trailing_byte", ctx, payload, &joined(ml_dsa, &trailing)),
                invalid("truncated_ecdsa_half", ctx, payload, &joined(ml_dsa, &der[..der.len() - 1])),
                invalid("wrong_ctx", b"pasejo:request/v1", payload, &signature),
                invalid("wrong_payload", ctx, b"payloae", &signature),
                invalid("foreign_ml_dsa_half", ctx, payload, &joined(&foreign[..ML_DSA_SIGNATURE_LEN], der)),
                invalid("foreign_ecdsa_half", ctx, payload, &joined(ml_dsa, &foreign[ML_DSA_SIGNATURE_LEN..])),
            ],
        },
    })
}

fn verify_composite(vectors: &Value) {
    use p384::ecdsa::Signature as EcdsaSignature;
    use p384::elliptic_curve::scalar::IsHigh as _;
    use pasejo_protocol::composite::{
        self, CompositeKey, EcdsaKey, ML_DSA_SIGNATURE_LEN, MlDsaKey,
    };

    let cases = vectors["cases"].as_array().unwrap();
    assert!(cases.iter().any(|case| case["high_s"] == true));
    for case in cases {
        let ctx = bytes(&case["ctx"]);
        let payload = bytes(&case["payload"]);
        let public = bytes(&case["public_key"]);
        let signature = bytes(&case["signature"]);
        let key = CompositeKey {
            ml_dsa: MlDsaKey::from_seed(&key32(&case["ml_dsa_seed"])),
            ecdsa: EcdsaKey::from_scalar(&bytes(&case["ecdsa_scalar"]).try_into().unwrap())
                .unwrap(),
        };
        assert_eq!(key.encoded_public_key(), public);
        assert_eq!(composite::message(&ctx, &payload), bytes(&case["message"]));
        composite::verify(&public, &ctx, &payload, &signature).unwrap();
        let ecdsa = EcdsaSignature::from_der(&signature[ML_DSA_SIGNATURE_LEN..]).unwrap();
        assert_eq!(bool::from(ecdsa.s().is_high()), case["high_s"] == true);
        let deterministic = composite_signature(&key, &ctx, &payload);
        if case["high_s"] == true {
            assert_eq!(deterministic, bytes(&case["low_s_signature"]));
            assert_eq!(
                composite::assemble(
                    &signature[..ML_DSA_SIGNATURE_LEN],
                    &signature[ML_DSA_SIGNATURE_LEN..]
                )
                .unwrap(),
                deterministic
            );
        } else {
            assert_eq!(deterministic, signature);
        }
    }

    let invalid = &vectors["invalid"];
    let public = bytes(&invalid["public_key"]);
    for case in invalid["cases"].as_array().unwrap() {
        assert!(
            composite::verify(
                &public,
                &bytes(&case["ctx"]),
                &bytes(&case["payload"]),
                &bytes(&case["signature"])
            )
            .is_err(),
            "{}",
            case["name"]
        );
    }
}
