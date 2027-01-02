// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The calls script makes, dispatched from JSON.
//!
//! A request is `{"call": "<name>", ...arguments}`. Its answer is
//! `{"ok": value}` or `{"error": {"kind": ..., ...}}` with the kinds
//! `rejection` (the log's rules), `protocol` (any other verification),
//! `refusal` (an operation's own checks) and `request` (a request the
//! module does not understand, or a handle it does not hold).

use std::collections::BTreeMap;

use pasejo_admin::{Actor, Draft, Operation, Refusal, Route, Signed};
use pasejo_protocol::api::{self, AuditAnchor, CheckpointEntry, ClientKind};
use pasejo_protocol::audit::{self as chains, Chain, ChainVerifier};
use pasejo_protocol::checkpoint::AuditEvent;
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::encoding::{Bytes, Hash, Id};
use pasejo_protocol::envelope::{Context, Envelope, PublicKey};
use pasejo_protocol::log::{Body, Entry, OrgLog, PolicySetting, Settings, open_entry};
use pasejo_protocol::policy::{Action, CalVer, ClientFacts, Policy, Protection};
use pasejo_protocol::tree::{TreeHead, TreePin};
use pasejo_protocol::{Error, Millis, Rejection};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::audit::{ChainName, HeadsView, Verification, VerifiedView};
use crate::view::{self, DraftView, EpochView, LogView, PolicyChangeView, StateView};

/// The server operator's policy layer, as `GET /v1/server` publishes it.
type Operator = BTreeMap<String, PolicySetting>;

#[derive(Deserialize)]
#[serde(tag = "call")]
enum Request {
    #[serde(rename = "log.genesis")]
    Genesis { envelope: Envelope },
    #[serde(rename = "log.replay")]
    Replay { entries: Vec<Envelope> },
    #[serde(rename = "log.clone")]
    Clone { log: u32 },
    #[serde(rename = "log.append")]
    Append { log: u32, envelope: Envelope },
    #[serde(rename = "log.free")]
    Free { log: u32 },
    #[serde(rename = "log.view")]
    View { log: u32 },
    #[serde(rename = "log.check_index")]
    CheckIndex { log: u32, envelope: Envelope },
    #[serde(rename = "log.seq_of")]
    SeqOf { log: u32, hash: Hash },
    #[serde(rename = "log.epoch")]
    Epoch { log: u32, store: Id, epoch: u64 },
    #[serde(rename = "log.state_at")]
    StateAt { log: u32, seq: u64 },
    #[serde(rename = "log.offline_read_periods")]
    OfflineReadPeriods { log: u32 },
    #[serde(rename = "log.policy_history")]
    PolicyHistory { log: u32 },
    #[serde(rename = "entry.parse")]
    ParseEntry { payload: Bytes },
    #[serde(rename = "entry.warnings")]
    EntryWarnings { log: u32, payload: Bytes },
    #[serde(rename = "entry.genesis")]
    GenesisEntry {
        org: Id,
        name: String,
        device: Box<DeviceRecord>,
        settings: Settings,
        time: Millis,
    },
    #[serde(rename = "settings.default")]
    DefaultSettings,
    #[serde(rename = "policy.effective")]
    EffectivePolicy {
        log: u32,
        #[serde(default)]
        operator: Operator,
    },
    #[serde(rename = "policy.decide")]
    Decide {
        log: u32,
        #[serde(default)]
        operator: Operator,
        action: PolicyAction,
        client: Client,
    },
    #[serde(rename = "admin.draft")]
    Draft {
        log: u32,
        #[serde(default)]
        operator: Operator,
        actor: Author,
        operation: Box<Operation>,
    },
    #[serde(rename = "admin.finish")]
    Finish {
        log: u32,
        draft: Drafted,
        signature: Bytes,
    },
    #[serde(rename = "workload.resolve")]
    ResolveDevice {
        log: u32,
        user: Id,
        enrollments: Vec<api::Enrollment>,
        typed: String,
    },
    #[serde(rename = "actions.plan")]
    Plan { log: u32, action: Value },
    #[serde(rename = "audit.start")]
    AuditStart {
        chain: ChainName,
        server_key: PublicKey,
        #[serde(default)]
        trusted: Option<(u64, Hash)>,
        #[serde(default)]
        pin: Option<TreePin>,
        #[serde(default)]
        log: Option<u32>,
    },
    #[serde(rename = "audit.checkpoints")]
    AuditCheckpoints {
        audit: u32,
        checkpoints: Vec<CheckpointEntry>,
    },
    #[serde(rename = "audit.anchor")]
    AuditAnchor { audit: u32, anchor: AuditAnchor },
    #[serde(rename = "audit.heads")]
    AuditHeads { audit: u32, heads: Vec<TreeHead> },
    #[serde(rename = "audit.tree_done")]
    AuditTreeDone { audit: u32 },
    #[serde(rename = "audit.events")]
    AuditEvents { audit: u32, events: Vec<AuditEvent> },
    #[serde(rename = "audit.finish")]
    AuditFinish { audit: u32 },
    #[serde(rename = "audit.free")]
    AuditFree { audit: u32 },
    #[serde(rename = "audit.cosignable")]
    AuditCosignable {
        log: u32,
        server_key: PublicKey,
        entry: CheckpointEntry,
    },
}

/// What a policy decides about, in the form of the console's vectors.
#[derive(Clone, Copy, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum PolicyAction {
    Reveal,
    Copy,
    Fill,
    Export,
    Print,
    UseFileStore,
    OfflineWrite,
    OfflineRead,
    Unlock { seconds: u32 },
    Approve { compared: bool },
    Administer,
}

impl From<PolicyAction> for Action {
    fn from(action: PolicyAction) -> Self {
        match action {
            PolicyAction::Reveal => Self::Reveal,
            PolicyAction::Copy => Self::Copy,
            PolicyAction::Fill => Self::Fill,
            PolicyAction::Export => Self::Export,
            PolicyAction::Print => Self::Print,
            PolicyAction::UseFileStore => Self::UseFileStore,
            PolicyAction::OfflineWrite => Self::OfflineWrite,
            PolicyAction::OfflineRead => Self::OfflineRead,
            PolicyAction::Unlock { seconds } => Self::Unlock { seconds },
            PolicyAction::Approve { compared } => Self::Approve { compared },
            PolicyAction::Administer => Self::Administer,
        }
    }
}

/// What the console knows about itself.
#[derive(Deserialize)]
struct Client {
    version: String,
    protection: Protection,
    machine: bool,
}

impl From<Client> for ClientFacts {
    /// A version that is none counts as older than every release, so a
    /// `min_client_version` refuses it.
    fn from(client: Client) -> Self {
        Self {
            kind: ClientKind::Console,
            version: CalVer::parse(&client.version).unwrap_or(CalVer(0, 0, 0)),
            protection: client.protection,
            machine: client.machine,
        }
    }
}

#[derive(Deserialize)]
struct Author {
    device: Id,
    now: Millis,
    client: Client,
}

/// The parts of a draft that script hands back. The entry and the message
/// to sign follow from the payload.
#[derive(Deserialize)]
struct Drafted {
    payload: Bytes,
    route: DraftedRoute,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DraftedRoute {
    Append,
    Propose,
}

/// A pending action's plan, tagged by its type.
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
enum PlanView {
    Changes { operations: Vec<Operation> },
    Approve { device: Box<DeviceRecord> },
    Cosign { seq: u64 },
    NeedsKeys,
    Skip { reason: &'static str },
}

impl From<pasejo_admin::actions::Plan> for PlanView {
    fn from(plan: pasejo_admin::actions::Plan) -> Self {
        use pasejo_admin::actions::{Plan, SkipReason};
        match plan {
            Plan::Changes(operations) => Self::Changes { operations },
            Plan::Approve(device) => Self::Approve { device },
            Plan::Cosign { seq } => Self::Cosign { seq },
            Plan::NeedsKeys => Self::NeedsKeys,
            Plan::Skip(reason) => Self::Skip {
                reason: match reason {
                    SkipReason::NotMember => "not-member",
                    SkipReason::Done => "done",
                    SkipReason::ReplaceDevice { .. } => "replace-device",
                    SkipReason::UnlistedDevice { .. } => "unlisted-device",
                },
            },
        }
    }
}

/// Why a call failed, as its answer names it.
struct Failure(Value);

impl Failure {
    fn request(message: impl std::fmt::Display) -> Self {
        Self(json!({"kind": "request", "message": message.to_string()}))
    }
}

impl From<Rejection> for Failure {
    fn from(rejection: Rejection) -> Self {
        Self(view::rejection(&rejection, None))
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self(view::protocol(&error))
    }
}

impl From<chains::Failure> for Failure {
    fn from(failure: chains::Failure) -> Self {
        Self(json!({"kind": "protocol", "message": failure.message}))
    }
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self(view::refusal(&refusal))
    }
}

fn unknown_log() -> Failure {
    Failure::request("unknown log handle")
}

fn unknown_audit() -> Failure {
    Failure::request("unknown audit handle")
}

fn json<T: Serialize>(value: T) -> Result<Value, Failure> {
    serde_json::to_value(value).map_err(Failure::request)
}

/// The logs and audit verifications script holds handles to. A handle is
/// never given out twice, so a freed one is refused instead of naming
/// something later.
#[derive(Default)]
pub struct Core {
    logs: BTreeMap<u32, OrgLog>,
    audits: BTreeMap<u32, Verification>,
    last: u32,
}

impl Core {
    /// Runs one JSON request and returns its JSON answer.
    pub fn run(&mut self, request: &[u8]) -> Vec<u8> {
        let answer = serde_json::from_slice(request)
            .map_err(Failure::request)
            .and_then(|request| self.dispatch(request));
        match answer {
            Ok(value) => json!({"ok": value}),
            Err(Failure(error)) => json!({"error": error}),
        }
        .to_string()
        .into_bytes()
    }

    fn log(&self, handle: u32) -> Result<&OrgLog, Failure> {
        self.logs.get(&handle).ok_or_else(unknown_log)
    }

    fn next_handle(&mut self) -> Result<u32, Failure> {
        self.last = self
            .last
            .checked_add(1)
            .ok_or_else(|| Failure::request("no handle is left"))?;
        Ok(self.last)
    }

    fn keep(&mut self, log: OrgLog) -> Result<Value, Failure> {
        let handle = self.next_handle()?;
        self.logs.insert(handle, log);
        Ok(json!(handle))
    }

    fn verifier(&mut self, handle: u32) -> Result<&mut ChainVerifier, Failure> {
        self.audits
            .get_mut(&handle)
            .map(|audit| &mut audit.verifier)
            .ok_or_else(unknown_audit)
    }

    fn policy(&self, log: u32, operator: &Operator) -> Result<Policy, Failure> {
        Ok(Policy::merge(&[
            Policy::from_log(self.log(log)?),
            Policy::operator(operator),
        ]))
    }

    fn dispatch(&mut self, request: Request) -> Result<Value, Failure> {
        match request {
            Request::Genesis { envelope } => self.keep(OrgLog::genesis(envelope)?),
            Request::Replay { entries } => {
                let log = OrgLog::replay(entries)
                    .map_err(|(seq, refused)| Failure(view::rejection(&refused, Some(seq))))?;
                self.keep(log)
            }
            Request::Clone { log } => self.keep(self.log(log)?.clone()),
            Request::Append { log, envelope } => {
                let log = self.logs.get_mut(&log).ok_or_else(unknown_log)?;
                json(log.append(envelope)?)
            }
            Request::Free { log } => {
                self.log(log)?;
                self.logs.remove(&log);
                Ok(Value::Null)
            }
            Request::View { log } => json(LogView::from(self.log(log)?)),
            Request::CheckIndex { log, envelope } => json(self.log(log)?.check_index(&envelope)?),
            Request::SeqOf { log, hash } => Ok(json!(self.log(log)?.seq_of(&hash))),
            Request::Epoch { log, store, epoch } => {
                json(self.log(log)?.epoch(store, epoch).map(EpochView::from))
            }
            Request::StateAt { log, seq } => json(StateView::from(&self.log(log)?.state_at(seq)?)),
            Request::OfflineReadPeriods { log } => Ok(self
                .log(log)?
                .offline_read_periods()
                .into_iter()
                .map(|(from, until)| json!({"from": from, "until": until}))
                .collect()),
            Request::PolicyHistory { log } => json(
                self.log(log)?
                    .policy_history()
                    .into_iter()
                    .map(PolicyChangeView::from)
                    .collect::<Vec<_>>(),
            ),
            Request::ParseEntry { payload } => json(open_entry(&Envelope {
                payload,
                signatures: Vec::new(),
            })?),
            Request::EntryWarnings { log, payload } => {
                let entry = open_entry(&Envelope {
                    payload,
                    signatures: Vec::new(),
                })?;
                json(pasejo_admin::entry_warnings(
                    self.log(log)?.state(),
                    &entry.body,
                ))
            }
            Request::GenesisEntry {
                org,
                name,
                device,
                settings,
                time,
            } => genesis_payload(org, name, *device, settings, time),
            Request::DefaultSettings => json(Settings::founding()),
            Request::EffectivePolicy { log, operator } => {
                Ok(view::policy(&self.policy(log, &operator)?))
            }
            Request::Decide {
                log,
                operator,
                action,
                client,
            } => Ok(self
                .policy(log, &operator)?
                .decide(action.into(), &client.into())
                .err()
                .as_ref()
                .map_or(Value::Null, view::denial)),
            Request::Draft {
                log,
                operator,
                actor,
                operation,
            } => {
                let policy = self.policy(log, &operator)?;
                let actor = Actor {
                    device: actor.device,
                    client: actor.client.into(),
                    now: actor.now,
                };
                let log = self.log(log)?;
                let draft = pasejo_admin::draft(log, &policy, &actor, &operation)?;
                let consequences = pasejo_admin::consequences(log, &draft, actor.now);
                let warnings = pasejo_admin::change_warnings(log.state(), &policy, &operation);
                json(DraftView::new(draft, consequences, warnings))
            }
            Request::Finish {
                log,
                draft,
                signature,
            } => self.finish(log, draft, signature),
            Request::ResolveDevice {
                log,
                user,
                enrollments,
                typed,
            } => json(pasejo_admin::workload::resolve(
                self.log(log)?.state(),
                &enrollments,
                user,
                &typed,
            )?),
            Request::Plan { log, action } => self.plan(log, action),
            Request::AuditStart {
                chain,
                server_key,
                trusted,
                pin,
                log,
            } => self.start_audit(chain.into(), server_key, trusted, pin, log),
            Request::AuditCheckpoints { audit, checkpoints } => {
                let audit = self.audits.get_mut(&audit).ok_or_else(unknown_audit)?;
                let log = match audit.log {
                    Some(log) => Some(self.logs.get(&log).ok_or_else(unknown_log)?),
                    None => None,
                };
                json(audit.verifier.checkpoints(&checkpoints, log)?)
            }
            Request::AuditAnchor { audit, anchor } => {
                json(HeadsView::of(self.verifier(audit)?.anchor(anchor)?))
            }
            Request::AuditHeads { audit, heads } => json(self.verifier(audit)?.heads(&heads)?),
            Request::AuditTreeDone { audit } => json(self.verifier(audit)?.tree_done()?),
            Request::AuditEvents { audit, events } => json(self.verifier(audit)?.events(&events)?),
            Request::AuditFinish { audit } => {
                let audit = self.audits.remove(&audit).ok_or_else(unknown_audit)?;
                json(VerifiedView::from(audit.verifier.finish()?))
            }
            Request::AuditFree { audit } => {
                self.audits.remove(&audit).ok_or_else(unknown_audit)?;
                Ok(Value::Null)
            }
            Request::AuditCosignable {
                log,
                server_key,
                entry,
            } => self.cosignable(log, &server_key, &entry),
        }
    }

    /// Begins verifying `chain`. An organization's chain needs its log, which
    /// its checkpoints and their co-signatures are checked against.
    fn start_audit(
        &mut self,
        chain: Chain,
        server_key: PublicKey,
        trusted: Option<(u64, Hash)>,
        pin: Option<TreePin>,
        log: Option<u32>,
    ) -> Result<Value, Failure> {
        if let Chain::Org(org) = chain {
            let log =
                log.ok_or_else(|| Failure::request("an organization's chain needs its log"))?;
            if self.log(log)?.state().org != org {
                return Err(Failure::request("the log is another organization's"));
            }
        }
        let handle = self.next_handle()?;
        self.audits.insert(
            handle,
            Verification {
                verifier: ChainVerifier::new(chain, server_key, trusted, pin),
                log,
            },
        );
        Ok(json!(handle))
    }

    /// Passes a checkpoint a device of the log may co-sign: signed by the
    /// server, about this organization's chain at its position, and naming a
    /// log head the log holds.
    fn cosignable(
        &self,
        log: u32,
        server_key: &PublicKey,
        entry: &CheckpointEntry,
    ) -> Result<Value, Failure> {
        let log = self.log(log)?;
        let payload = entry.checkpoint.verify_server(server_key).map_err(|_| {
            Failure(json!({
                "kind": "protocol",
                "message": format!("checkpoint {} is not signed by the server", entry.seq),
            }))
        })?;
        json(Chain::Org(log.state().org).check_payload(entry.seq, &payload, Some(log))?)
    }

    /// The signed envelope of a draft, with a handle to the log it extends
    /// when the server appends it on this signature alone.
    fn finish(&mut self, log: u32, draft: Drafted, signature: Bytes) -> Result<Value, Failure> {
        let payload = draft.payload.0;
        let draft = Draft {
            entry: serde_json::from_slice(&payload).map_err(Failure::request)?,
            message: Context::LogEntry.message(&payload),
            payload,
            route: match draft.route {
                DraftedRoute::Append => Route::Append,
                DraftedRoute::Propose => Route::Propose,
            },
        };
        match pasejo_admin::finish(self.log(log)?, &draft, signature.0)? {
            Signed::Append { envelope, log } => {
                let extended = self.keep(*log)?;
                Ok(json!({"envelope": envelope, "log": extended}))
            }
            Signed::Propose { envelope } => Ok(json!({"envelope": envelope, "log": null})),
        }
    }

    /// What `action` asks of this device. An action of a kind, or with a
    /// detail such as a reason, that this release does not know is skipped,
    /// since a newer server may list some.
    fn plan(&self, log: u32, action: Value) -> Result<Value, Failure> {
        let state = self.log(log)?.state();
        match serde_json::from_value::<api::Action>(action) {
            Ok(action) => json(PlanView::from(pasejo_admin::actions::plan(state, &action))),
            Err(error) if error.to_string().starts_with("unknown variant") => {
                json(PlanView::Skip { reason: "unknown" })
            }
            Err(error) => Err(Failure::request(error)),
        }
    }
}

/// The payload of the genesis founding `org`, for its founder's first
/// device to sign.
fn genesis_payload(
    org: Id,
    name: String,
    device: DeviceRecord,
    settings: Settings,
    time: Millis,
) -> Result<Value, Failure> {
    let entry = Entry {
        org,
        seq: 0,
        prev: None,
        time,
        author: device.id,
        body: Body::Genesis {
            name,
            founder: device.user,
            device,
            settings,
        },
    };
    json(Bytes(serde_json::to_vec(&entry).map_err(Failure::request)?))
}
