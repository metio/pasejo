// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Every call through the JSON dispatcher, against the vectors the console
//! and `pasejo-protocol` share.

use std::collections::BTreeMap;

use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{Bytes, Id};
use pasejo_protocol::envelope::{Context, Envelope, Signer as _, sign};
use pasejo_protocol::policy::{Action, CalVer, ClientFacts, Policy, Scope, Source};
use serde_json::{Value, json};

use crate::calls::Core;
use crate::view;

const TIME: u64 = 1_800_000_000_000;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../pasejo-protocol/vectors/console.json")).unwrap()
}

/// Runs one call; an error comes back as its object.
fn call(core: &mut Core, name: &str, mut arguments: Value) -> Result<Value, Value> {
    arguments["call"] = json!(name);
    let mut answer: Value =
        serde_json::from_slice(&core.run(&serde_json::to_vec(&arguments).unwrap())).unwrap();
    if let Some(value) = answer.get_mut("ok") {
        return Ok(value.take());
    }
    Err(answer["error"].take())
}

fn code(result: &Result<Value, Value>) -> &str {
    match result {
        Ok(_) => "ok",
        Err(error) => error["code"]
            .as_str()
            .or_else(|| error["message"].as_str())
            .unwrap(),
    }
}

/// Appends a scenario's steps, checking each verdict, and returns the log.
fn replay(core: &mut Core, scenario: &Value) -> Value {
    let log = call(
        core,
        "log.genesis",
        json!({"envelope": scenario["genesis"]}),
    )
    .unwrap();
    for step in scenario["steps"].as_array().unwrap() {
        let result = call(
            core,
            "log.append",
            json!({"log": log, "envelope": step["envelope"]}),
        );
        assert_eq!(
            code(&result),
            step["result"],
            "{}: {}",
            scenario["name"],
            step["note"]
        );
    }
    log
}

/// The parts of a state view the vectors' summary holds, in its form.
fn summary(state: &Value) -> Value {
    let mut state = state.clone();
    state.as_object_mut().unwrap().remove("recovery_device");
    for device in state["devices"].as_object_mut().unwrap().values_mut() {
        *device = json!({
            "active": device["active"],
            "user": device["record"]["user"],
            "kind": device["record"]["kind"],
        });
    }
    state
}

/// The vectors' summary without what is computed from the state.
fn expected(state: &Value) -> Value {
    let mut state = state.clone();
    for store in state["stores"].as_object_mut().unwrap().values_mut() {
        store.as_object_mut().unwrap().remove("entitled");
    }
    state
}

fn accepted(scenario: &Value) -> Vec<Value> {
    let steps = scenario["steps"].as_array().unwrap();
    std::iter::once(scenario["genesis"].clone())
        .chain(
            steps
                .iter()
                .filter(|step| step["result"] == "ok")
                .map(|step| step["envelope"].clone()),
        )
        .collect()
}

#[test]
fn every_scenario_reaches_the_vectors_state_and_policy() {
    let mut core = Core::default();
    for scenario in vectors()["scenarios"].as_array().unwrap() {
        let log = replay(&mut core, scenario);
        let view = call(&mut core, "log.view", json!({"log": log})).unwrap();
        assert_eq!(
            summary(&view["state"]),
            expected(&scenario["state"]),
            "{}",
            scenario["name"]
        );
        let entries = accepted(scenario);
        assert_eq!(view["entries"].as_array().unwrap().len(), entries.len());
        let policy = call(&mut core, "policy.effective", json!({"log": log})).unwrap();
        assert_eq!(policy, scenario["policy"], "{}", scenario["name"]);

        let replayed = call(&mut core, "log.replay", json!({"entries": entries})).unwrap();
        let again = call(&mut core, "log.view", json!({"log": replayed})).unwrap();
        assert_eq!(again, view);
        let last = entries.len() - 1;
        let state = call(&mut core, "log.state_at", json!({"log": log, "seq": last})).unwrap();
        assert_eq!(state, view["state"]);
        let first = call(&mut core, "log.state_at", json!({"log": log, "seq": 0})).unwrap();
        assert_eq!(first["next_seq"], 1);
        assert_eq!(
            code(&call(
                &mut core,
                "log.state_at",
                json!({"log": log, "seq": last + 1})
            )),
            "WrongSequence"
        );
    }
}

#[test]
fn parsed_entries_keep_the_signed_bytes() {
    let mut core = Core::default();
    for scenario in vectors()["scenarios"].as_array().unwrap() {
        for step in scenario["steps"].as_array().unwrap() {
            if step["result"] != "ok" || step["serialized"] != true {
                continue;
            }
            let payload = &step["envelope"]["payload"];
            let parsed = call(&mut core, "entry.parse", json!({"payload": payload})).unwrap();
            let bytes: Bytes = serde_json::from_value(payload.clone()).unwrap();
            assert_eq!(parsed, serde_json::from_slice::<Value>(&bytes.0).unwrap());
        }
    }
}

#[test]
fn a_replay_names_the_entry_it_refuses() {
    let mut core = Core::default();
    let vectors = vectors();
    let mut entries = accepted(&vectors["scenarios"][0]);
    entries.remove(1);
    let error = call(&mut core, "log.replay", json!({"entries": entries})).unwrap_err();
    assert_eq!(error["kind"], "rejection");
    assert_eq!(error["seq"], 1);
    let empty = call(&mut core, "log.replay", json!({"entries": []})).unwrap_err();
    assert_eq!(
        (&empty["code"], &empty["seq"]),
        (&json!("Genesis"), &json!(0))
    );
}

#[test]
fn geneses_are_judged_as_the_vectors_say() {
    let mut core = Core::default();
    for case in vectors()["geneses"].as_array().unwrap() {
        let result = call(
            &mut core,
            "log.genesis",
            json!({"envelope": case["genesis"]}),
        );
        assert_eq!(code(&result), case["result"], "{}", case["name"]);
    }
}

#[test]
fn the_genesis_payload_is_the_one_the_vectors_sign() {
    let mut core = Core::default();
    let vectors = vectors();
    let genesis = &vectors["browser_genesis"];
    let settings = json!({"device_approval": "manual", "two_admin": false, "auto_join": false});
    let payload = call(
        &mut core,
        "entry.genesis",
        json!({
            "org": genesis["org"],
            "name": genesis["name"],
            "device": genesis["device"],
            "settings": settings,
            "time": genesis["time"],
        }),
    )
    .unwrap();
    assert_eq!(payload, genesis["envelope"]["payload"]);
    let founding = call(&mut core, "settings.default", json!({})).unwrap();
    assert_eq!(founding, vectors["founding_settings"]);
}

#[test]
fn index_versions_are_checked_against_the_log() {
    let mut core = Core::default();
    let vectors = vectors();
    let store = &vectors["store"];
    let log = replay(&mut core, &store["log"]);
    for check in store["checks"].as_array().unwrap() {
        let result = call(
            &mut core,
            "log.check_index",
            json!({"log": log, "envelope": check["index"]}),
        );
        // The chain between versions is the console's own check.
        let expected = match check["result"].as_str().unwrap() {
            "index forked" | "index went backwards" => "ok",
            other => other,
        };
        assert_eq!(code(&result), expected, "{}", check["name"]);
    }
    let view = call(&mut core, "log.view", json!({"log": log})).unwrap();
    let id = store["store"].as_str().unwrap();
    let mut epoch = |epoch| {
        call(
            &mut core,
            "log.epoch",
            json!({"log": log, "store": id, "epoch": epoch}),
        )
        .unwrap()
    };
    assert_eq!(epoch(1), view["state"]["stores"][id]["epochs"][1]);
    assert_eq!(epoch(9), Value::Null);
    let head = &view["state"]["head"];
    let seq = call(&mut core, "log.seq_of", json!({"log": log, "hash": head})).unwrap();
    assert_eq!(
        seq.as_u64().unwrap() + 1,
        view["state"]["next_seq"].as_u64().unwrap()
    );
}

fn source(value: &Value) -> Source {
    match value.as_str() {
        Some("device") => Source::Device,
        Some(_) => Source::Operator,
        None => {
            let organization = &value["organization"];
            Source::Organization {
                seq: organization["seq"].as_u64().unwrap(),
                time: organization["time"].as_u64().unwrap(),
                author: serde_json::from_value(organization["author"].clone()).unwrap(),
            }
        }
    }
}

#[test]
fn policies_and_denials_read_as_the_vectors_write_them() {
    for case in vectors()["policy"].as_array().unwrap() {
        let layers: Vec<Policy> = case["layers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|layer| {
                let entries: BTreeMap<String, (Scope, Value)> = layer["entries"]
                    .as_object()
                    .unwrap()
                    .iter()
                    .map(|(key, entry)| {
                        let scope = serde_json::from_value(entry["scope"].clone()).unwrap();
                        (key.clone(), (scope, entry["value"].clone()))
                    })
                    .collect();
                let policy = Policy::from_entries(&entries, source(&layer["source"]));
                assert_eq!(view::policy(&policy), layer["policy"], "{}", case["name"]);
                policy
            })
            .collect();
        let merged = Policy::merge(&layers);
        assert_eq!(view::policy(&merged), case["merged"], "{}", case["name"]);
        for decision in case["decisions"].as_array().unwrap() {
            if decision["action"]["action"] != "reveal" {
                continue;
            }
            let client = &decision["client"];
            let facts = ClientFacts {
                kind: pasejo_protocol::api::ClientKind::Console,
                version: CalVer::parse(client["version"].as_str().unwrap()).unwrap(),
                protection: serde_json::from_value(client["protection"].clone()).unwrap(),
                machine: client["machine"].as_bool().unwrap(),
            };
            let verdict = merged
                .decide(Action::Reveal, &facts)
                .err()
                .as_ref()
                .map_or_else(|| json!("ok"), view::denial);
            assert_eq!(verdict, decision["verdict"], "{}", case["name"]);
        }
    }
}

/// An organization founded by one admin, with the key of its only device.
struct Org {
    core: Core,
    log: Value,
    device: Value,
    key: CompositeKey,
}

/// A record whose recipient a classic key opens.
fn record(user: Id, key: &CompositeKey) -> Value {
    json!({
        "id": Id::random(),
        "user": user,
        "kind": "age",
        "recipient": "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
        "signing_key": key.public_key(),
        "label": "laptop",
    })
}

impl Org {
    fn new(approval: &str) -> Self {
        let key = CompositeKey::generate();
        let device = record(Id::random(), &key);
        let mut core = Core::default();
        let payload: Bytes = serde_json::from_value(
            call(
                &mut core,
                "entry.genesis",
                json!({
                    "org": Id::random(),
                    "name": "Acme",
                    "device": device,
                    "settings": {"device_approval": approval, "two_admin": false, "auto_join": false},
                    "time": TIME,
                }),
            )
            .unwrap(),
        )
        .unwrap();
        let signature = sign(Context::LogEntry, &payload.0, &key).unwrap();
        let envelope = json!({
            "payload": payload,
            "signatures": [{"device": device["id"], "signature": Bytes(signature)}],
        });
        let log = call(&mut core, "log.genesis", json!({"envelope": envelope})).unwrap();
        Self {
            core,
            log,
            device,
            key,
        }
    }

    fn draft(&mut self, operator: &Value, operation: &Value) -> Result<Value, Value> {
        let actor = json!({
            "device": self.device["id"],
            "now": TIME + 1,
            "client": {"version": "2026.12.20", "protection": "browser", "machine": false},
        });
        call(
            &mut self.core,
            "admin.draft",
            json!({"log": self.log, "operator": operator, "actor": actor, "operation": operation}),
        )
    }

    fn finish(&mut self, draft: &Value, key: &CompositeKey) -> Result<Value, Value> {
        let payload: Bytes = serde_json::from_value(draft["payload"].clone()).unwrap();
        let signature = Bytes(sign(Context::LogEntry, &payload.0, key).unwrap());
        call(
            &mut self.core,
            "admin.finish",
            json!({"log": self.log, "draft": draft, "signature": signature}),
        )
    }

    /// Makes `operation` and continues on the extended log.
    fn change(&mut self, operation: &Value) {
        let draft = self.draft(&json!({}), operation).unwrap();
        let key = self.key.clone();
        self.log = self.finish(&draft, &key).unwrap()["log"].take();
    }

    fn plan(&mut self, action: &Value) -> Result<Value, Value> {
        call(
            &mut self.core,
            "actions.plan",
            json!({"log": self.log, "action": action}),
        )
    }
}

#[test]
fn a_change_is_drafted_signed_outside_and_finished() {
    let mut org = Org::new("manual");
    let user = Id::random();
    let operation = json!({"operation": "set_role", "user": user, "role": "member"});
    let draft = org.draft(&json!({}), &operation).unwrap();
    assert_eq!(draft["route"], "append");
    assert_eq!(draft["entry"]["kind"], "member.role");
    let payload: Bytes = serde_json::from_value(draft["payload"].clone()).unwrap();
    assert_eq!(
        draft["message"],
        json!(Bytes(Context::LogEntry.message(&payload.0)))
    );

    let foreign = org.finish(&draft, &CompositeKey::generate()).unwrap_err();
    assert_eq!(foreign["kind"], "refusal");
    assert_eq!(foreign["refusal"], "bad_signature");

    let key = org.key.clone();
    let signed = org.finish(&draft, &key).unwrap();
    let envelope: Envelope = serde_json::from_value(signed["envelope"].clone()).unwrap();
    assert_eq!(envelope.payload, payload);
    let before = call(&mut org.core, "log.view", json!({"log": org.log})).unwrap();
    assert_eq!(before["state"]["next_seq"], 1);
    let after = call(&mut org.core, "log.view", json!({"log": signed["log"]})).unwrap();
    assert_eq!(after["state"]["members"][user.to_string()], "member");

    org.log = signed["log"].clone();
    let stale = org.finish(&draft, &key).unwrap_err();
    assert_eq!(stale["code"], "WrongSequence");
}

#[test]
fn a_change_needing_a_second_admin_is_proposed() {
    let mut org = Org::new("manual");
    org.change(&json!({"operation": "set_role", "user": Id::random(), "role": "admin"}));
    let draft = org
        .draft(
            &json!({}),
            &json!({"operation": "change_settings", "settings": {"two_admin": true}}),
        )
        .unwrap();
    assert_eq!(draft["route"], "propose");
    let key = org.key.clone();
    let signed = org.finish(&draft, &key).unwrap();
    assert_eq!(signed["log"], Value::Null);
    let foreign = org.finish(&draft, &CompositeKey::generate()).unwrap_err();
    assert_eq!(foreign["refusal"], "bad_signature");
}

#[test]
fn refusals_name_the_check_and_what_it_is_about() {
    let mut org = Org::new("manual");
    let member = json!({"operation": "set_role", "user": Id::random(), "role": "member"});
    let operator = json!({"min_client_version": {"scope": "client", "value": "2027.1.1"}});
    let refused = org.draft(&operator, &member).unwrap_err();
    assert_eq!(refused["refusal"], "policy");
    assert_eq!(
        refused["data"],
        json!({
            "key": "min_client_version",
            "reason": {"outdated": "2027.1.1"},
            "source": "operator",
        })
    );

    let stranger = record(Id::random(), &CompositeKey::generate());
    let refused = org
        .draft(
            &json!({}),
            &json!({"operation": "approve_device", "device": stranger}),
        )
        .unwrap_err();
    assert_eq!(refused["refusal"], "not_member");
    assert_eq!(refused["data"], stranger["user"]);

    org.change(&json!({
        "operation": "set_policy",
        "set": {"attestation_required": {"scope": "server", "value": "hardware"}},
    }));
    let founder = serde_json::from_value(org.device["user"].clone()).unwrap();
    let phone = record(founder, &CompositeKey::generate());
    let refused = org
        .draft(
            &json!({}),
            &json!({"operation": "approve_device", "device": phone}),
        )
        .unwrap_err();
    assert_eq!(
        (&refused["refusal"], &refused["data"]),
        (&json!("attestation"), &json!("missing"))
    );

    let refused = org
        .draft(
            &json!({}),
            &json!({"operation": "set_role", "user": founder, "role": "member"}),
        )
        .unwrap_err();
    assert_eq!(
        (&refused["kind"], &refused["code"]),
        (&json!("rejection"), &json!("LastAdmin"))
    );
}

#[test]
fn a_client_without_a_version_counts_as_older_than_every_release() {
    let mut org = Org::new("manual");
    let mut decide = |version: &str| {
        call(
            &mut org.core,
            "policy.decide",
            json!({
                "log": org.log,
                "operator": {"min_client_version": {"scope": "client", "value": "2026.12.1"}},
                "action": {"action": "administer"},
                "client": {"version": version, "protection": "browser", "machine": false},
            }),
        )
        .unwrap()
    };
    assert_eq!(decide("2026.12.1"), Value::Null);
    assert_eq!(decide("test")["key"], "min_client_version");
}

#[test]
fn actions_are_planned_as_operations_the_draft_call_takes() {
    let mut org = Org::new("automatic");
    let founder = serde_json::from_value(org.device["user"].clone()).unwrap();
    let phone = record(founder, &CompositeKey::generate());
    let enrollment = json!({
        "device": phone, "fingerprint": "", "requested": TIME, "user_name": "", "user_email": "",
    });
    let plan = org
        .plan(&json!({"action": "approve-device", "enrollment": enrollment}))
        .unwrap();
    assert_eq!(plan["type"], "changes");
    org.change(&plan["operations"][0]);
    let done = org
        .plan(&json!({"action": "approve-device", "enrollment": enrollment}))
        .unwrap();
    assert_eq!(done, json!({"type": "skip", "reason": "done"}));
    assert_eq!(
        org.plan(&json!({"action": "cosign-checkpoint", "seq": 4}))
            .unwrap(),
        json!({"type": "cosign", "seq": 4})
    );
    assert_eq!(
        org.plan(&json!({"action": "from-a-newer-server", "x": 1}))
            .unwrap(),
        json!({"type": "skip", "reason": "unknown"})
    );
    let malformed = org
        .plan(&json!({"action": "approve-device", "enrollment": {"device": {"id": "x"}}}))
        .unwrap_err();
    assert_eq!(malformed["kind"], "request");
}

#[test]
fn offline_reads_and_policy_changes_are_listed() {
    let mut org = Org::new("manual");
    org.change(&json!({"operation": "change_settings", "settings": {"offline_reads": true}}));
    let periods = call(
        &mut org.core,
        "log.offline_read_periods",
        json!({"log": org.log}),
    )
    .unwrap();
    assert_eq!(periods, json!([{"from": TIME + 1, "until": null}]));
    org.change(&json!({
        "operation": "set_policy",
        "set": {"export_allowed": {"scope": "client", "value": false}},
    }));
    let history = call(&mut org.core, "log.policy_history", json!({"log": org.log})).unwrap();
    assert_eq!(history[0]["seq"], 2);
    assert_eq!(history[0]["signers"], json!([org.device["id"]]));
    assert_eq!(history[0]["directions"]["export_allowed"], "tightened");
}

#[test]
fn clones_are_independent_and_freed_handles_are_refused() {
    let mut org = Org::new("manual");
    let copy = call(&mut org.core, "log.clone", json!({"log": org.log})).unwrap();
    assert_ne!(copy, org.log);
    call(&mut org.core, "log.free", json!({"log": org.log})).unwrap();
    for name in ["log.view", "log.free", "log.clone"] {
        let error = call(&mut org.core, name, json!({"log": org.log})).unwrap_err();
        assert_eq!(error["kind"], "request", "{name}");
    }
    call(&mut org.core, "log.view", json!({"log": copy})).unwrap();
    // The freed handle is not given out again.
    let next = call(&mut org.core, "log.clone", json!({"log": copy})).unwrap();
    assert!(next.as_u64() > copy.as_u64());
}

#[test]
fn malformed_requests_are_answered() {
    let mut core = Core::default();
    for request in [
        &b"\xff"[..],
        b"[]",
        b"{}",
        br#"{"call": "log.future"}"#,
        br#"{"call": "log.view"}"#,
        br#"{"call": "log.view", "log": -1}"#,
    ] {
        let answer: Value = serde_json::from_slice(&core.run(request)).unwrap();
        assert_eq!(answer["error"]["kind"], "request");
    }
    let entry = call(
        &mut core,
        "entry.parse",
        json!({"payload": Bytes(br#"{"kind": "org.future", "body": {}}"#.to_vec())}),
    )
    .unwrap_err();
    assert_eq!(
        (&entry["code"], &entry["detail"]),
        (&json!("UnknownKind"), &json!("org.future"))
    );
}
