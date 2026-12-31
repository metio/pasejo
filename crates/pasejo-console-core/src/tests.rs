// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Every call through the JSON dispatcher, against the vectors the console
//! and `pasejo-protocol` share.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::checkpoint::{Checkpoint, CheckpointPayload};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{Bytes, Hash, Id};
use pasejo_protocol::envelope::{Context, Envelope, Signer as _, sign};
use pasejo_protocol::log::{OrgLog, PolicyState};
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
        Self::founded(&json!(Id::random()), approval)
    }

    fn founded(org: &Value, approval: &str) -> Self {
        let key = CompositeKey::generate();
        let device = record(Id::random(), &key);
        let mut core = Core::default();
        let payload: Bytes = serde_json::from_value(
            call(
                &mut core,
                "entry.genesis",
                json!({
                    "org": org,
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
fn a_draft_carries_the_warnings_of_the_policy_in_force() {
    let mut org = Org::new("manual");
    let settings = json!({
        "operation": "change_settings",
        "settings": {"device_approval": "automatic", "pq_wrappings": true, "two_admin": true},
    });
    assert_eq!(
        org.draft(&json!({}), &settings).unwrap()["warnings"],
        json!([
            {"warning": "automatic_approval"},
            {"warning": "classic_devices", "count": 1},
            {"warning": "no_second_admin"},
        ])
    );
    let role = json!({"operation": "set_role", "user": Id::random(), "role": "member"});
    assert_eq!(org.draft(&json!({}), &role).unwrap()["warnings"], json!([]));

    let verified = json!({
        "operation": "set_policy",
        "set": {"key_protection": {"scope": "client", "value": "verified"}},
    });
    assert_eq!(
        org.draft(&json!({}), &verified).unwrap()["warnings"],
        json!([{"warning": "short_devices", "count": 1}])
    );
    let operator = json!({"key_protection": {"scope": "client", "value": "verified"}});
    assert_eq!(
        org.draft(&operator, &verified).unwrap()["warnings"],
        json!([])
    );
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

/// A verification fed `checkpoints` and `anchor`, up to its events.
fn anchored(core: &mut Core, start: Value, steps: &Value) -> Result<Value, Value> {
    let audit = call(core, "audit.start", start)?;
    call(
        core,
        "audit.checkpoints",
        json!({"audit": audit, "checkpoints": steps["checkpoints"]}),
    )?;
    let wanted = call(
        core,
        "audit.anchor",
        json!({"audit": audit, "anchor": steps["anchor"]}),
    )?;
    if !wanted.is_null() {
        call(
            core,
            "audit.heads",
            json!({"audit": audit, "heads": steps["heads"]}),
        )?;
    }
    call(core, "audit.tree_done", json!({"audit": audit}))?;
    Ok(audit)
}

#[test]
fn tree_anchors_are_judged_as_the_vectors_say() {
    let vectors = vectors();
    let tree = &vectors["tree"];
    let mut org = Org::founded(&tree["chain"], "manual");
    for vector in tree["anchors"].as_array().unwrap() {
        // The vectors hold no events for these heads, so the leaf's own
        // event is trusted and the tree's checks alone decide.
        let leaf = &vector["proof"]["leaf"];
        let trusted = if leaf.is_null() {
            Value::Null
        } else {
            json!([leaf["seq"], leaf["hash"]])
        };
        let start = json!({
            "chain": {"org": tree["chain"]},
            "log": org.log,
            "server_key": tree["server_key"],
            "trusted": trusted,
            "pin": vector["pin"],
        });
        let steps = json!({
            "checkpoints": [],
            "anchor": {"head": vector["heads"].as_array().unwrap().last(), "proof": vector["proof"]},
            "heads": vector["heads"],
        });
        let verdict = match anchored(&mut org.core, start, &steps)
            .and_then(|audit| call(&mut org.core, "audit.finish", json!({"audit": audit})))
        {
            Ok(verified) => json!({"ok": verified["pin"]}),
            Err(error) => json!({"error": error["message"]}),
        };
        assert_eq!(verdict, vector["verdict"], "{}", vector["name"]);
    }
}

#[test]
fn an_operator_chain_is_verified_page_by_page() {
    let vectors = vectors();
    let audit = &vectors["audit"];
    let events = audit["events"].as_array().unwrap();
    let start = json!({"chain": "server", "server_key": audit["server_key"]});
    let steps = json!({"checkpoints": [], "anchor": {"head": null, "proof": null}});
    let mut core = Core::default();

    let handle = anchored(&mut core, start.clone(), &steps).unwrap();
    for page in events.chunks(4) {
        call(
            &mut core,
            "audit.events",
            json!({"audit": handle, "events": page}),
        )
        .unwrap();
    }
    let verified = call(&mut core, "audit.finish", json!({"audit": handle})).unwrap();
    let last = events.last().unwrap();
    assert_eq!(
        verified,
        json!({
            "events": events.len(),
            "checkpoints": 0,
            "cosignatures": 0,
            "last": [last["seq"], last["hash"]],
            "tree": null,
            "leaf": null,
            "pin": null,
        })
    );

    let mut altered = events.clone();
    altered[1]["outcome"] = json!("denied");
    let handle = anchored(&mut core, start.clone(), &steps).unwrap();
    let error = call(
        &mut core,
        "audit.events",
        json!({"audit": handle, "events": altered}),
    )
    .unwrap_err();
    assert_eq!(
        error,
        json!({"kind": "protocol", "message": "audit event was altered"})
    );
    call(&mut core, "audit.finish", json!({"audit": handle})).unwrap_err();

    // The vectors' checkpoint is about an organization's chain.
    let foreign = json!({
        "checkpoints": [{"seq": 6, "checkpoint": audit["checkpoint"]}],
        "anchor": {"head": null, "proof": null},
    });
    let error = anchored(&mut core, start, &foreign).unwrap_err();
    assert_eq!(
        error["message"],
        "checkpoint 6 names another chain or position"
    );
}

#[test]
fn an_organizations_chain_needs_its_own_log_and_ended_handles_are_refused() {
    let vectors = vectors();
    let key = &vectors["audit"]["server_key"];
    let mut org = Org::new("manual");
    let id =
        call(&mut org.core, "log.view", json!({"log": org.log})).unwrap()["state"]["org"].take();
    for (chain, log) in [(&id, Value::Null), (&json!(Id::random()), org.log.clone())] {
        let error = call(
            &mut org.core,
            "audit.start",
            json!({"chain": {"org": chain}, "server_key": key, "log": log}),
        )
        .unwrap_err();
        assert_eq!(error["kind"], "request");
    }
    let start = json!({"chain": {"org": id}, "server_key": key, "log": org.log});
    for end in ["audit.finish", "audit.free"] {
        let audit = call(&mut org.core, "audit.start", start.clone()).unwrap();
        let _ = call(&mut org.core, end, json!({"audit": audit}));
        for name in ["audit.tree_done", "audit.finish", "audit.free"] {
            let error = call(&mut org.core, name, json!({"audit": audit})).unwrap_err();
            assert_eq!(error["message"], "unknown audit handle", "{end}, {name}");
        }
    }
    // A log freed under a running verification stops it.
    let audit = call(&mut org.core, "audit.start", start).unwrap();
    call(&mut org.core, "log.free", json!({"log": org.log})).unwrap();
    let error = call(
        &mut org.core,
        "audit.checkpoints",
        json!({"audit": audit, "checkpoints": []}),
    )
    .unwrap_err();
    assert_eq!(error["message"], "unknown log handle");
}

#[test]
fn a_checkpoint_is_cosignable_when_it_is_the_servers_and_names_a_known_log_head() {
    let mut org = Org::new("manual");
    let server = CompositeKey::generate();
    let view = call(&mut org.core, "log.view", json!({"log": org.log})).unwrap();
    let payload = CheckpointPayload {
        chain: None,
        org: serde_json::from_value(view["state"]["org"].clone()).unwrap(),
        seq: 3,
        hash: Hash::default(),
        log_head: serde_json::from_value(view["state"]["head"].clone()).unwrap(),
        time: TIME,
    };
    let mut judge = |payload: &CheckpointPayload, key: &CompositeKey| {
        let checkpoint = Checkpoint::sign(payload, key).unwrap();
        call(
            &mut org.core,
            "audit.cosignable",
            json!({
                "log": org.log,
                "server_key": server.public_key(),
                "entry": {"seq": 3, "checkpoint": checkpoint},
            }),
        )
    };
    assert_eq!(judge(&payload, &server), Ok(Value::Null));

    let message = |result: Result<Value, Value>| result.unwrap_err()["message"].take();
    assert_eq!(
        message(judge(&payload, &CompositeKey::generate())),
        "checkpoint 3 is not signed by the server"
    );
    let elsewhere = CheckpointPayload {
        seq: 4,
        ..payload.clone()
    };
    assert_eq!(
        message(judge(&elsewhere, &server)),
        "checkpoint 3 names another chain or position"
    );
    let unknown = CheckpointPayload {
        log_head: Some(Hash::default()),
        ..payload
    };
    assert_eq!(
        message(judge(&unknown, &server)),
        "checkpoint 3 names a membership log head this client never saw"
    );
}

#[test]
fn a_draft_carries_what_it_brings_about() {
    let mut org = Org::new("manual");
    let (user, store) = (Id::random(), Id::random());
    org.change(&json!({"operation": "create_store", "store": store}));
    let own = org.device["user"].clone();
    let grant = |role: &str, expires: Value| {
        json!({
            "operation": "grant_store",
            "store": store,
            "principal": {"user": own},
            "role": role,
            "expires": expires,
        })
    };
    let expiring = org
        .draft(&json!({}), &grant("admin", json!(TIME + 60_000)))
        .unwrap();
    assert_eq!(
        expiring["consequences"],
        json!([{"consequence": "store_admins_expire", "store": store}])
    );
    let member = json!({"operation": "set_role", "user": user, "role": "member"});
    let draft = org.draft(&json!({}), &member).unwrap();
    assert_eq!(draft["consequences"], json!([]));
}

fn certificates(values: &Value) -> Vec<Vec<u8>> {
    values
        .as_array()
        .unwrap()
        .iter()
        .map(|text| STANDARD.decode(text.as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn every_attestation_vector_gets_its_report_with_the_boot_keys_of_the_log() {
    let vectors = vectors();
    let attestation = &vectors["attestation"];
    let anchors = Anchors::from_certificates(
        &certificates(&attestation["google"]),
        &certificates(&attestation["yubico"]),
    );
    let genesis: Envelope =
        serde_json::from_value(vectors["scenarios"][0]["genesis"].clone()).unwrap();
    let log = OrgLog::genesis(genesis).unwrap();
    for case in attestation["cases"].as_array().unwrap() {
        let mut state = log.state().clone();
        state.policy = BTreeMap::from([(
            "attestation_boot_keys".to_owned(),
            PolicyState {
                scope: Scope::Server,
                value: case["attestation_boot_keys"].clone(),
                seq: 1,
                time: TIME,
                author: Id::random(),
            },
        )]);
        let device = serde_json::from_value(case["record"].clone()).unwrap();
        let report = view::attestation(
            &state,
            &device,
            &anchors,
            attestation["now"].as_u64().unwrap(),
        );
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            case["report"],
            "{}",
            case["name"]
        );
    }
}

#[test]
fn the_attestation_call_trusts_the_bundled_anchors_and_matches_the_devices_keys() {
    let mut org = Org::new("manual");
    let chain: Vec<String> =
        include_str!("../../pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-82.pem")
            .split("-----BEGIN CERTIFICATE-----")
            .skip(1)
            .map(|block| {
                let body = block.split("-----END").next().unwrap();
                body.split_whitespace().collect()
            })
            .collect();
    let mut device = org.device.clone();
    device["kind"] = json!("age");
    let mut report = |device: &Value, now: u64| {
        call(
            &mut org.core,
            "device.attestation",
            json!({"log": org.log, "device": device, "now": now}),
        )
        .unwrap()
    };
    assert_eq!(report(&device, TIME), json!({"evidence": "none"}));

    device["attestation"] = json!({"platform": "yubikey-piv", "signing": [], "agreement": chain});
    device["recipient"] =
        json!("age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu");
    assert_eq!(report(&device, TIME), json!({"evidence": "yubikey"}));
    // The recipient of the identity in slot 83.
    device["recipient"] =
        json!("age1yubikey1qtskfvn56ajdxnpznm6zcjcuxud77pgw7erx4ztdk9jxuarwdpxc6mnkfrp");
    assert_eq!(report(&device, TIME), json!({"evidence": "foreign"}));

    let vectors = vectors();
    let attestation = &vectors["attestation"];
    let phone = attestation["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["report"]["evidence"] == "phone")
        .unwrap();
    assert_eq!(
        report(
            &phone["record"],
            attestation["now"].as_u64().unwrap() * 1000
        ),
        json!({"evidence": "invalid", "reason": "unknown-root"})
    );
}
