// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Replays traces of the Quint model in `pasejo-mobile/model/device.qnt`
//! against a phone's [`Device`] and the real server. Each step of a trace is
//! one call into the core, one change by the organization or another
//! device, the network going away or coming back, or the system ending the
//! app; the replay does the same, checks the core's answer against the
//! model's outcome, and compares the phone and the audit trail with the
//! model after every step.
//!
//! The phone reaches the server through a proxy that refuses connections
//! while the model's network is down. The traces come from the model's
//! `traces.sh device`: `model/device-traces/` holds one per witness, and
//! `PASEJO_DEVICE_TRACES` names another directory to replay instead, such
//! as fresh random runs.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::phones::{Laptop, Phone, approve, laptop, phone, sign_in, sync};
use common::{Harness, NewStore};
use pasejo_client::keys::KeyRing;
use pasejo_client::store::{Changes, Snapshot};
use pasejo_mobile::{Device, MobileError, PolicyEntry, PolicyValue};
use pasejo_protocol::Id;
use pasejo_protocol::log::{Body, OrgLog, Settings};
use serde_json::Value;

const SECRET: &str = "example";
const HISTORY: i64 = 10;
// The model's unlock period is two ticks. The policy accepts no period
// shorter than 10 seconds, so a tick is 5 seconds.
const UNLOCK_MAX_SECONDS: i64 = 10;
const TICK_MILLIS: u64 = 5_000;

fn int(value: &Value) -> i64 {
    value["#bigint"]
        .as_str()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_else(|| panic!("{value} is not an ITF integer"))
}

fn set(value: &Value) -> &[Value] {
    value["#set"]
        .as_array()
        .unwrap_or_else(|| panic!("{value} is not an ITF set"))
}

fn map(value: &Value) -> &[Value] {
    value["#map"]
        .as_array()
        .unwrap_or_else(|| panic!("{value} is not an ITF map"))
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} of {value} is not a string"))
}

fn flag(value: &Value, field: &str) -> bool {
    value[field]
        .as_bool()
        .unwrap_or_else(|| panic!("{field} of {value} is not a boolean"))
}

/// A model map from store names to integers.
fn versions(value: &Value) -> BTreeMap<String, i64> {
    map(value)
        .iter()
        .map(|pair| (pair[0].as_str().unwrap().to_owned(), int(&pair[1])))
        .collect()
}

fn names(value: &Value) -> BTreeSet<String> {
    set(value)
        .iter()
        .map(|name| name.as_str().unwrap().to_owned())
        .collect()
}

/// The text of the secret at `version`.
fn value(version: i64) -> String {
    format!("secret-{version}")
}

/// A TCP proxy in front of the harness that refuses connections, and cuts
/// the open ones, while the network is down.
struct Network {
    url: String,
    up: Arc<AtomicBool>,
    connections: Arc<Mutex<Vec<TcpStream>>>,
}

impl Network {
    fn start(target: &str) -> Self {
        let target = target.trim_start_matches("http://").to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let up = Arc::new(AtomicBool::new(true));
        let connections: Arc<Mutex<Vec<TcpStream>>> = Arc::default();
        let (accepting, open) = (Arc::clone(&up), Arc::clone(&connections));
        std::thread::spawn(move || {
            for inbound in listener.incoming() {
                let Ok(inbound) = inbound else { return };
                if !accepting.load(Ordering::SeqCst) {
                    continue;
                }
                let Ok(outbound) = TcpStream::connect(&target) else {
                    continue;
                };
                open.lock()
                    .unwrap()
                    .extend([inbound.try_clone().unwrap(), outbound.try_clone().unwrap()]);
                pipe(inbound.try_clone().unwrap(), outbound.try_clone().unwrap());
                pipe(outbound, inbound);
            }
        });
        Self {
            url,
            up,
            connections,
        }
    }

    fn set(&self, up: bool) {
        self.up.store(up, Ordering::SeqCst);
        if !up {
            for stream in self.connections.lock().unwrap().drain(..) {
                let _ = stream.shutdown(Shutdown::Both);
            }
        }
    }
}

/// Copies `from` into `to` until either side closes.
fn pipe(mut from: TcpStream, mut to: TcpStream) {
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Both);
    });
}

struct Store {
    id: Id,
    ring: KeyRing,
    snapshot: Snapshot,
    version: i64,
}

struct Replay {
    trace: String,
    harness: Harness,
    alice: Laptop,
    log: OrgLog,
    org: Id,
    stores: BTreeMap<String, Store>,
    phone: Phone,
    network: Network,
    /// The phone's clock in ticks of the model.
    ticks: Arc<AtomicU64>,
}

impl Replay {
    async fn new(trace: String, first: &Value) -> Self {
        let harness = Harness::start().await;
        let alice = laptop(&harness, "alice").await;
        let org = Id::random();
        let allowed = first["settings"][0]["#tup"][1].as_bool().unwrap();
        let settings = Settings {
            offline_reads: allowed,
            ..Settings::default()
        };
        let mut log = sync(|| alice.client.create_org(org, "Acme", settings)).unwrap();
        let mut stores = BTreeMap::new();
        for name in names(&first["live"]) {
            let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, &name)).unwrap();
            stores.insert(
                name,
                Store {
                    id: ring.store,
                    ring,
                    snapshot,
                    version: 0,
                },
            );
        }
        let network = Network::start(&harness.url);
        let mut phone = phone(&harness);
        phone.device = Device::create(
            network.url.clone(),
            "phone".into(),
            Arc::clone(&phone.signer),
            Arc::clone(&phone.identity),
            vec![],
        )
        .unwrap();
        sync(|| phone.device.connect(None)).unwrap();
        sign_in(&harness, &phone, "alice").await;
        let genesis = log.genesis_hash().to_string();
        sync(|| phone.device.join(org.to_string(), genesis)).unwrap();
        approve(&alice, &mut log, &phone);
        let mut replay = Self {
            trace,
            harness,
            alice,
            log,
            org,
            stores,
            phone,
            network,
            ticks: Arc::default(),
        };
        let names: Vec<String> = replay.stores.keys().cloned().collect();
        for name in names {
            replay.write(&name, 1);
        }
        replay.configure();
        replay
    }

    /// The phone's clock and the unlock period, which the app sets again
    /// whenever it creates its Device.
    fn configure(&self) {
        let ticks = Arc::clone(&self.ticks);
        self.phone
            .device
            .use_clock(Arc::new(move || ticks.load(Ordering::SeqCst) * TICK_MILLIS));
        self.phone.device.set_device_policy(vec![PolicyEntry {
            key: "unlock_max_seconds".into(),
            value: PolicyValue::Number {
                value: UNLOCK_MAX_SECONDS,
            },
        }]);
    }

    fn write(&mut self, name: &str, times: i64) {
        let store = self.stores.get_mut(name).unwrap();
        for _ in 0..times {
            store.version += 1;
            let mut changes = Changes::default();
            changes
                .secrets
                .insert(SECRET.into(), Some(value(store.version)));
            let (alice, log) = (&self.alice, &self.log);
            store.snapshot = sync(|| {
                alice
                    .client
                    .commit(log, &store.ring, &store.snapshot, &changes)
            })
            .unwrap();
        }
    }

    fn append(&mut self, body: Body) {
        let (alice, log) = (&self.alice, &mut self.log);
        sync(|| alice.client.append_fresh(log, body)).unwrap();
    }

    fn store(&self, name: &str) -> String {
        self.stores[name].id.to_string()
    }

    fn name_of(&self, id: &str) -> String {
        self.stores
            .iter()
            .find(|(_, store)| store.id.to_string() == id)
            .map_or_else(
                || panic!("{}: unknown store {id}", self.trace),
                |(name, _)| name.clone(),
            )
    }

    fn outcome<T>(&self, at: usize, result: &Result<T, MobileError>, expected: &str) {
        let actual = match result {
            Ok(_) => "ok",
            Err(MobileError::Locked) => "Locked",
            Err(MobileError::NotFound) => "NotFound",
            Err(MobileError::Network { .. }) => "Network",
            Err(MobileError::NotSignedIn) => "NotSignedIn",
            Err(_) => "Refused",
        };
        assert_eq!(
            actual,
            expected,
            "{}, state {at}: {result:?}",
            self.trace,
            result = result.as_ref().err()
        );
    }

    async fn apply(&mut self, at: usize, state: &Value) {
        let action = text(state, "lastAction");
        let name = text(state, "lastStore");
        let expected = text(state, "outcome");
        let device = Arc::clone(&self.phone.device);
        match action {
            "allowOffline" | "forbidOffline" => {
                let mut settings = self.log.state().settings;
                settings.offline_reads = action == "allowOffline";
                self.append(Body::OrgSettings { settings });
            }
            "deleteStore" => {
                let store = self.stores[name].id;
                self.append(Body::StoreDelete { store });
            }
            "write" => self.write(name, 1),
            "rewrite" => self.write(name, HISTORY),
            "revoke" => {
                let device: Id = self.phone.device.device_id().parse().unwrap();
                self.append(Body::DeviceRevoke { device });
            }
            "networkUp" => self.network.set(true),
            "networkDown" => self.network.set(false),
            "tick" => {
                self.ticks.fetch_add(1, Ordering::SeqCst);
            }
            "restart" => {
                self.phone.device =
                    Device::restore(device.state(), Arc::clone(&self.phone.signer), vec![])
                        .unwrap();
                self.configure();
            }
            "refresh" => self.outcome(at, &sync(|| device.refresh()), expected),
            "unlock" => {
                let result = sync(|| device.unlock(Arc::clone(&self.phone.identity)));
                if expected == "offline" {
                    self.outcome(at, &result, "ok");
                    assert!(device.offline(), "{}, state {at}: not offline", self.trace);
                } else {
                    self.outcome(at, &result, expected);
                }
            }
            "lock" => device.lock(),
            "reveal" => {
                let result = sync(|| device.reveal(self.store(name), SECRET.into()));
                self.outcome(at, &result, expected);
                if let Ok(secret) = result {
                    let opened = set(&state["opened"]);
                    let version = opened.first().map_or_else(
                        || versions(&state["version"])[name],
                        |copy| versions(copy)[name],
                    );
                    assert_eq!(
                        secret,
                        value(version).into_bytes(),
                        "{}, state {at}",
                        self.trace
                    );
                }
            }
            "signOut" => self.outcome(at, &sync(|| device.sign_out()), expected),
            "signIn" => sign_in(&self.harness, &self.phone, "alice").await,
            other => panic!("{}: unknown action {other}", self.trace),
        }
    }

    /// Compares the phone and the audit trail with the model.
    fn compare(&self, at: usize, state: &Value) {
        let device = &self.phone.device;
        let opened = set(&state["opened"]);
        let open: BTreeSet<String> = opened.first().map_or_else(
            || names(&state["open"]),
            |copy| versions(copy).into_keys().collect(),
        );
        let shown: BTreeSet<String> = device
            .stores()
            .iter()
            .map(|view| self.name_of(&view.id))
            .collect();
        assert_eq!(shown, open, "{}, state {at}: open stores", self.trace);
        assert_eq!(
            device.offline(),
            !opened.is_empty(),
            "{}, state {at}: offline",
            self.trace
        );
        assert_eq!(
            device.signed_in(),
            flag(state, "session"),
            "{}, state {at}: signed in",
            self.trace
        );

        let kept: Value = serde_json::from_str(&device.state()).unwrap();
        let copy: BTreeSet<String> = kept["offline"].as_array().map_or_default(|records| {
            records
                .iter()
                .map(|record| self.name_of(record["store"].as_str().unwrap()))
                .collect()
        });
        assert_eq!(
            copy,
            versions(&state["copy"]).into_keys().collect(),
            "{}, state {at}: offline copy",
            self.trace
        );
        let journal: BTreeMap<String, Vec<i64>> =
            kept["journal"].as_object().map_or_default(|stores| {
                stores
                    .iter()
                    .map(|(id, reads)| {
                        let versions = reads
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|read| read["version"].as_i64().unwrap())
                            .collect();
                        (self.name_of(id), versions)
                    })
                    .collect()
            });
        let modelled: BTreeMap<String, Vec<i64>> = map(&state["journal"])
            .iter()
            .map(|pair| {
                let reads = pair[1].as_array().unwrap();
                let versions = reads.iter().map(|read| int(&read["version"])).collect();
                (pair[0].as_str().unwrap().to_owned(), versions)
            })
            .filter(|(_, versions): &(String, Vec<i64>)| !versions.is_empty())
            .collect();
        assert_eq!(journal, modelled, "{}, state {at}: journal", self.trace);

        let device_id = device.device_id();
        let mut audited: Vec<(String, i64)> = sync(|| self.alice.client.audit_events(self.org, 0))
            .unwrap()
            .into_iter()
            .filter(|event| {
                event.action == "object.read.offline"
                    && event.actor_device.map(|id| id.to_string()) == Some(device_id.clone())
            })
            .map(|event| {
                (
                    self.name_of(&event.store.unwrap().to_string()),
                    i64::try_from(event.version.unwrap()).unwrap(),
                )
            })
            .collect();
        audited.sort();
        let mut expected: Vec<(String, i64)> = set(&state["audited"])
            .iter()
            .map(|read| (text(read, "store").to_owned(), int(&read["version"])))
            .collect();
        expected.sort();
        assert_eq!(audited, expected, "{}, state {at}: audited", self.trace);
    }
}

fn traces() -> Vec<PathBuf> {
    let dir = std::env::var_os("PASEJO_DEVICE_TRACES").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../pasejo-mobile/model/device-traces"),
        PathBuf::from,
    );
    let mut paths: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    paths.sort();
    assert!(!paths.is_empty(), "no traces in {}", dir.display());
    paths
}

#[tokio::test(flavor = "multi_thread")]
async fn the_phone_and_the_server_follow_the_model() {
    for path in traces() {
        let trace = path.file_name().unwrap().to_string_lossy().into_owned();
        let itf: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let states = itf["states"].as_array().unwrap();
        let mut replay = Replay::new(trace, &states[0]).await;
        replay.compare(0, &states[0]);
        for (at, state) in states.iter().enumerate().skip(1) {
            replay.apply(at, state).await;
            // Reads and log entries carry the time of their step, so the
            // next step starts at a later millisecond.
            tokio::time::sleep(Duration::from_millis(2)).await;
            replay.compare(at, state);
        }
    }
}
