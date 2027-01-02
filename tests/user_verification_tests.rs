// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! User verification of `pasejo browser host` against a fake polkit
//! authority.
//!
//! Each test starts its own `dbus-daemon`, serves
//! `org.freedesktop.PolicyKit1.Authority` on it from the test process and
//! hands the bus to the host as its system bus, so no real authority and no
//! authentication agent is ever asked. The fake records every check it
//! receives. Without `dbus-daemon` the tests skip, unless `CI` is set.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command as StdCommand, Stdio};
use std::sync::{Arc, Mutex};

use assert_cmd::cargo::cargo_bin;
use assert_fs::TempDir;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zbus::{Connection, OwnedVariant, interface};

mod common;
use common::bus::{Bus, tool_available};

const ACTION: &str = "wtf.metio.pasejo.verify-user";
const FEATURE: &str = "passkeys-user-verification";

/// polkit's `ActionDescription`.
type ActionDescription = (
    String,
    String,
    String,
    String,
    String,
    String,
    u32,
    u32,
    u32,
    HashMap<String, String>,
);

/// polkit's `AuthorizationResult`: authorized, challenge and details.
type AuthorizationResult = (bool, bool, HashMap<String, String>);

/// One `CheckAuthorization` call as the fake received it.
struct Check {
    subject_kind: String,
    subject: HashMap<String, OwnedVariant>,
    action: String,
    flags: u32,
}

/// What the fake answers.
#[derive(Clone, Copy)]
struct Policy {
    /// Whether `EnumerateActions` lists the action.
    listed: bool,
    /// The answer to a check without interaction.
    silent: (bool, bool),
    /// The answer to a check that allows interaction, and whether the
    /// details say the person dismissed the dialog.
    interactive: (bool, bool),
}

impl Policy {
    /// The action needs a challenge, and the interactive check ends with
    /// `authorized` and `dismissed`.
    const fn challenge(authorized: bool, dismissed: bool) -> Self {
        Self {
            listed: true,
            silent: (false, true),
            interactive: (authorized, dismissed),
        }
    }
}

struct Authority {
    policy: Policy,
    checks: Arc<Mutex<Vec<Check>>>,
}

#[interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl Authority {
    async fn enumerate_actions(&self, _locale: String) -> Vec<ActionDescription> {
        let mut actions = vec![action("org.example.other")];
        if self.policy.listed {
            actions.push(action(ACTION));
        }
        actions
    }

    async fn check_authorization(
        &self,
        subject: (String, HashMap<String, OwnedVariant>),
        action_id: String,
        _details: HashMap<String, String>,
        flags: u32,
        _cancellation_id: String,
    ) -> (AuthorizationResult,) {
        self.checks.lock().unwrap().push(Check {
            subject_kind: subject.0,
            subject: subject.1,
            action: action_id,
            flags,
        });
        if flags & 1 == 0 {
            let (authorized, challenge) = self.policy.silent;
            return ((authorized, challenge, HashMap::new()),);
        }
        let (authorized, dismissed) = self.policy.interactive;
        let mut details = HashMap::new();
        if dismissed {
            details.insert(String::from("polkit.dismissed"), String::from("true"));
        }
        ((authorized, false, details),)
    }
}

fn action(id: &str) -> ActionDescription {
    (
        id.to_owned(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        0,
        0,
        0,
        HashMap::new(),
    )
}

/// A store holding one secret, a private bus, the fake authority when a
/// policy is given, and a running host whose system bus is that bus.
struct World {
    checks: Arc<Mutex<Vec<Check>>>,
    host: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
    _authority: Option<Connection>,
    _bus: Bus,
    _temp: TempDir,
}

impl World {
    fn new(policy: Option<Policy>) -> Self {
        let scaffold = common::StoreScaffold::new()
            .store("test")
            .identity()
            .recipient()
            .secret("example", "hunter2\nurl: https://example.com\n");
        let bus = Bus::start(scaffold.path());
        let checks = Arc::new(Mutex::new(vec![]));
        let authority = policy.map(|policy| {
            let authority = Authority {
                policy,
                checks: Arc::clone(&checks),
            };
            zbus::block_on(
                zbus::connection::Builder::address(bus.address.as_str())
                    .name("org.freedesktop.PolicyKit1")
                    .serve_at("/org/freedesktop/PolicyKit1/Authority", authority)
                    .build(),
            )
            .unwrap()
        });
        let mut host = StdCommand::new(cargo_bin("pasejo"))
            .args(["browser", "host", "chrome-extension://abcdefgh/"])
            .env("PASEJO_CONFIG", &scaffold.config)
            .env("PASEJO_DATA_DIR", scaffold.path())
            .env_remove("LANGUAGE")
            .env("LANG", "en")
            .env("LC_ALL", "en")
            .env("DBUS_SYSTEM_BUS_ADDRESS", &bus.address)
            .env("DBUS_SESSION_BUS_ADDRESS", &bus.address)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdin = host.stdin.take().unwrap();
        let stdout = host.stdout.take().unwrap();
        Self {
            checks,
            host,
            stdin,
            stdout,
            _authority: authority,
            _bus: bus,
            _temp: scaffold.temp,
        }
    }

    fn request(&mut self, payload: &str) -> serde_json::Value {
        let length = u32::try_from(payload.len()).unwrap();
        self.stdin.write_all(&length.to_ne_bytes()).unwrap();
        self.stdin.write_all(payload.as_bytes()).unwrap();
        self.stdin.flush().unwrap();
        let mut length = [0_u8; 4];
        self.stdout.read_exact(&mut length).unwrap();
        let mut response = vec![0_u8; u32::from_ne_bytes(length) as usize];
        self.stdout.read_exact(&mut response).unwrap();
        serde_json::from_slice(&response).unwrap()
    }

    fn features(&mut self) -> Vec<String> {
        let response = self.request(r#"{"request_id":1,"action":"list_stores"}"#);
        response["features"]
            .as_array()
            .unwrap_or_else(|| panic!("{response}"))
            .iter()
            .map(|feature| feature.as_str().unwrap().to_owned())
            .collect()
    }

    fn create_passkey(&mut self) {
        let created = self.request(
            r#"{"request_id":2,"action":"passkey_create","store":"test","name":"example","origin":"https://login.example.com","rp_id":"example.com","user_handle":"AwMDAwMDAwMDAwMDAwMDAw","user_name":"alice@example.com","algorithms":[-8,-7]}"#,
        );
        assert!(created["registration"].is_object(), "{created}");
    }

    /// Asks for an assertion by the passkey [`Self::create_passkey`] stored,
    /// under the relying party's `requirement`.
    fn get(&mut self, requirement: &str) -> serde_json::Value {
        self.request(&format!(
            r#"{{"request_id":3,"action":"passkey_get","store":"test","name":"example","origin":"https://login.example.com","rp_id":"example.com","client_data_hash":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","user_verification":"{requirement}"}}"#
        ))
    }

    fn flags(&self) -> Vec<u32> {
        self.checks
            .lock()
            .unwrap()
            .iter()
            .map(|check| check.flags)
            .collect()
    }
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.host.kill();
        let _ = self.host.wait();
    }
}

/// Whether the assertion in `response` has the UV bit set: bit 2 of the
/// flags, the byte after the 32 bytes of the relying party's hash.
fn user_verified(response: &serde_json::Value) -> bool {
    let data = response["assertion"]["authenticator_data"]
        .as_str()
        .unwrap_or_else(|| panic!("{response}"));
    let data = URL_SAFE_NO_PAD.decode(data).unwrap();
    data[32] & 0x04 != 0
}

fn assert_refused(response: &serde_json::Value, error: &str) {
    assert_eq!(response["error"], error, "{response}");
    assert!(response.get("assertion").is_none(), "{response}");
}

/// Field 22 of `/proc/<pid>/stat`, counted after the command name.
fn start_time_of(pid: u32) -> u64 {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let (_, after_name) = stat.rsplit_once(')').unwrap();
    after_name
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn the_host_announces_user_verification_when_the_authority_lists_the_action() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy::challenge(true, false)));
    assert!(world.features().iter().any(|feature| feature == FEATURE));
    assert!(world.flags().is_empty());
}

#[test]
fn without_an_authority_on_the_bus_required_verification_is_unavailable() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(None);
    assert!(!world.features().iter().any(|feature| feature == FEATURE));
    world.create_passkey();
    assert_refused(&world.get("required"), "user_verification_unavailable");
}

#[test]
fn an_authority_that_does_not_list_the_action_is_no_verifier() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy {
        listed: false,
        ..Policy::challenge(true, false)
    }));
    assert!(!world.features().iter().any(|feature| feature == FEATURE));
    world.create_passkey();
    assert_refused(&world.get("required"), "user_verification_unavailable");
    assert!(world.flags().is_empty());
}

#[test]
fn an_authorized_challenge_sets_the_user_verified_flag() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy::challenge(true, false)));
    world.create_passkey();
    assert!(world.flags().is_empty());
    let response = world.get("required");
    assert!(user_verified(&response), "{response}");

    let pid = world.host.id();
    let checks = world.checks.lock().unwrap();
    assert_eq!(
        checks.iter().map(|check| check.flags).collect::<Vec<_>>(),
        [0, 1]
    );
    for check in checks.iter() {
        assert_eq!(check.subject_kind, "unix-process");
        assert_eq!(check.action, ACTION);
        let process = &check.subject["pid"];
        assert_eq!(process.value_signature().to_string(), "u");
        assert_eq!(u32::try_from(process.clone()).unwrap(), pid);
        let start_time = &check.subject["start-time"];
        assert_eq!(start_time.value_signature().to_string(), "t");
        assert_eq!(
            u64::try_from(start_time.clone()).unwrap(),
            start_time_of(pid)
        );
    }
}

#[test]
fn a_dismissed_challenge_cancels_the_assertion() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy::challenge(false, true)));
    world.create_passkey();
    assert_refused(&world.get("required"), "user_verification_cancelled");
    assert_eq!(world.flags(), [0, 1]);
}

#[test]
fn a_refused_challenge_fails_the_assertion() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy::challenge(false, false)));
    world.create_passkey();
    assert_refused(&world.get("required"), "user_verification_failed");
    assert_eq!(world.flags(), [0, 1]);
}

#[test]
fn an_action_granted_without_a_challenge_verifies_nobody() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy {
        listed: true,
        silent: (true, false),
        interactive: (true, false),
    }));
    assert!(world.features().iter().any(|feature| feature == FEATURE));
    world.create_passkey();
    assert_refused(&world.get("required"), "user_verification_unavailable");
    let response = world.get("preferred");
    assert!(!user_verified(&response), "{response}");
    assert_eq!(world.flags(), [0, 0]);
}

#[test]
fn prf_outputs_need_verification_the_relying_party_did_not_ask_for_and_stay_the_same() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let mut world = World::new(Some(Policy::challenge(true, false)));
    let created = world.request(
        r#"{"request_id":2,"action":"passkey_create","store":"test","name":"example","origin":"https://login.example.com","rp_id":"example.com","user_handle":"AwMDAwMDAwMDAwMDAwMDAw","user_name":"alice@example.com","algorithms":[-7],"prf":{}}"#,
    );
    assert_eq!(created["registration"]["prf"]["enabled"], true, "{created}");
    assert!(world.flags().is_empty());
    let mut outputs = Vec::new();
    for round in 1..=2 {
        let response = world.request(
            r#"{"request_id":3,"action":"passkey_get","store":"test","name":"example","origin":"https://login.example.com","rp_id":"example.com","client_data_hash":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","user_verification":"discouraged","prf":{"eval":{"first":"AQ","second":"Ag"}}}"#,
        );
        assert!(user_verified(&response), "{response}");
        assert_eq!(world.flags(), [0, 1].repeat(round));
        let results = &response["assertion"]["prf"]["results"];
        for output in ["first", "second"] {
            let output = results[output].as_str().unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(output).unwrap().len(), 32);
        }
        assert_ne!(results["first"], results["second"]);
        outputs.push(results.clone());
    }
    assert_eq!(outputs[0], outputs[1]);
}
