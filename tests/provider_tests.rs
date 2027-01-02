// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo provider` driven the way secretspec drives it: newline-delimited
//! JSON-RPC frames of the Secret Provider Protocol on stdin and stdout.

mod common;

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{StoreScaffold, TEST_PUBLIC_KEY, pasejo};
use serde_json::{Value, json};

const DATABASE: &str = "hunter2\nusername:   alice\nhost: db.example.com";

/// How long a test waits for one frame before it fails, so a session that
/// stops answering fails the test instead of hanging it.
const REPLY_TIMEOUT: Duration = Duration::from_secs(20);

fn scaffold() -> StoreScaffold {
    let scaffold = StoreScaffold::new()
        .store("primary")
        .identity()
        .recipient()
        .secret("database", DATABASE)
        .secret("secretspec/demo/default/API_TOKEN", "tok-123456");
    pasejo(&scaffold.config)
        .args(["store", "add", "--name", "other", "--path"])
        .arg(scaffold.path().join("other-store"))
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["identity", "add", "--store", "other", "--file"])
        .arg(scaffold.path().join("identity"))
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args([
            "recipient",
            "add",
            "--allow-classic",
            "--store",
            "other",
            "--public-key",
        ])
        .arg(TEST_PUBLIC_KEY)
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["secret", "add", "--store", "other", "database"])
        .write_stdin("from-the-other-store")
        .assert()
        .success();
    scaffold
}

/// One provider session: the child, its stdin, and the frames it writes.
struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    frames: Receiver<String>,
    next_id: u64,
}

impl Session {
    fn start(scaffold: &StoreScaffold) -> Self {
        let mut child = Command::new(assert_cmd::cargo::cargo_bin("pasejo"))
            .arg("provider")
            .env("PASEJO_CONFIG", &scaffold.config)
            .env("PASEJO_DATA_DIR", common::data_dir(&scaffold.config))
            .env("PASEJO_DISABLE_HOOK_THROTTLING", "1")
            .env_remove("LANGUAGE")
            .env("LANG", "en")
            .env("LC_ALL", "en")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let (sender, frames) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let stdin = child.stdin.take();
        Self {
            child,
            stdin,
            frames,
            next_id: 1,
        }
    }

    fn deadline() -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        u64::try_from(now.as_millis()).unwrap() + 60_000
    }

    /// Sends one request and returns the response frame that answers it.
    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "_meta": { "deadline_unix_ms": Self::deadline() },
            "params": params,
        });
        let stdin = self.stdin.as_mut().unwrap();
        writeln!(stdin, "{frame}").unwrap();
        stdin.flush().unwrap();
        let line = self
            .frames
            .recv_timeout(REPLY_TIMEOUT)
            .unwrap_or_else(|_| panic!("no answer to {method}"));
        let response: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(response["id"], json!(id), "{line}");
        response
    }

    fn initialize(&mut self, uri: &str) -> Value {
        self.call(
            "rpc.initialize",
            json!({
                "protocol": "secretspec.provider",
                "versions": [1],
                "client": { "name": "pasejo-tests", "version": "1" },
                "limits": { "max_frame_bytes": 1_048_576, "max_in_flight": 8 },
                "application": {
                    "scheme": "pasejo",
                    "uri": uri,
                    "context": {
                        "project": "demo",
                        "profile": "default",
                        "base_dir": null,
                        "reason": null,
                    },
                },
            }),
        )
    }

    fn get(&mut self, address: Value) -> Value {
        self.call("provider.get", json!({ "address": address }))
    }

    /// Shuts the session down and returns what the child wrote to stderr.
    fn shutdown(mut self) -> String {
        let response = self.call("rpc.shutdown", json!({}));
        assert_eq!(response["result"], json!({}));
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        let mut stderr = String::new();
        std::io::Read::read_to_string(&mut self.child.stderr.take().unwrap(), &mut stderr).unwrap();
        assert!(status.success(), "{status:?}: {stderr}");
        stderr
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.child.kill();
    }
}

fn native(coordinates: Value) -> Value {
    json!({ "kind": "native", "coordinates": coordinates })
}

fn convention(key: &str) -> Value {
    json!({ "kind": "convention", "project": "demo", "profile": "default", "key": key })
}

fn found(value: &str) -> Value {
    json!({ "status": "found", "value": value, "expires_at_unix_ms": null })
}

#[test]
fn initialize_advertises_reads_and_names_the_store() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    let response = session.initialize("pasejo://primary");
    let result = &response["result"];
    assert_eq!(result["protocol"], json!("secretspec.provider"));
    assert_eq!(
        result["methods"],
        json!([
            "provider.get",
            "provider.get_many",
            "provider.resolve_address"
        ])
    );
    let provider = &result["application"]["provider"];
    assert_eq!(provider["name"], json!("pasejo"));
    assert_eq!(provider["display_uri"], json!("pasejo://primary"));
    assert_eq!(provider["supported_coordinates"], json!(["field", "vault"]));
    assert_eq!(provider["generated_value_persistence"], json!("ephemeral"));
    assert_eq!(
        provider["physical_store_path"],
        json!(scaffold.store_path().to_str().unwrap())
    );
    assert_eq!(session.shutdown(), "");
}

#[test]
fn convention_addresses_follow_the_template() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://primary");
    let resolved = session.call(
        "provider.resolve_address",
        json!({ "address": convention("API_TOKEN") }),
    );
    assert_eq!(
        resolved["result"]["coordinates"],
        json!({ "item": "secretspec/demo/default/API_TOKEN" })
    );
    assert_eq!(
        session.get(convention("API_TOKEN"))["result"],
        found("tok-123456")
    );
    assert_eq!(
        session.get(convention("UNKNOWN"))["result"],
        json!({ "status": "missing" })
    );
    session.shutdown();
}

#[test]
fn a_custom_template_and_the_default_store_apply() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://?template=%7Bkey%7D&offline=true");
    assert_eq!(
        session.get(convention("database"))["result"],
        found("hunter2")
    );
    session.shutdown();
}

#[test]
fn native_addresses_select_lines_fields_and_stores() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://primary");
    assert_eq!(
        session.get(native(json!({ "item": "database" })))["result"],
        found("hunter2")
    );
    assert_eq!(
        session.get(native(json!({ "item": "database", "field": "username" })))["result"],
        found("alice")
    );
    assert_eq!(
        session.get(native(json!({ "item": "database", "field": "line:-1" })))["result"],
        found("host: db.example.com")
    );
    assert_eq!(
        session.get(native(json!({ "item": "database", "vault": "other" })))["result"],
        found("from-the-other-store")
    );
    assert_eq!(
        session.get(native(json!({ "item": "database", "field": "port" })))["result"],
        json!({ "status": "missing" })
    );
    assert_eq!(
        session.get(native(json!({ "item": "missing" })))["result"],
        json!({ "status": "missing" })
    );
    session.shutdown();
}

#[test]
fn get_many_answers_in_request_order() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://primary");
    let response = session.call(
        "provider.get_many",
        json!({ "requests": [
            { "name": "USER", "address": native(json!({ "item": "database", "field": "username" })) },
            { "name": "NOTHING", "address": native(json!({ "item": "missing" })) },
            { "name": "OTHER", "address": native(json!({ "item": "database", "vault": "other" })) },
            { "name": "TOKEN", "address": convention("API_TOKEN") },
        ]}),
    );
    assert_eq!(
        response["result"],
        json!({ "results": [
            { "name": "USER", "status": "found", "value": "alice", "expires_at_unix_ms": null },
            { "name": "NOTHING", "status": "missing" },
            { "name": "OTHER", "status": "found", "value": "from-the-other-store", "expires_at_unix_ms": null },
            { "name": "TOKEN", "status": "found", "value": "tok-123456", "expires_at_unix_ms": null },
        ]})
    );
    session.shutdown();
}

#[test]
fn invalid_addresses_are_refused_without_naming_them() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://primary");
    for address in [
        native(json!({ "item": "database", "field": "line:0" })),
        native(json!({ "item": "database", "section": "login" })),
    ] {
        let response = session.get(address);
        assert_eq!(response["error"]["code"], json!(-32602), "{response}");
        assert_eq!(response["error"]["data"]["kind"], json!("invalid_params"));
        assert!(!response.to_string().contains("database"), "{response}");
    }
    let response = session.call(
        "provider.set",
        json!({ "address": native(json!({ "item": "database" })), "value": "x" }),
    );
    assert_eq!(
        response["error"]["data"]["kind"],
        json!("capability_required")
    );
    session.shutdown();
}

#[test]
fn an_unknown_store_in_the_uri_fails_initialization() {
    let scaffold = scaffold();
    let mut session = Session::start(&scaffold);
    let response = session.initialize("pasejo://nowhere");
    assert_eq!(response["error"]["data"]["kind"], json!("invalid_params"));
}

#[test]
fn a_failed_decryption_is_reported_by_kind_alone() {
    let scaffold = scaffold();
    std::fs::write(scaffold.store_path(), b"not an age file").unwrap();
    let mut session = Session::start(&scaffold);
    session.initialize("pasejo://primary");
    let response = session.get(native(json!({ "item": "database" })));
    assert_eq!(
        response["error"]["data"],
        json!({ "kind": "operation_failed", "retryable": false })
    );
    assert!(!response.to_string().contains("database"), "{response}");
    assert_eq!(session.shutdown(), "");
}

#[cfg(target_os = "linux")]
#[test]
fn register_writes_the_claim_secretspec_reads() {
    let scaffold = StoreScaffold::new();
    pasejo(&scaffold.config)
        .args(["provider", "register", "--scheme", "pasejo-work"])
        .env("XDG_CONFIG_HOME", scaffold.path())
        .assert()
        .success();
    let claim = scaffold
        .path()
        .join("secretspec/providers.d/pasejo-work.secretspec.json");
    let claim: Value = serde_json::from_slice(&std::fs::read(claim).unwrap()).unwrap();
    let executable = std::path::Path::new(claim["executable"].as_str().unwrap());
    assert!(executable.is_absolute());
    assert_eq!(
        executable,
        std::fs::canonicalize(assert_cmd::cargo::cargo_bin("pasejo")).unwrap()
    );
    assert_eq!(
        claim["environment"],
        json!(["PASEJO_*", "PINENTRY_PROGRAM"])
    );
}

/// The directory secretspec reads claims from when `XDG_CONFIG_HOME` and
/// `HOME` are both `base`.
#[cfg(unix)]
fn claim_directory(base: &std::path::Path) -> std::path::PathBuf {
    base.join(if cfg!(target_os = "macos") {
        "Library/Application Support/SecretSpec/providers.d"
    } else {
        "secretspec/providers.d"
    })
}

#[cfg(unix)]
fn permissions(path: &std::path::Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[cfg(unix)]
#[test]
fn register_creates_private_directories_under_a_permissive_umask() {
    let scaffold = StoreScaffold::new();
    let base = scaffold.path().join("base");
    assert_cmd::Command::new("sh")
        .args(["-c", "umask 002; exec \"$0\" provider register"])
        .arg(assert_cmd::cargo::cargo_bin("pasejo"))
        .env("PASEJO_CONFIG", &scaffold.config)
        .env("PASEJO_DATA_DIR", common::data_dir(&scaffold.config))
        .env_remove("LANGUAGE")
        .env("LANG", "en")
        .env("LC_ALL", "en")
        .env("XDG_CONFIG_HOME", &base)
        .env("HOME", &base)
        .assert()
        .success();
    let directory = claim_directory(&base);
    assert!(directory.join("pasejo.secretspec.json").is_file());
    for created in directory
        .ancestors()
        .take_while(|path| path.starts_with(&base))
    {
        assert_eq!(permissions(created), 0o700, "{}", created.display());
    }
}

#[cfg(unix)]
#[test]
fn register_warns_about_a_group_writable_ancestor_and_leaves_it_alone() {
    use std::os::unix::fs::PermissionsExt;

    let scaffold = StoreScaffold::new();
    let base = scaffold.path().join("base");
    std::fs::create_dir(&base).unwrap();
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o775)).unwrap();
    let canonical = std::fs::canonicalize(&base).unwrap();
    let canonical = canonical.display();
    pasejo(&scaffold.config)
        .args(["provider", "register"])
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .env("XDG_CONFIG_HOME", &base)
        .env("HOME", &base)
        .assert()
        .success()
        .stderr(predicates::str::contains(format!(
            "secretspec lehnt diese Registrierung ab, solange {canonical} für die Gruppe oder \
             andere beschreibbar ist; 'chmod go-w \"{canonical}\"' behebt das."
        )));
    assert_eq!(permissions(&base), 0o775);
}
