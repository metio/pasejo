// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The `pasejo` CLI against a real server. Every test starts a server, gives
//! each person their own installation (configuration, data directory and
//! age identity in a temporary directory) and runs the built binary as a
//! person would. Commands run in `block_in_place` so the server keeps
//! serving on the other runtime workers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::Duration;

use age::secrecy::ExposeSecret;
use common::faults::{self, Faults};
use common::paddle::{self, PaddleApi};
use common::passkeys::{Algorithm, Authenticator};
use common::svids::{Agent, Issuer, bundle_config};
use common::{Harness, Options, between, capitalize};
use pasejo_client::{Client, DeviceIdentity};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord, digest_text, org_fingerprint};
use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Body, MemberWorkload, OrgLog, RoleChange, Settings, SpiffeTrust};
use pasejo_protocol::{Hash, Id};
use pasejo_server_core::export::{self, OrgArchive};
use pasejo_server_core::plans::{PlanRecord, Status};
use pasejo_server_core::storage::LogStorage;
use pasejo_server_core::storage::plans::PlanStorage;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tempfile::TempDir;

/// The `pasejo` binary, built once per test run. `PASEJO_BIN` names a
/// binary built elsewhere.
fn binary() -> &'static Path {
    static BINARY: OnceLock<PathBuf> = OnceLock::new();
    BINARY.get_or_init(|| {
        if let Ok(path) = std::env::var("PASEJO_BIN") {
            return PathBuf::from(path);
        }
        let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let output = Command::new(cargo)
            .args([
                "build",
                "--quiet",
                "--package",
                "pasejo",
                "--bin",
                "pasejo",
                "--message-format=json",
            ])
            .current_dir(workspace)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|message| message["target"]["name"] == "pasejo")
            .find_map(|message| message["executable"].as_str().map(PathBuf::from))
            .expect("cargo names the pasejo executable")
    })
}

fn sync<T>(work: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(work)
}

/// The outcome of one command.
struct Run {
    success: bool,
    stdout: String,
    stderr: String,
}

impl Run {
    fn from(output: &Output) -> Self {
        Self {
            success: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }

    fn all(&self) -> String {
        format!("{}{}", self.stdout, self.stderr)
    }
}

/// One person's pasejo installation.
struct Installation {
    dir: TempDir,
    url: String,
    recipient: String,
}

impl Installation {
    /// An installation with a global classic age identity and nothing else.
    fn new(harness: &Harness) -> Self {
        let identity = age::x25519::Identity::generate();
        Self::with_identity(
            harness,
            identity.to_string().expose_secret(),
            identity.to_public().to_string(),
        )
    }

    /// An installation with a global post-quantum age identity and nothing
    /// else.
    fn post_quantum(harness: &Harness) -> Self {
        let identity = age::pq::Identity::generate();
        Self::with_identity(
            harness,
            identity.to_string().expose_secret(),
            identity.to_public().to_string(),
        )
    }

    fn with_identity(harness: &Harness, secret: &str, recipient: String) -> Self {
        let installation = Self {
            dir: tempfile::tempdir().unwrap(),
            url: harness.url.clone(),
            recipient,
        };
        let file = installation.identity_file();
        std::fs::write(&file, secret).unwrap();
        installation.ok(&[
            "identity",
            "add",
            "--global",
            "--file",
            file.to_str().unwrap(),
        ]);
        installation
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn identity_file(&self) -> PathBuf {
        self.path().join("identity")
    }

    fn recipient(&self) -> String {
        self.recipient.clone()
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(binary());
        command
            .args(args)
            .current_dir(self.path())
            .env("PASEJO_CONFIG", self.path().join("config.toml"))
            .env("PASEJO_DATA_DIR", self.path().join("data"))
            .env("HOME", self.path())
            .env("XDG_CONFIG_HOME", self.path().join("xdg-config"))
            .env("XDG_DATA_HOME", self.path().join("xdg-data"))
            .env("XDG_RUNTIME_DIR", self.path())
            .env("LANG", "en")
            .env("LC_ALL", "en")
            .env("EDITOR", "false")
            .env("VISUAL", "")
            .env("PASEJO_POLICY_FILE", self.path().join("policy.toml"))
            .env_remove("LANGUAGE")
            .env_remove("PASEJO_DEFAULT_STORE")
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) -> Run {
        sync(|| Run::from(&self.command(args).output().unwrap()))
    }

    fn run_with_input(&self, args: &[&str], input: &str) -> Run {
        sync(|| {
            let mut child = self
                .command(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
            Run::from(&child.wait_with_output().unwrap())
        })
    }

    /// Runs a command that must succeed.
    fn ok(&self, args: &[&str]) -> Run {
        let run = self.run(args);
        assert!(run.success, "pasejo {args:?} failed:\n{}", run.all());
        run
    }

    /// Runs a command that must fail, returning its output.
    fn fails(&self, args: &[&str]) -> String {
        let run = self.run(args);
        assert!(!run.success, "pasejo {args:?} succeeded:\n{}", run.all());
        run.all()
    }

    fn add_secret(&self, name: &str, value: &str) {
        let run = self.run_with_input(&["secret", "add", name], value);
        assert!(run.success, "secret add {name} failed:\n{}", run.all());
    }

    /// Signs in through the device grant, approving it in the browser as
    /// `subject`, and returns what the CLI printed.
    async fn login(&self, harness: &Harness, subject: &str) -> String {
        self.login_with(subject, async |url: String| {
            harness.idp.set_user(
                subject,
                &format!("{subject}@example.com"),
                &capitalize(subject),
            );
            let page = harness.follow_to_callback(&url).await;
            assert_eq!(page.status, StatusCode::OK, "{}", page.text());
            let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
            assert_eq!(
                harness.approve(&approval, "approve").await.status,
                StatusCode::OK
            );
        })
        .await
    }

    /// Signs in through the device grant labelled `label`, with `approve`
    /// following the link the CLI prints and approving the device there,
    /// and returns what the CLI logged.
    async fn login_with(&self, label: &str, approve: impl AsyncFnOnce(String)) -> String {
        let mut child = self
            .command(&[
                "server",
                "login",
                &self.url,
                "--label",
                label,
                "--allow-classic",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (lines, received) = mpsc::channel();
        let stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
        let mut transcript = String::new();
        let url = sync(|| {
            loop {
                let line = received
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap_or_else(|_| {
                        let _ = child.kill();
                        panic!("no sign-in link:\n{transcript}");
                    });
                transcript.push_str(&line);
                transcript.push('\n');
                if let Some(url) = between(&line, "Open ", " in a browser") {
                    break url;
                }
            }
        });
        approve(url).await;
        let status = sync(|| wait(&mut child, Duration::from_secs(60)));
        // Ends once the child closed its standard error.
        for line in received {
            transcript.push_str(&line);
            transcript.push('\n');
        }
        assert!(status, "sign-in failed:\n{transcript}");
        transcript
    }

    /// Creates an organization admitting the classic devices most tests use
    /// and returns its identifier and fingerprint.
    fn create_org(&self, name: &str) -> (String, String) {
        self.create_org_with(name, &["--pq-wrappings", "false"])
    }

    /// Creates an organization with the arguments `extra` and returns its
    /// identifier and fingerprint.
    fn create_org_with(&self, name: &str, extra: &[&str]) -> (String, String) {
        let run = self.ok(&[&["org", "create", name], extra].concat());
        let text = run.all();
        let id = between(&text, "with identifier ", " and fingerprint").unwrap();
        let fingerprint = between(&text, "and fingerprint ", ".").unwrap();
        (id, fingerprint)
    }

    /// Asks to join `org` and returns this device's identifier and
    /// fingerprint.
    fn join(&self, org: &str, fingerprint: &str) -> (String, String) {
        let run = self.ok(&["org", "join", &self.url, org, "--fingerprint", fingerprint]);
        let text = run.all();
        let device = between(&text, "its identifier ", " and fingerprint").unwrap();
        let fingerprint = between(&text, "and fingerprint ", ".").unwrap();
        (device, fingerprint)
    }

    fn store_id(&self, name: &str) -> String {
        let config = std::fs::read_to_string(self.path().join("config.toml")).unwrap();
        let config: toml::Table = config.parse().unwrap();
        config["stores"]
            .as_array()
            .unwrap()
            .iter()
            .find(|store| store["name"].as_str() == Some(name))
            .and_then(|store| store["remote"]["store"].as_str())
            .unwrap()
            .to_owned()
    }
}

fn wait(child: &mut Child, limit: Duration) -> bool {
    let deadline = std::time::Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            return false;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Alice's installation with an organization and a default remote store
/// named `team`; returns the installation and the organization's
/// identifier and fingerprint.
async fn founder(harness: &Harness) -> (Installation, String, String) {
    let alice = Installation::new(harness);
    alice.login(harness, "alice").await;
    let (org, fingerprint) = alice.create_org("acme");
    alice.ok(&["store", "create-remote", "team", "--default"]);
    (alice, org, fingerprint)
}

/// Bob joins `org` as a member with an approved device.
async fn member(
    harness: &Harness,
    admin: &Installation,
    org: &str,
    fingerprint: &str,
) -> Installation {
    person(harness, admin, org, fingerprint, "bob").await
}

/// `name` joins `org` as a member with an approved device.
async fn person(
    harness: &Harness,
    admin: &Installation,
    org: &str,
    fingerprint: &str,
    name: &str,
) -> Installation {
    let installation = Installation::new(harness);
    installation.login(harness, name).await;
    let (device, device_fingerprint) = installation.join(org, fingerprint);
    admin.ok(&["org", "role", &format!("{name}@example.com"), "member"]);
    admin.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    installation
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_login_registers_the_device_and_status_shows_the_session() {
    let harness = Harness::start().await;
    let alice = Installation::new(&harness);
    assert!(
        alice
            .ok(&["server", "status"])
            .all()
            .contains("No server is registered")
    );
    alice.login(&harness, "alice").await;
    let status = alice.ok(&["server", "status"]).all();
    assert!(status.contains(&harness.url), "{status}");
    assert!(status.contains("(alice)"), "{status}");
    assert!(status.contains(", signed in"), "{status}");

    let config = std::fs::read_to_string(alice.path().join("config.toml")).unwrap();
    assert!(
        config.contains(&alice.recipient()),
        "the device uses the global identity's recipient:\n{config}"
    );
    let keys: Vec<_> = std::fs::read_dir(alice.path().join("data/pasejo/servers"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("signing.key"))
        .collect();
    assert_eq!(keys.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&keys[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    alice.ok(&["server", "logout"]);
    let status = alice.ok(&["server", "status"]).all();
    assert!(status.contains("not signed in"), "{status}");
    let refused = alice.fails(&["org", "create", "acme", "--pq-wrappings", "false"]);
    assert!(refused.contains("not signed in"), "{refused}");

    alice.ok(&["server", "logout", "--forget"]);
    let status = alice.ok(&["server", "status"]).all();
    assert!(status.contains("No server is registered"), "{status}");
    assert!(!keys[0].exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_login_signs_up_and_in_with_a_passkey() {
    let harness = Harness::start_with(common::passkeys::options()).await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::EdDsa);
    let alice = Installation::new(&harness);
    for _ in 0..2 {
        let authenticator = &mut authenticator;
        let transcript = alice
            .login_with("Alice", async |url: String| {
                let approval = harness.passkey_approval(authenticator, &url, "Alice").await;
                assert_eq!(
                    harness.approve(&approval, "approve").await.status,
                    StatusCode::OK
                );
            })
            .await;
        assert!(
            transcript.contains(&format!("Signed in to {} as Alice (account ", harness.url)),
            "{transcript}"
        );
    }
    let status = alice.ok(&["server", "status"]).all();
    assert!(status.contains(", signed in"), "{status}");
    alice.create_org("acme");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_login_prints_the_fingerprint_the_approval_page_shows() {
    let harness = Harness::start().await;
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    for (language, before, after, wording) in [
        (
            "en",
            "Open ",
            " in a browser",
            "the approval page shows the sign-in key fingerprint",
        ),
        (
            "de",
            "Öffnen Sie ",
            " in einem Browser",
            "Fingerabdruck des Anmeldeschlüssels",
        ),
    ] {
        let alice = Installation::new(&harness);
        let mut child = alice
            .command(&[
                "server",
                "login",
                &harness.url,
                "--label",
                "laptop",
                "--allow-classic",
            ])
            .env("LANG", language)
            .env("LC_ALL", language)
            .stderr(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut stderr = BufReader::new(child.stderr.take().unwrap());
        let (url, printed) = sync(|| {
            let mut url = None;
            let mut printed = None;
            let mut transcript = String::new();
            loop {
                let start = transcript.len();
                assert!(
                    stderr.read_line(&mut transcript).unwrap() > 0,
                    "no link and fingerprint:\n{transcript}"
                );
                let line = &transcript[start..];
                url = url.or_else(|| between(line, before, after));
                if line.contains(wording) {
                    printed = Some(line.to_owned());
                }
                if let (Some(url), Some(printed)) = (&url, &printed) {
                    return (url.clone(), printed.clone());
                }
            }
        });
        let page = harness.follow_to_callback(&url).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        let shown = between(&page.text(), "<dd><code>", "</code></dd>").unwrap();
        assert_eq!(shown.len(), 44, "{shown}");
        assert!(
            printed.contains(&shown),
            "the page shows {shown}, the CLI printed {printed}"
        );
        let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
        assert_eq!(
            harness.approve(&approval, "approve").await.status,
            StatusCode::OK
        );
        let signed_in = sync(|| wait(&mut child, Duration::from_secs(60)));
        let mut rest = String::new();
        stderr.read_to_string(&mut rest).unwrap();
        assert!(signed_in, "sign-in failed:\n{rest}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_denied_sign_in_fails_without_a_session() {
    let harness = Harness::start().await;
    let alice = Installation::new(&harness);
    let mut child = alice
        .command(&["server", "login", &harness.url, "--allow-classic"])
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let url = sync(|| {
        let mut line = String::new();
        loop {
            line.clear();
            assert!(stderr.read_line(&mut line).unwrap() > 0, "no sign-in link");
            if let Some(url) = between(&line, "Open ", " in a browser") {
                return url;
            }
        }
    });
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let page = harness.follow_to_callback(&url).await;
    let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    harness.approve(&approval, "deny").await;
    assert!(!sync(|| wait(&mut child, Duration::from_secs(60))));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert!(rest.contains("denied in the browser"), "{rest}");
    assert!(
        alice
            .ok(&["server", "status"])
            .all()
            .contains("No server is registered")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn secrets_and_one_time_passwords_round_trip_through_a_remote_store() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    assert!(alice.ok(&["secret", "list"]).stdout.is_empty());

    alice.add_secret(
        "web/github",
        "hunter2\nurl: https://github.com\nusername: alice\n",
    );
    alice.add_secret("db/main", "s3cret\nuser: admin\n");
    let list = alice.ok(&["secret", "list"]).stdout;
    assert_eq!(list.lines().collect::<Vec<_>>(), ["db/main", "web/github"]);
    assert_eq!(
        alice.ok(&["secret", "show", "web/github"]).stdout,
        "hunter2\nurl: https://github.com\nusername: alice\n\n"
    );
    assert_eq!(
        alice
            .ok(&["secret", "show", "web/github", "--field", "username"])
            .stdout
            .trim(),
        "alice"
    );

    alice.ok(&["secret", "move", "web/github", "web/gh"]);
    alice.ok(&["secret", "copy", "web/gh", "web/gh-copy"]);
    alice.ok(&["secret", "remove", "--force", "db/main"]);
    let list = alice.ok(&["secret", "list"]).stdout;
    assert_eq!(list.lines().collect::<Vec<_>>(), ["web/gh", "web/gh-copy"]);
    assert!(
        alice
            .ok(&["secret", "show", "web/gh-copy"])
            .stdout
            .starts_with("hunter2\n")
    );
    let missing = alice.fails(&["secret", "show", "db/main"]);
    assert!(missing.contains("db/main"), "{missing}");

    alice.ok(&["otp", "add", "gh", "--secret", "JBSWY3DPEHPK3PXP"]);
    assert_eq!(alice.ok(&["otp", "list"]).stdout.trim(), "gh");
    let code = alice.ok(&["otp", "show", "gh"]).stdout;
    assert_eq!(code.trim().len(), 6, "{code}");
    alice.ok(&["otp", "move", "gh", "github"]);
    assert_eq!(alice.ok(&["otp", "list"]).stdout.trim(), "github");
    alice.ok(&["otp", "remove", "--force", "github"]);
    assert!(alice.ok(&["otp", "list"]).stdout.trim().is_empty());

    let run = alice.ok(&[
        "exec",
        "--no-redact",
        "--env",
        "TOKEN=web/gh",
        "--",
        "sh",
        "-c",
        "printf %s \"$TOKEN\"",
    ]);
    assert_eq!(run.stdout, "hunter2");
    let resolved = alice.run_with_input(
        &["secret", "resolve"],
        r#"{"token": {"secret": "web/gh"}, "user": {"secret": "web/gh", "field": "username"}}"#,
    );
    assert!(resolved.success, "{}", resolved.all());
    let resolved: Value = serde_json::from_str(&resolved.stdout).unwrap();
    assert_eq!(resolved, json!({"token": "hunter2", "user": "alice"}));

    let query = alice.ok(&["browser", "query", "github.com"]).stdout;
    let query: Value = serde_json::from_str(&query).unwrap();
    let names: Vec<&str> = query["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["web/gh", "web/gh-copy"]);
    assert_eq!(query["results"][0]["username"], "alice");
    assert!(!query.to_string().contains("hunter2"));

    // A second process sees the same store through its own cache.
    alice.add_secret("later", "value\n");
    assert!(alice.ok(&["secret", "list"]).stdout.contains("later"));
    let pin = alice.path().join("data/pasejo/servers");
    assert!(std::fs::read_dir(pin).unwrap().next().is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_names_never_reach_the_server_in_clear() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret(
        "bank/very-unique-secret-name",
        "very-unique-password\nurl: https://very-unique-host.example\n",
    );
    alice.ok(&[
        "otp",
        "add",
        "very-unique-otp-name",
        "--secret",
        "JBSWY3DPEHPK3PXP",
    ]);
    let mut database = Vec::new();
    for entry in std::fs::read_dir(harness.dir.path()).unwrap() {
        let path = entry.unwrap().path();
        if path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("server.db")
        {
            database.extend(std::fs::read(path).unwrap());
        }
    }
    if database.is_empty() {
        // PostgreSQL holds the data elsewhere; the SQLite run covers this.
        return;
    }
    let text = String::from_utf8_lossy(&database);
    for name in [
        "very-unique-secret-name",
        "very-unique-host",
        "very-unique-otp-name",
        "team",
        "very-unique-password",
    ] {
        assert!(!text.contains(name), "{name} is in the database");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn remote_stores_refuse_commands_that_only_apply_to_files() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    for args in [
        vec!["recipient", "list"],
        vec!["hook", "set", "--pull", "true"],
        vec![
            "store",
            "merge",
            "--common-ancestor",
            "a",
            "--current-version",
            "b",
            "--other-version",
            "c",
        ],
    ] {
        let refused = alice.fails(&args);
        assert!(refused.contains("is a remote store"), "{args:?}: {refused}");
    }
    let not_remote = alice.fails(&["store", "rekey", "--store", "missing"]);
    assert!(not_remote.contains("missing"), "{not_remote}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_reads_after_a_grant_and_loses_access_when_it_ends() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\nurl: https://github.com\n");
    alice.add_secret("web/gitlab", "other\n");

    let bob = Installation::new(&harness);
    bob.login(&harness, "bob").await;
    let wrong = bob.fails(&[
        "org",
        "join",
        &harness.url,
        &org,
        "--fingerprint",
        "0000 0000",
    ]);
    assert!(wrong.contains("does not match"), "{wrong}");
    let missing = bob.fails(&["org", "join", &harness.url, &org]);
    assert!(missing.contains("--fingerprint"), "{missing}");
    let (device, device_fingerprint) = bob.join(&org, &fingerprint);
    let pending = bob.fails(&["org", "stores"]);
    assert!(pending.contains("waits for approval"), "{pending}");

    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices.contains(&device) && devices.contains("pending"),
        "{devices}"
    );
    let not_member = alice.fails(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    assert!(not_member.contains("is not a member"), "{not_member}");
    alice.ok(&["org", "role", "bob@example.com", "member"]);
    let wrong = alice.fails(&["org", "approve", &device, "--fingerprint", "1234"]);
    assert!(wrong.contains("does not match"), "{wrong}");
    alice.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices
            .lines()
            .any(|line| line.contains(&device) && line.contains("active")),
        "{devices}"
    );
    assert!(
        bob.ok(&["org", "join", &harness.url, &org])
            .all()
            .contains("is active")
    );

    let store = alice.store_id("team");
    let stores = bob.ok(&["org", "stores"]).all();
    assert!(
        stores.contains("no store this device sees"),
        "bob has no grant yet: {stores}"
    );
    let no_keys = bob.fails(&["store", "add-remote", &store, "--name", "team"]);
    assert!(
        no_keys.contains("lacks") || no_keys.contains("permission"),
        "{no_keys}"
    );
    assert!(
        bob.ok(&["store", "list"]).stdout.trim().is_empty(),
        "a store that does not open stays unregistered"
    );

    let granted = alice
        .ok(&["store", "grant", "bob@example.com", "reader"])
        .all();
    assert!(
        granted.contains("done: give 1 devices the keys"),
        "{granted}"
    );
    let stores = bob.ok(&["org", "stores"]).stdout;
    assert!(
        stores
            .lines()
            .any(|line| line.contains(&store) && line.contains("team") && line.contains("reader")),
        "{stores}"
    );
    let added = bob
        .ok(&["store", "add-remote", &store, "--name", "team", "--default"])
        .all();
    assert!(
        added.contains("Registered the remote store team as 'team'"),
        "{added}"
    );
    assert!(
        bob.ok(&["secret", "show", "web/github"])
            .stdout
            .starts_with("hunter2\n")
    );
    let read_only = bob.run_with_input(&["secret", "add", "mine"], "x\n");
    assert!(!read_only.success);
    assert!(
        read_only.all().contains("permission"),
        "{}",
        read_only.all()
    );

    alice.ok(&["store", "grant", "bob@example.com", "writer"]);
    bob.add_secret("from-bob", "b\n");
    assert!(alice.ok(&["secret", "list"]).stdout.contains("from-bob"));

    let continues = alice.ok(&["store", "rotation", "bob@example.com"]).all();
    assert!(continues.contains("still has access"), "{continues}");
    let ended = alice
        .ok(&["store", "grant", "bob@example.com", "none"])
        .all();
    assert!(ended.contains("done: rotate the keys of store"), "{ended}");
    let refused = bob.fails(&["secret", "show", "web/github"]);
    assert!(
        refused.contains("permission") || refused.contains("lacks"),
        "{refused}"
    );

    let rotation = alice.ok(&["store", "rotation", "bob@example.com"]).stdout;
    assert!(
        rotation.lines().any(|line| line == "web/github"),
        "bob read web/github: {rotation}"
    );
    assert!(
        !rotation.contains("web/gitlab"),
        "bob never read web/gitlab: {rotation}"
    );
    let rekeyed = alice.ok(&["store", "rekey"]).all();
    assert!(rekeyed.contains("Rewrote 3 entries"), "{rekeyed}");
    let rotation = alice.ok(&["store", "rotation", "bob@example.com"]).all();
    assert!(
        rotation.contains("fetched nothing that still needs rotating"),
        "{rotation}"
    );
    assert!(
        alice
            .ok(&["secret", "show", "web/github"])
            .stdout
            .starts_with("hunter2\n")
    );

    alice.ok(&["org", "revoke", &device]);
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(!devices.contains(&device), "{devices}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approving_a_device_hands_it_the_keys_of_the_approvers_stores() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("db", "s3cret\n");
    let store = alice.store_id("team");

    let laptop = Installation::new(&harness);
    laptop.login(&harness, "alice").await;
    let (device, device_fingerprint) = laptop.join(&org, &fingerprint);
    let approved = alice
        .ok(&[
            "org",
            "approve",
            &device,
            "--fingerprint",
            &device_fingerprint,
        ])
        .all();
    // The device reads before anyone runs org actions --run.
    laptop.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(laptop.ok(&["secret", "show", "db"]).stdout, "s3cret\n\n");
    assert!(approved.contains("Recorded device.add"), "{approved}");
    assert!(
        approved.contains("done: give 1 devices the keys"),
        "{approved}"
    );
    assert!(!approved.contains("have not handed"), "{approved}");
    assert!(
        alice
            .ok(&["org", "actions"])
            .all()
            .contains("No pending actions")
    );
}

/// The approval code `org join` printed in `text`.
fn approval_code(text: &str) -> String {
    between(text, "approval code is ", ".").unwrap()
}

/// Lets the next command of `installation` look for pending devices again.
fn forget_notice_checks(installation: &Installation) {
    let servers = installation.path().join("data/pasejo/servers");
    for device in std::fs::read_dir(servers).unwrap() {
        let file = device.unwrap().path().join("notices.json");
        if file.exists() {
            std::fs::remove_file(file).unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_device_of_the_same_person_is_announced_and_approved_by_its_code() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["store", "grant", "bob@example.com", "writer"]);
    let store = alice.store_id("team");
    bob.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    bob.add_secret("db", "s3cret\n");

    let laptop = Installation::new(&harness);
    laptop.login(&harness, "bob").await;
    let joined = laptop.ok(&[
        "org",
        "join",
        &laptop.url,
        &org,
        "--fingerprint",
        &fingerprint,
    ]);
    // Without a terminal there is no QR code to scan.
    assert_eq!(joined.stdout, "");
    let code = approval_code(&joined.all());
    let device = between(&joined.all(), "its identifier ", " and fingerprint").unwrap();

    // Another person's device is nobody else's business.
    forget_notice_checks(&alice);
    let others = alice.ok(&["secret", "list"]);
    assert!(!others.stderr.contains(&code), "{}", others.stderr);

    forget_notice_checks(&bob);
    let references = r#"{"DB": {"secret": "db"}}"#;
    let resolved = bob.run_with_input(&["secret", "resolve"], references);
    assert!(resolved.success, "{}", resolved.all());
    assert!(!resolved.stderr.contains(&code), "{}", resolved.stderr);
    let shown = bob.ok(&["secret", "show", "db"]);
    assert_eq!(shown.stdout, "s3cret\n\n");
    for part in [
        "Your device 'bob' waits for approval in acme".to_owned(),
        format!("'pasejo org approve --org {org} --fingerprint {code}'"),
        format!("'pasejo org refuse --org {org} {device}'"),
    ] {
        assert!(shown.stderr.contains(&part), "{part}: {}", shown.stderr);
    }
    // One notice holds for a while.
    let again = bob.ok(&["secret", "show", "db"]);
    assert!(!again.stderr.contains(&code), "{}", again.stderr);
    forget_notice_checks(&bob);
    let german = sync(|| {
        Run::from(
            &bob.command(&["secret", "list"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(
        german.stderr.contains("Ihr Gerät 'bob' wartet seit")
            && german.stderr.contains(&format!(
                "'pasejo org approve --org {org} --fingerprint {code}'"
            )),
        "{}",
        german.stderr
    );

    let wrong = bob.fails(&["org", "approve", "--fingerprint", "0000-0000-0000-0000"]);
    assert!(wrong.contains("No pending device has this"), "{wrong}");
    let german = sync(|| {
        Run::from(
            &bob.command(&["org", "approve", "--fingerprint", "0000-0000-0000-0000"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!german.success);
    assert!(
        german.stderr.contains("Kein wartendes Gerät hat diesen"),
        "{}",
        german.stderr
    );
    bob.ok(&[
        "org",
        "approve",
        "--org",
        &org,
        "--fingerprint",
        &code.to_lowercase(),
    ]);
    laptop.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(laptop.ok(&["secret", "show", "db"]).stdout, "s3cret\n\n");
    forget_notice_checks(&bob);
    let quiet = bob.ok(&["secret", "list"]);
    assert!(
        !quiet.stderr.contains("waits for approval"),
        "{}",
        quiet.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_device_is_not_announced_again() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let stranger = Installation::new(&harness);
    stranger.login(&harness, "alice").await;
    let (device, _) = stranger.join(&org, &fingerprint);

    forget_notice_checks(&alice);
    let noticed = alice.ok(&["secret", "list"]).stderr;
    assert!(noticed.contains(&device), "{noticed}");
    let refused = alice.ok(&["org", "refuse", &device]).all();
    assert!(refused.contains("Refused the pending device"), "{refused}");
    forget_notice_checks(&alice);
    let after = alice.ok(&["secret", "list"]).stderr;
    assert!(!after.contains(&device), "{after}");
    let twice = alice.fails(&["org", "refuse", &device]);
    assert!(twice.contains("No such device"), "{twice}");

    // Under automatic approval the notice offers refusal only.
    alice.ok(&["org", "settings", "--device-approval", "automatic"]);
    let (device, _) = stranger.join(&org, &fingerprint);
    forget_notice_checks(&alice);
    let automatic = alice.ok(&["secret", "list"]).stderr;
    assert!(
        automatic.contains("will be approved without anyone comparing"),
        "{automatic}"
    );
    assert!(
        automatic.contains(&format!("'pasejo org refuse --org {org} {device}'")),
        "{automatic}"
    );
    assert!(!automatic.contains("pasejo org approve"), "{automatic}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_device_cannot_join_again_with_its_keys() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let laptop = Installation::new(&harness);
    laptop.login(&harness, "alice").await;
    let (revoked, code) = laptop.join(&org, &fingerprint);
    alice.ok(&["org", "approve", &revoked, "--fingerprint", &code]);
    alice.ok(&["org", "revoke", &revoked]);

    // Signing in again keeps the device's identifier and keys.
    laptop.login(&harness, "alice").await;
    let join = [
        "org",
        "join",
        &harness.url,
        &org,
        "--fingerprint",
        &fingerprint,
    ];
    let forget = format!("'pasejo server logout --forget {}'", harness.url);
    let refused = laptop.fails(&join);
    assert!(
        refused.contains("refuses to enroll this device")
            && refused.contains(&forget)
            && refused.contains("belonged to a revoked device"),
        "{refused}"
    );
    assert!(!refused.contains("waits for approval"), "{refused}");
    let refused = german(&laptop, &join);
    assert!(!refused.success, "{}", refused.all());
    assert!(
        refused.stderr.contains("nimmt dieses Gerät nicht auf") && refused.stderr.contains(&forget),
        "{}",
        refused.stderr
    );

    laptop.ok(&["server", "logout", "--forget", &harness.url]);
    laptop.login(&harness, "alice").await;
    let (device, code) = laptop.join(&org, &fingerprint);
    assert_ne!(device, revoked);
    // The device already waits, so the server answers this request with a
    // conflict as well.
    let again = laptop.ok(&join).all();
    assert!(again.contains("waits for approval"), "{again}");
    alice.ok(&["org", "approve", &device, "--fingerprint", &code]);
    let active = laptop.ok(&join).all();
    assert!(active.contains("This device is active"), "{active}");
}

/// The commands the pending-device notices in `text` quote, without the
/// program's name.
fn quoted_commands(text: &str) -> Vec<Vec<&str>> {
    text.split('\'')
        .filter_map(|part| part.strip_prefix("pasejo "))
        .map(|command| command.split(' ').collect())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_notice_names_commands_that_work_with_several_organizations() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    // A second organization of the same name leaves only the identifier to
    // tell them apart.
    alice.create_org("acme");
    let required = alice.fails(&["org", "devices"]);
    assert!(required.contains("--org"), "{required}");

    let mut waiting = Vec::new();
    for _ in 0..4 {
        let device = Installation::new(&harness);
        device.login(&harness, "alice").await;
        waiting.push(device.join(&org, &fingerprint).0);
    }
    forget_notice_checks(&alice);
    let noticed = alice.ok(&["secret", "list"]).stderr;
    let commands = quoted_commands(&noticed);
    let of = |verb: &str| -> Vec<&Vec<&str>> {
        commands
            .iter()
            .filter(|command| command[1] == verb)
            .collect()
    };
    let (approve, refuse, devices) = (of("approve"), of("refuse"), of("devices"));
    assert_eq!(
        (approve.len(), refuse.len(), devices.len()),
        (3, 3, 1),
        "{noticed}"
    );

    let listed = alice.ok(devices[0]).stdout;
    for device in &waiting {
        assert!(listed.contains(device), "{device}: {listed}");
    }
    let approved = alice.ok(approve[0]).all();
    assert!(approved.contains("Recorded device.add"), "{approved}");
    let refused = alice.ok(refuse[1]).all();
    assert!(refused.contains("Refused the pending device"), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_without_a_role_on_a_store_says_its_keys_still_wait() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("db", "s3cret\n");
    let store = alice.store_id("team");
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["store", "grant", "bob@example.com", "reader"]);
    let carol = person(&harness, &alice, &org, &fingerprint, "carol").await;
    alice.ok(&["org", "role", "carol@example.com", "admin"]);

    let phone = Installation::new(&harness);
    phone.login(&harness, "bob").await;
    let (device, device_fingerprint) = phone.join(&org, &fingerprint);
    let approved = carol
        .ok(&[
            "org",
            "approve",
            &device,
            "--fingerprint",
            &device_fingerprint,
        ])
        .all();
    assert!(approved.contains("Recorded device.add"), "{approved}");
    assert!(!approved.contains("done: give"), "{approved}");
    assert!(
        approved.contains(&format!(
            "1 stores have not handed {device} their keys yet; run 'pasejo org actions --run'"
        )),
        "{approved}"
    );

    let tablet = Installation::new(&harness);
    tablet.login(&harness, "bob").await;
    let (device, device_fingerprint) = tablet.join(&org, &fingerprint);
    let german = sync(|| {
        Run::from(
            &carol
                .command(&[
                    "org",
                    "approve",
                    &device,
                    "--fingerprint",
                    &device_fingerprint,
                ])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(german.success, "{}", german.all());
    assert!(
        german.all().contains(&format!(
            "1 Speicher haben {device} ihre Schlüssel noch nicht übergeben"
        )),
        "{}",
        german.all()
    );

    // A device holding the keys hands them over.
    bob.ok(&["org", "actions", "--run"]);
    phone.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(phone.ok(&["secret", "show", "db"]).stdout, "s3cret\n\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn teams_grant_their_members_access() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("shared", "team-secret\n");
    let bob = member(&harness, &alice, &org, &fingerprint).await;

    alice.ok(&["org", "team", "create", "ops"]);
    let exists = alice.fails(&["org", "team", "create", "ops"]);
    assert!(exists.contains("already exists"), "{exists}");
    alice.ok(&["org", "team", "add", "ops", "bob@example.com"]);
    alice.ok(&["store", "grant", "ops", "reader"]);
    let store = alice.store_id("team");
    bob.ok(&["store", "add-remote", &store, "--name", "team"]);
    assert_eq!(
        bob.ok(&["secret", "show", "shared"]).stdout,
        "team-secret\n\n"
    );

    alice.ok(&["org", "team", "remove", "ops", "bob@example.com"]);
    let actions = alice.ok(&["org", "actions", "--run"]).all();
    assert!(actions.contains("rotate the keys"), "{actions}");
    assert!(!bob.run(&["secret", "show", "shared"]).success);
    let unknown = alice.fails(&["store", "grant", "nobody", "reader"]);
    assert!(unknown.contains("no team named 'nobody'"), "{unknown}");
    let unknown = alice.fails(&["store", "grant", "nobody@example.com", "reader"]);
    assert!(unknown.contains("nobody@example.com"), "{unknown}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_and_teams_are_listed_and_teams_and_stores_deleted() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["org", "team", "create", "ops"]);
    alice.ok(&["org", "team", "add", "ops", "bob@example.com"]);

    let members = alice.ok(&["org", "members"]).stdout;
    let lines: Vec<&str> = members.lines().collect();
    assert_eq!(
        lines,
        ["alice@example.com  admin  ", "bob@example.com  member  ops"],
        "{members}"
    );
    let teams = alice.ok(&["org", "team", "list"]).stdout;
    assert_eq!(teams, "ops  bob@example.com\n");

    // A member deletes no team, and the team stays.
    bob.fails(&["org", "team", "delete", "ops"]);
    assert_eq!(alice.ok(&["org", "team", "list"]).stdout, teams);
    let unknown = alice.fails(&["org", "team", "delete", "dev"]);
    assert!(unknown.contains("no team named 'dev'"), "{unknown}");
    alice.ok(&["org", "team", "delete", "ops"]);
    let none = alice.ok(&["org", "team", "list"]);
    assert!(none.all().contains("no teams"), "{}", none.all());
    assert!(none.stdout.is_empty(), "{}", none.stdout);

    let store = alice.store_id("team");
    let unconfirmed = alice.fails(&["store", "delete-remote"]);
    assert!(unconfirmed.contains("--force"), "{unconfirmed}");
    // A reader of the store deletes nothing.
    alice.ok(&["store", "grant", "bob@example.com", "reader"]);
    bob.ok(&["store", "add-remote", &store, "--name", "team"]);
    let refused = bob.fails(&["store", "delete-remote", "--force"]);
    assert!(!refused.contains("Deleted"), "{refused}");
    alice.ok(&["org", "stores"]);
    let deleted = alice.ok(&["store", "delete-remote", "--force"]).all();
    assert!(
        deleted.contains("Deleted the remote store 'team'"),
        "{deleted}"
    );
    let config = std::fs::read_to_string(alice.path().join("config.toml")).unwrap();
    assert!(!config.contains(&store), "{config}");
    let stores = alice.ok(&["org", "stores"]).all();
    assert!(!stores.contains(&store), "{stores}");
    let gone = alice.fails(&["store", "add-remote", &store, "--name", "again"]);
    assert!(gone.contains(&store), "{gone}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_need_a_second_admin_once_two_admin_is_on() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["org", "role", "bob@example.com", "admin"]);
    // Turning two-admin on is itself a change a second admin signs.
    let proposed = alice.ok(&["org", "settings", "--two-admin", "true"]).all();
    assert!(proposed.contains("needs a second admin"), "{proposed}");
    bob.ok(&[
        "org",
        "cosign",
        &between(&proposed, "Proposal ", " waits").unwrap(),
    ]);
    assert!(
        alice
            .ok(&["org", "settings", "--two-admin", "true"])
            .all()
            .contains("already have these values")
    );

    let proposed = alice
        .ok(&["org", "role", "bob@example.com", "auditor"])
        .all();
    assert!(proposed.contains("needs a second admin"), "{proposed}");
    let proposal = between(&proposed, "Proposal ", " waits").unwrap();
    let listed = bob.ok(&["org", "proposals"]).stdout;
    assert!(listed.contains(&proposal), "{listed}");
    let own = alice.fails(&["org", "cosign", &proposal]);
    assert!(!own.is_empty());
    bob.ok(&["org", "cosign", &proposal]);
    assert!(
        alice
            .ok(&["org", "proposals"])
            .all()
            .contains("No open proposals")
    );
    let unknown = alice.fails(&["org", "cosign", &proposal]);
    assert!(unknown.contains(&proposal), "{unknown}");
    // Bob is an auditor now and may no longer change roles.
    let refused = bob.fails(&["org", "role", "alice@example.com", "member"]);
    assert!(
        refused.contains("membership log refused the change"),
        "{refused}"
    );
    assert!(!refused.contains("does not verify"), "{refused}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn automatic_approval_warns_when_turned_on_and_for_every_device_it_approves() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let warning = "without anyone comparing its fingerprint. A compromised server";
    let turned_on = alice
        .ok(&["org", "settings", "--device-approval", "automatic"])
        .all();
    assert!(turned_on.contains(warning), "{turned_on}");
    let unchanged = alice
        .ok(&["org", "settings", "--device-approval", "automatic"])
        .all();
    assert!(
        unchanged.contains("already have these values"),
        "{unchanged}"
    );
    assert!(!unchanged.contains(warning), "{unchanged}");
    let other = alice.ok(&["org", "settings", "--auto-join", "true"]).all();
    assert!(!other.contains(warning), "{other}");

    let bob = Installation::new(&harness);
    bob.login(&harness, "bob").await;
    let (device, _) = bob.join(&org, &fingerprint);
    alice.ok(&["org", "role", "bob@example.com", "member"]);
    let ran = alice.ok(&["org", "actions", "--run"]).all();
    assert!(
        ran.contains("Device 'bob' was approved without anyone comparing its fingerprint"),
        "{ran}"
    );
    assert!(alice.ok(&["org", "devices"]).all().contains(&device));

    // The warning is translated.
    alice.ok(&["org", "settings", "--device-approval", "manual"]);
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["org", "settings", "--device-approval", "automatic"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(german.success, "{}", german.all());
    assert!(
        german
            .all()
            .contains("ohne dass jemand seinen Fingerabdruck vergleicht"),
        "{}",
        german.all()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowing_offline_reads_warns_and_the_audit_log_names_the_periods() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    let notice = "Reads from offline copies";
    let before = alice.ok(&["audit", "log"]);
    assert!(!before.all().contains(notice), "{}", before.all());

    let warning = "a lost or compromised device reports nothing";
    let allowed = alice
        .ok(&["org", "settings", "--offline-reads", "true"])
        .all();
    assert!(allowed.contains(warning), "{allowed}");
    let open = alice.ok(&["audit", "log"]);
    assert!(
        open.stderr
            .contains("Offline reads have been allowed since "),
        "{}",
        open.all()
    );
    assert!(
        !open.stdout.contains(notice),
        "the notice stays off the table"
    );

    harness.advance(1_000);
    alice.ok(&["org", "settings", "--offline-reads", "false"]);
    let closed = alice.ok(&["audit", "log"]).stderr;
    assert!(
        closed.contains("Offline reads were allowed from "),
        "{closed}"
    );
    assert!(!closed.contains("have been allowed since"), "{closed}");

    let german = sync(|| {
        Run::from(
            &alice
                .command(&["audit", "log"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(german.success, "{}", german.all());
    assert!(
        german.stderr.contains("Offline-Lesezugriffe waren von "),
        "{}",
        german.all()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_moves_to_post_quantum_keys_and_the_purge_retires_classic_wrappings() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("root", "toor\n");
    let warning = "Delete them with 'pasejo store purge'";
    let shown = alice.ok(&["secret", "show", "root"]);
    assert!(shown.all().contains(warning), "{}", shown.all());
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["secret", "show", "root"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(german.success, "{}", german.all());
    assert!(
        german.all().contains("Lösche sie mit 'pasejo store purge'"),
        "{}",
        german.all()
    );

    let required = alice.fails(&["store", "purge"]);
    assert!(
        required.contains("still wraps its keys for classic recipients: alice"),
        "{required}"
    );

    let post_quantum = age::pq::Identity::generate();
    let file = alice.path().join("pq-identity");
    std::fs::write(&file, post_quantum.to_string().expose_secret()).unwrap();
    alice.ok(&[
        "identity",
        "add",
        "--global",
        "--file",
        file.to_str().unwrap(),
    ]);
    let changed = alice
        .ok(&[
            "server",
            "keys",
            "--recipient",
            &post_quantum.to_public().to_string(),
        ])
        .all();
    assert!(changed.contains("now go to the new recipient"), "{changed}");
    alice.ok(&["org", "actions", "--run"]);
    let purged = alice.ok(&["store", "purge"]).all();
    assert!(purged.contains("classic wrappings and"), "{purged}");
    assert!(!purged.contains("Deleted 0 classic"), "{purged}");

    let after = alice.ok(&["secret", "show", "root"]);
    assert_eq!(after.stdout, "toor\n\n");
    assert!(!after.all().contains(warning), "{}", after.all());

    let pq = alice
        .ok(&["org", "settings", "--pq-wrappings", "true"])
        .all();
    assert!(
        !pq.contains("active devices have classic recipients"),
        "{pq}"
    );
    let classic = age::x25519::Identity::generate().to_public().to_string();
    let refused = alice.fails(&["server", "keys", "--recipient", &classic, "--allow-classic"]);
    assert!(
        refused.contains("requires post-quantum wrappings"),
        "{refused}"
    );
}

/// The recorded attestation of `slot` of a YubiKey 5 (firmware 5.4.3), which
/// the bundled anchors vouch for.
fn recorded_slot(slot: u8) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
        "../pasejo-protocol/tests/attestation/yubikey-5.4.3-slot-{slot}.pem"
    ))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_moves_to_a_post_quantum_yubikey_where_attestation_is_required() {
    use pasejo_protocol::attestation::testing::hybrid_recipient;
    use pasejo_protocol::device::{DeviceKind, yubikey_agreement_key};

    let harness = Harness::start().await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org_with("acme", &[]);
    alice.ok(&[
        "org",
        "policy",
        "set",
        "--server",
        "attestation_required=\"hardware\"",
    ]);
    // The recipient of the identity in slot 82.
    let key = yubikey_agreement_key(
        DeviceKind::Age,
        "age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu",
    )
    .unwrap();
    let recipient = hybrid_recipient(&[3; 1184], &key);
    let saved = || {
        let path = std::fs::read_dir(alice.path().join("data/pasejo/servers"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .join(format!("orgs/{org}.json"));
        let entries: Vec<Envelope> =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        OrgLog::replay(entries).unwrap()
    };
    let before = saved().entries().len();

    let bare = alice.fails(&["server", "keys", "--recipient", &recipient]);
    assert!(bare.contains("attestation_required"), "{bare}");
    let foreign = recorded_slot(83);
    let refused = alice.fails(&[
        "server",
        "keys",
        "--recipient",
        &recipient,
        "--attestation",
        foreign.to_str().unwrap(),
    ]);
    assert!(refused.contains("age1tagpq1"), "{refused}");
    assert!(!refused.contains(&recipient), "{refused}");
    alice.ok(&["org", "devices"]);
    assert_eq!(saved().entries().len(), before);

    let own = recorded_slot(82);
    let changed = alice
        .ok(&[
            "server",
            "keys",
            "--recipient",
            &recipient,
            "--attestation",
            own.to_str().unwrap(),
        ])
        .all();
    assert!(changed.contains("now go to the new recipient"), "{changed}");
    let log = saved();
    assert_eq!(log.entries().len(), before + 1);
    let device = log
        .state()
        .devices
        .values()
        .find(|device| device.record.recipient == recipient)
        .unwrap();
    let attestation = device.record.attestation.as_ref().unwrap();
    assert_eq!(attestation.platform, "yubikey-piv");
    assert_eq!(attestation.agreement.len(), 2);

    // An unchanged recipient keeps the attestation the registration holds.
    alice.ok(&["server", "keys", "--recipient", &recipient]);
    let config = std::fs::read_to_string(alice.path().join("config.toml")).unwrap();
    assert!(config.contains("yubikey-piv"), "{config}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_organization_takes_post_quantum_devices_unless_founded_without_pq_wrappings() {
    let harness = Harness::start().await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    let (org, fingerprint) = alice.create_org_with("acme", &[]);

    let bob = Installation::new(&harness);
    bob.login(&harness, "bob").await;
    let founding = bob.fails(&["org", "create", "solo"]);
    assert!(
        founding.contains("is classic") && founding.contains("--pq-wrappings false"),
        "{founding}"
    );
    let refused = bob.fails(&["org", "join", &bob.url, &org, "--fingerprint", &fingerprint]);
    assert!(
        refused.contains("requires post-quantum recipients"),
        "{refused}"
    );

    let carol = Installation::post_quantum(&harness);
    carol.login(&harness, "carol").await;
    let (device, device_fingerprint) = carol.join(&org, &fingerprint);
    let role = alice
        .ok(&["org", "role", "carol@example.com", "member"])
        .all();
    assert!(!role.contains("classic keys"), "{role}");
    let approved = alice
        .ok(&[
            "org",
            "approve",
            &device,
            "--fingerprint",
            &device_fingerprint,
        ])
        .all();
    assert!(approved.contains("Recorded device.add"), "{approved}");

    let (legacy, legacy_fingerprint) =
        alice.create_org_with("legacy", &["--pq-wrappings", "false"]);
    let (device, device_fingerprint) = bob.join(&legacy, &legacy_fingerprint);
    alice.ok(&["org", "role", "bob@example.com", "member", "--org", &legacy]);
    let approved = alice
        .ok(&[
            "org",
            "approve",
            &device,
            "--fingerprint",
            &device_fingerprint,
            "--org",
            &legacy,
        ])
        .all();
    assert!(approved.contains("Recorded device.add"), "{approved}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_requiring_post_quantum_wrappings_refuses_classic_ones() {
    let harness = Harness::start_with(Options {
        extra: "[orgs]\nrequire_pq_wrappings = true\n".into(),
        ..Options::default()
    })
    .await;
    let alice = Installation::new(&harness);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org("acme");
    let refused = alice.fails(&["store", "create-remote", "team"]);
    assert!(
        refused.contains("post-quantum wrappings are required"),
        "{refused}"
    );
    assert!(
        refused.contains("This device could not open the keys it would create"),
        "{refused}"
    );
    assert!(refused.contains("nothing of it is left"), "{refused}");
    let entries = harness
        .state
        .db
        .log_after(org.parse().unwrap(), None)
        .await
        .unwrap();
    let log = OrgLog::replay(entries).unwrap();
    assert!(log.state().stores.is_empty(), "the log names a store");
    let run = german(&alice, &["store", "create-remote", "team"]);
    assert!(!run.success);
    assert!(
        run.stderr
            .contains("Dieses Gerät könnte die Schlüssel, die es erzeugt, nicht öffnen"),
        "{}",
        run.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_receives_no_keys_is_named_with_the_reason() {
    let harness = Harness::start_with(Options {
        extra: "[orgs]\nrequire_pq_wrappings = true\n".into(),
        ..Options::default()
    })
    .await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    let (org, fingerprint) = alice.create_org("acme");
    alice.ok(&["store", "create-remote", "team", "--default"]);
    member(&harness, &alice, &org, &fingerprint).await;
    let granted = alice
        .ok(&["store", "grant", "bob@example.com", "reader"])
        .all();
    assert!(
        granted.contains("did not receive the store's keys: its recipient is classic"),
        "{granted}"
    );
    let run = german(&alice, &["org", "actions", "--run"]);
    assert!(run.success, "{}", run.all());
    assert!(
        run.stderr.contains(
            "hat die Schlüssel des Speichers nicht erhalten: Sein Empfänger ist klassisch"
        ),
        "{}",
        run.stderr
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recovery_recipient_without_the_keys_is_named_as_such() {
    let harness = Harness::start_with(Options {
        extra: "[orgs]\nrequire_pq_wrappings = true\n".into(),
        ..Options::default()
    })
    .await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    alice.create_org("acme");
    alice.ok(&["store", "create-remote", "team", "--default"]);
    let recovery = age::x25519::Identity::generate().to_public().to_string();
    alice.ok(&["org", "recovery", "set", "--allow-classic", &recovery]);
    let id = pasejo_protocol::device::recovery_id(&recovery).to_string();
    for (language, named) in [
        (
            "en",
            "The organization's recovery recipient did not receive",
        ),
        ("de", "Der Wiederherstellungsempfänger der Organisation hat"),
        (
            "es",
            "El destinatario de recuperación de la organización no",
        ),
        (
            "fr",
            "Le destinataire de récupération de l'organisation n'a",
        ),
        ("it", "Il destinatario di recupero dell'organizzazione non"),
        ("ja", "組織の復旧用受信者が"),
        ("ko", "조직의 복구 수신자가"),
        ("zh", "组织的恢复接收者未收到"),
    ] {
        let run = localized(&alice, language, &["org", "actions", "--run"]);
        assert!(run.success, "{}", run.all());
        let warning = run
            .stderr
            .lines()
            .find(|line| line.contains(named))
            .unwrap_or_else(|| panic!("{language}: {}", run.stderr));
        assert!(
            warning.contains("'pasejo org recovery set'")
                && !warning.contains("pasejo server keys")
                && !warning.contains(&id),
            "{warning}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_store_migrates_to_the_server() {
    let harness = Harness::start().await;
    let alice = Installation::new(&harness);
    let file = alice.path().join("personal.age");
    alice.ok(&[
        "store",
        "add",
        "--name",
        "personal",
        "--path",
        file.to_str().unwrap(),
    ]);
    alice.ok(&[
        "recipient",
        "add",
        "--allow-classic",
        "--public-key",
        &alice.recipient(),
    ]);
    alice.add_secret("mail", "pw\nusername: alice\n");
    alice.ok(&["otp", "add", "mail-otp", "--secret", "JBSWY3DPEHPK3PXP"]);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org("acme");

    let migrated = alice.ok(&["store", "migrate", "--to-remote", &org]).all();
    assert!(
        migrated.contains("Copied 2 entries of 'personal'"),
        "{migrated}"
    );
    assert!(file.exists(), "the file stays in place");
    assert_eq!(
        alice.ok(&["secret", "show", "mail"]).stdout,
        "pw\nusername: alice\n\n"
    );
    assert_eq!(alice.ok(&["otp", "list"]).stdout.trim(), "mail-otp");
    let again = alice.fails(&["store", "migrate", "--to-remote", &org]);
    assert!(again.contains("is a remote store"), "{again}");
    let stores = alice.ok(&["org", "stores"]).stdout;
    assert!(stores.contains("personal"), "{stores}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_recovery_identity_decrypts_every_store() {
    let harness = Harness::start().await;
    let (alice, org, _) = founder(&harness).await;
    alice.add_secret("root", "toor\n");
    let recovery = age::x25519::Identity::generate();
    let recovery_file = alice.path().join("recovery-identity");
    std::fs::write(&recovery_file, recovery.to_string().expose_secret()).unwrap();
    let output = alice.path().join("recovered");

    let none = alice.fails(&[
        "org",
        "recover",
        "--identity",
        recovery_file.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(none.contains("no recovery recipient"), "{none}");
    let invalid = alice.fails(&["org", "recovery", "set", "not-a-recipient"]);
    assert!(invalid.contains("not-a-recipient"), "{invalid}");
    let classic = alice.fails(&["org", "recovery", "set", &recovery.to_public().to_string()]);
    assert!(
        classic.contains("is classic") && classic.contains("--allow-classic"),
        "{classic}"
    );
    let recorded = alice
        .ok(&[
            "org",
            "recovery",
            "set",
            &recovery.to_public().to_string(),
            "--allow-classic",
        ])
        .all();
    assert!(
        recorded.contains("still gives store keys to 2 classic keys"),
        "{recorded}"
    );
    let org: Id = org.parse().unwrap();
    let last_seq = harness.state.db.log_last_seq(org).await.unwrap();
    let again = alice
        .ok(&[
            "org",
            "recovery",
            "set",
            &recovery.to_public().to_string(),
            "--allow-classic",
        ])
        .all();
    assert!(
        again.contains("already the organization's recovery recipient"),
        "{again}"
    );
    assert_eq!(
        harness.state.db.log_last_seq(org).await.unwrap(),
        last_seq,
        "setting the same recipient again records nothing"
    );
    alice.ok(&["org", "actions", "--run"]);
    alice.ok(&["org", "policy", "set", "export_allowed=false"]);
    let denied = alice.fails(&[
        "org",
        "recover",
        "--identity",
        recovery_file.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(
        denied.contains("does not allow exporting or decrypting its stores"),
        "{denied}"
    );
    assert!(!output.exists());
    let log = alice.ok(&["audit", "log"]).stdout;
    assert!(!log.contains("recovery.export"), "{log}");
    alice.ok(&["org", "policy", "unset", "export_allowed"]);
    let recovered = alice
        .ok(&[
            "org",
            "recover",
            "--identity",
            recovery_file.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ])
        .all();
    assert!(
        recovered.contains("Recovered 1 entries of team"),
        "{recovered}"
    );

    let store = alice.store_id("team");
    let file = output.join(format!("{store}.age"));
    assert!(file.exists(), "{recovered}");
    let rescuer = Installation::new(&harness);
    rescuer.ok(&[
        "store",
        "add",
        "--name",
        "rescued",
        "--path",
        file.to_str().unwrap(),
    ]);
    rescuer.ok(&[
        "identity",
        "add",
        "--store",
        "rescued",
        "--file",
        recovery_file.to_str().unwrap(),
    ]);
    rescuer.ok(&["store", "ack", "--yes"]);
    assert_eq!(rescuer.ok(&["secret", "show", "root"]).stdout, "toor\n\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_audit_trail_records_reads_and_verifies() {
    let harness = Harness::start_with(Options {
        extra: "[audit]\ncheckpoint_every = 3\n".into(),
        ..Options::default()
    })
    .await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\n");
    alice.ok(&["secret", "show", "web/github"]);
    let log = alice.ok(&["audit", "log"]).stdout;
    assert!(log.lines().count() > 3, "{log}");
    assert!(log.contains("object.read"), "{log}");
    assert!(
        log.contains("org.create") || log.contains("log.append"),
        "{log}"
    );
    let filtered = alice.ok(&["audit", "log", "--store", "team"]).stdout;
    assert!(
        filtered
            .lines()
            .all(|line| line.contains(&alice.store_id("team"))),
        "{filtered}"
    );
    let last: u64 = log
        .lines()
        .last()
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    // Reading the log is itself audited, so later events are reads.
    let since = alice
        .ok(&["audit", "log", "--since", &last.to_string()])
        .stdout;
    assert!(!since.trim().is_empty());
    for line in since.lines() {
        let seq: u64 = line.split_whitespace().next().unwrap().parse().unwrap();
        assert!(seq > last && line.contains("audit.read"), "{since}");
    }

    let verified = alice.ok(&["audit", "verify"]).all();
    assert!(verified.contains("Verified"), "{verified}");
    let checkpoints: u64 = between(&verified, "events and ", " checkpoints")
        .unwrap()
        .parse()
        .unwrap();
    assert!(checkpoints >= 1, "{verified}");
    assert!(
        verified.contains("has signed no audit tree head"),
        "{verified}"
    );
    alice.add_secret("more", "x\n");
    assert!(
        pasejo_server::audit::sign_tree_due(&harness.state)
            .await
            .unwrap()
    );
    let again = alice.ok(&["audit", "verify"]).all();
    assert!(again.contains("Verified"), "{again}");
    assert!(again.contains("is part of audit tree head 1."), "{again}");

    // The account's own chain holds its sign-in and verifies against the
    // same tree head.
    let account = alice.ok(&["audit", "account"]).all();
    assert!(account.contains("auth."), "{account}");
    assert!(
        account.contains("is part of audit tree head 1."),
        "{account}"
    );
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["audit", "account"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(german.success, "{}", german.all());
    assert!(
        german.all().contains("ist Teil des Audit-Baumkopfs 1."),
        "{}",
        german.all()
    );
    // A stored tree whose leaves no longer match the signed root fails.
    sqlx::query(
        harness
            .state
            .db
            .sql("UPDATE audit_tree_leaves SET seq = 1 WHERE chain LIKE 'account:%'"),
    )
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    let tampered = sync(|| alice.command(&["audit", "account"]).output().unwrap());
    assert!(!tampered.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_signs_in_with_a_workload_token() {
    let harness = Harness::start().await;
    let machine = Installation::new(&harness);
    let token = machine.path().join("token");
    std::fs::write(
        &token,
        harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600),
    )
    .unwrap();
    let login = machine
        .ok(&[
            "server",
            "login",
            &harness.url,
            "--allow-classic",
            "--workload-token",
            token.to_str().unwrap(),
            "--label",
            "ci",
        ])
        .all();
    assert!(login.contains("as machine:ci."), "{login}");
    machine.create_org("machines");
    machine.ok(&["store", "create-remote", "deploy"]);
    machine.add_secret("token", "abc\n");
    assert_eq!(machine.ok(&["secret", "show", "token"]).stdout, "abc\n\n");

    // An expired session renews through the token file.
    let data = machine.path().join("data/pasejo/servers");
    for entry in std::fs::read_dir(&data).unwrap() {
        let session = entry.unwrap().path().join("session.json");
        if session.exists() {
            std::fs::remove_file(session).unwrap();
        }
    }
    assert_eq!(machine.ok(&["secret", "show", "token"]).stdout, "abc\n\n");

    let bad = machine.path().join("bad-token");
    std::fs::write(
        &bad,
        harness.workload_jwt("system:serviceaccount:other:x", "pasejo-server", 600),
    )
    .unwrap();
    let other = Installation::new(&harness);
    let refused = other.fails(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token",
        bad.to_str().unwrap(),
    ]);
    assert!(
        refused.contains("no longer accepts")
            || refused.contains("refused")
            || refused.contains("server"),
        "{refused}"
    );
    let missing = other.fails(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token",
        "/nonexistent/token",
    ]);
    assert!(missing.contains("/nonexistent/token"), "{missing}");
}

/// A founder that writes log entries no command makes: the client of the
/// `release` machine.
fn client_founder(harness: &Harness) -> Client {
    let clock = Arc::clone(&harness.state.clock);
    let mut client = Client::new(
        &harness.url,
        DeviceIdentity {
            id: Id::random(),
            signer: Arc::new(CompositeKey::generate()),
            kind: DeviceKind::Age,
            recipient: age::pq::Identity::generate().to_public().to_string(),
            label: "release".into(),
            protection: None,
            attestation: None,
        },
        Arc::new(move || clock.now()),
        Duration::from_secs(20),
    );
    let jwt = harness.workload_jwt(
        "repo:metio/pasejo:ref:refs/heads/main",
        "pasejo-server",
        600,
    );
    client.workload_login(&jwt, None).unwrap();
    client
}

/// Appends `bodies` to `log` as `client`.
fn append_all(client: &Client, log: &mut OrgLog, bodies: impl IntoIterator<Item = Body>) {
    for body in bodies {
        client.append_fresh(log, body).unwrap();
    }
}

/// The entry recording `user` as a machine with `devices` listed.
fn machine_record(user: Id, devices: &[Hash]) -> Body {
    let mut devices = devices.to_vec();
    devices.sort_unstable();
    Body::MemberWorkload(MemberWorkload {
        user,
        spiffe_id: Some("spiffe://example.org/ci".parse().unwrap()),
        devices,
    })
}

fn trusted_domain() -> Body {
    Body::SpiffeTrust(SpiffeTrust {
        trust_domain: "example.org".parse().unwrap(),
        trusted: true,
    })
}

/// An installation signed in as the machine `ci`.
fn machine_installation(harness: &Harness) -> Installation {
    let machine = Installation::new(harness);
    let token = machine.path().join("token");
    std::fs::write(
        &token,
        harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600),
    )
    .unwrap();
    machine.ok(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token",
        token.to_str().unwrap(),
    ]);
    machine
}

/// The record with which `device` waits to join the organization of `log`.
fn waiting(client: &Client, log: &OrgLog, device: &str) -> DeviceRecord {
    client
        .enrollments(log.state().org)
        .unwrap()
        .into_iter()
        .map(|enrollment| enrollment.device)
        .find(|record| record.id.to_string() == device)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_one_organization_refuses_change_in_none() {
    let harness = Harness::start().await;
    let founder = sync(|| client_founder(&harness));
    let machine = machine_installation(&harness);
    let mut joined = Vec::new();
    for name in ["first", "second"] {
        let mut log = sync(|| founder.create_org(Id::random(), name, Settings::default())).unwrap();
        let org = log.state().org.to_string();
        let (device, _) = machine.join(&org, &org_fingerprint(&log.genesis_hash()));
        let record = sync(|| waiting(&founder, &log, &device));
        sync(|| {
            append_all(
                &founder,
                &mut log,
                [
                    Body::MemberRole {
                        user: record.user,
                        role: RoleChange::Member,
                    },
                    Body::DeviceAdd {
                        device: record.clone(),
                    },
                    trusted_domain(),
                ],
            );
        });
        joined.push((log, record));
    }
    let recipient = age::pq::Identity::generate().to_public().to_string();
    let changed = |record: &DeviceRecord| {
        DeviceRecord {
            recipient: recipient.clone(),
            ..record.clone()
        }
        .digest()
    };
    for ((log, record), listed) in joined.iter_mut().zip([true, false]) {
        let mut devices = vec![record.digest()];
        if listed {
            devices.push(changed(record));
        }
        sync(|| append_all(&founder, log, [machine_record(record.user, &devices)]));
    }

    let refused = machine.fails(&["server", "keys", "--recipient", &recipient]);
    let digest = digest_text(&changed(&joined[1].1));
    assert!(refused.contains(&digest), "{refused}");
    assert!(refused.contains("organization second refuses"), "{refused}");
    let german = sync(|| {
        Run::from(
            &machine
                .command(&["server", "keys", "--recipient", &recipient])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!german.success);
    assert!(
        german.all().contains("Organisation second lehnt")
            && german
                .all()
                .contains(&format!("seinen Digest eintragen: {digest}")),
        "{}",
        german.all()
    );
    for (log, record) in &joined {
        let fetched = sync(|| founder.fetch_log(log.state().org, None, None)).unwrap();
        assert_eq!(fetched.head(), log.head());
        assert_eq!(
            fetched.state().active_device(record.id).unwrap().recipient,
            record.recipient
        );
    }

    let (log, record) = &mut joined[1];
    let listed = machine_record(record.user, &[record.digest(), changed(record)]);
    sync(|| append_all(&founder, log, [listed]));
    machine.ok(&["server", "keys", "--recipient", &recipient]);
    for (log, record) in &joined {
        let fetched = sync(|| founder.fetch_log(log.state().org, None, None)).unwrap();
        assert_eq!(
            fetched.state().active_device(record.id).unwrap().recipient,
            recipient
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn commands_name_the_digest_of_a_device_no_admin_listed() {
    let harness = Harness::start().await;
    let founder = sync(|| client_founder(&harness));
    let mut log = sync(|| founder.create_org(Id::random(), "acme", Settings::default())).unwrap();
    let org = log.state().org.to_string();
    let fingerprint = org_fingerprint(&log.genesis_hash());
    let alice = Installation::new(&harness);
    alice.login(&harness, "alice").await;
    let (laptop, _) = alice.join(&org, &fingerprint);
    let machine = machine_installation(&harness);
    let (device, device_fingerprint) = machine.join(&org, &fingerprint);
    let digest = sync(|| {
        let admin = waiting(&founder, &log, &laptop);
        let unlisted = waiting(&founder, &log, &device);
        append_all(
            &founder,
            &mut log,
            [
                Body::MemberRole {
                    user: admin.user,
                    role: RoleChange::Admin,
                },
                Body::DeviceAdd { device: admin },
                Body::MemberRole {
                    user: unlisted.user,
                    role: RoleChange::Member,
                },
                trusted_domain(),
                machine_record(unlisted.user, &[]),
            ],
        );
        digest_text(&unlisted.digest())
    });

    let german = |args: &[&str]| {
        sync(|| {
            Run::from(
                &alice
                    .command(args)
                    .env("LANG", "de")
                    .env("LC_ALL", "de")
                    .output()
                    .unwrap(),
            )
        })
        .all()
    };
    let approve = [
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ];
    let refused = alice.fails(&approve);
    assert!(
        refused.contains(&format!("list its digest first: {digest}")),
        "{refused}"
    );
    let refused = german(&approve);
    assert!(
        refused.contains(&format!("seinen Digest eintragen: {digest}")),
        "{refused}"
    );
    let run = ["org", "actions", "--run"];
    let skipped = alice.ok(&run).all();
    assert!(
        skipped.contains(&format!(
            "no admin listed the device with the digest {digest}"
        )),
        "{skipped}"
    );
    let skipped = german(&run);
    assert!(
        skipped.contains(&format!("kein Admin hat das Gerät mit dem Digest {digest}")),
        "{skipped}"
    );
    let role = ["org", "role", "machine:ci", "approver"];
    let refused = alice.fails(&role);
    assert!(
        refused.contains("a recorded machine can be a member only"),
        "{refused}"
    );
    let refused = german(&role);
    assert!(
        refused.contains("eine eingetragene Maschine kann nur Mitglied sein"),
        "{refused}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_signs_in_with_a_workload_token_command() {
    use std::os::unix::fs::PermissionsExt;

    let harness = Harness::start().await;
    let machine = Installation::new(&harness);
    let jwt = harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600);
    let token_dir = tempfile::tempdir().unwrap();
    let token = token_dir.path().join("token file");
    std::fs::write(&token, format!("{jwt}\n")).unwrap();
    let script = token_dir.path().join("print-token");
    std::fs::write(&script, "#!/bin/sh\necho run >> \"$0.runs\"\ncat \"$1\"\n").unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    let runs = || {
        std::fs::read_to_string(token_dir.path().join("print-token.runs"))
            .unwrap_or_default()
            .lines()
            .count()
    };
    let command = format!("{} '{}'", script.display(), token.display());
    machine.ok(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token-command",
        &command,
        "--label",
        "ci",
    ]);
    assert_eq!(runs(), 1);
    machine.create_org("machines");
    machine.ok(&["store", "create-remote", "deploy"]);
    machine.add_secret("token", "abc\n");
    assert_eq!(machine.ok(&["secret", "show", "token"]).stdout, "abc\n\n");
    assert_eq!(runs(), 1);

    // An expired session renews through the command.
    let data = machine.path().join("data/pasejo/servers");
    for entry in std::fs::read_dir(&data).unwrap() {
        let session = entry.unwrap().path().join("session.json");
        if session.exists() {
            std::fs::remove_file(session).unwrap();
        }
    }
    assert_eq!(machine.ok(&["secret", "show", "token"]).stdout, "abc\n\n");
    assert_eq!(runs(), 2);

    // The token stays in memory: no file of the installation holds it.
    let mut pending = vec![machine.path().to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                let content = std::fs::read(&path).unwrap();
                assert!(
                    !content
                        .windows(jwt.len())
                        .any(|window| window == jwt.as_bytes()),
                    "{} holds the workload token",
                    path.display()
                );
            }
        }
    }

    let other = Installation::new(&harness);
    let failed = other.fails(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token-command",
        "sh -c 'echo partial; exit 7'",
    ]);
    assert!(
        failed.contains("The workload token command sh failed with exit code 7"),
        "{failed}"
    );
    let empty = other.fails(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token-command",
        "true",
    ]);
    assert!(
        empty.contains("The workload token command true printed no token"),
        "{empty}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browser_host_queries_the_lookup_object_and_reveals_one_secret() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret(
        "web/github",
        "hunter2\nurl: https://github.com\nusername: alice\nnotes: private\n",
    );
    alice.add_secret("web/other", "nope\nurl: https://other.example\n");

    let messages = [
        json!({"request_id": 1, "action": "query", "origin": "https://github.com"}),
        json!({"request_id": 2, "action": "reveal", "store": "team", "name": "web/github", "origin": "https://github.com"}),
        json!({"request_id": 3, "action": "reveal", "store": "team", "name": "web/other", "origin": "https://github.com"}),
    ];
    let mut replies = Vec::new();
    for message in messages {
        replies.push(sync(|| exchange(&alice, &message)));
    }
    let results = replies[0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 1, "{}", replies[0]);
    assert_eq!(results[0]["name"], "web/github");
    assert_eq!(results[0]["username"], "alice");
    assert!(!replies[0].to_string().contains("hunter2"));
    assert!(
        !replies[0].to_string().contains("private"),
        "the lookup object carries lookup fields only"
    );
    assert_eq!(
        replies[1]["credential"]["password"], "hunter2",
        "{}",
        replies[1]
    );
    assert_eq!(replies[2]["error"], "not_matched", "{}", replies[2]);

    let log = alice.ok(&["audit", "log"]).stdout;
    assert!(
        log.contains("lookup.read"),
        "a query reads the lookup object: {log}"
    );
    let browser_log = alice.ok(&["browser", "log"]).stdout;
    assert!(browser_log.contains("web/github"), "{browser_log}");
}

const GIT_REQUEST: &str = "protocol=https\nhost=github.com\n\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_credential_answers_from_a_remote_store() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret(
        "web/github",
        "hunter2\nurl: https://github.com\nusername: alice\n",
    );
    alice.add_secret("web/other", "nope\nurl: https://other.example\n");
    let reads = |log: &str, action: &str| log.matches(action).count();
    let before = alice.ok(&["audit", "log"]).stdout;

    let run = alice.run_with_input(&["git-credential", "get"], GIT_REQUEST);
    assert!(run.success, "{}", run.all());
    assert_eq!(run.stdout, "username=alice\npassword=hunter2\n\n");
    let unknown = alice.run_with_input(
        &["git-credential", "get"],
        "protocol=https\nhost=gist.github.com\n\n",
    );
    assert!(unknown.success, "{}", unknown.all());
    assert_eq!(unknown.stdout, "");

    let after = alice.ok(&["audit", "log"]).stdout;
    assert_eq!(
        reads(&after, "lookup.read") - reads(&before, "lookup.read"),
        2,
        "{after}"
    );
    assert_eq!(
        reads(&after, "object.read") - reads(&before, "object.read"),
        1,
        "only the released secret is fetched: {after}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn git_credential_answers_nothing_when_a_policy_refuses_to_fill() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\nurl: https://github.com\n");
    alice.ok(&["org", "policy", "set", "min_client_version=9999.1.1"]);
    let run = alice.run_with_input(&["git-credential", "get"], GIT_REQUEST);
    assert!(run.success, "{}", run.all());
    assert_eq!(run.stdout, "");
    assert!(
        run.all().contains("Could not answer git from store 'team'"),
        "{}",
        run.all()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn docker_credential_answers_from_a_remote_store() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret(
        "ci/registry",
        "hunter2\nusername: alice\npasejo-registry: registry.example.com:5000\n",
    );
    alice.add_secret(
        "web/registry",
        "nope\nusername: alice\nurl: https://web.example.com\n",
    );
    let reads = |log: &str, action: &str| log.matches(action).count();
    let before = alice.ok(&["audit", "log"]).stdout;

    let get = alice.run_with_input(&["docker-credential", "get"], "registry.example.com:5000");
    assert!(get.success, "{}", get.all());
    assert_eq!(
        get.stdout,
        "{\"ServerURL\":\"registry.example.com:5000\",\"Username\":\"alice\",\"Secret\":\"hunter2\"}\n"
    );
    let after_get = alice.ok(&["audit", "log"]).stdout;
    for action in ["lookup.read", "object.read"] {
        assert_eq!(
            reads(&after_get, action) - reads(&before, action),
            1,
            "{action}: {after_get}"
        );
    }

    let list = alice.ok(&["docker-credential", "list"]);
    assert_eq!(list.stdout, "{\"registry.example.com:5000\":\"alice\"}\n");
    let unknown = alice.run_with_input(&["docker-credential", "get"], "web.example.com");
    assert!(!unknown.success);
    assert_eq!(unknown.stdout, "credentials not found in native keychain\n");
    let after = alice.ok(&["audit", "log"]).stdout;
    assert_eq!(
        reads(&after, "object.read"),
        reads(&after_get, "object.read"),
        "neither a list nor an unknown registry reads a secret: {after}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn docker_credential_refuses_when_a_policy_refuses_to_fill() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret(
        "ci/registry",
        "hunter2\nusername: alice\npasejo-registry: ghcr.io\n",
    );
    alice.ok(&["org", "policy", "set", "min_client_version=9999.1.1"]);
    let run = alice.run_with_input(&["docker-credential", "get"], "ghcr.io");
    assert!(!run.success, "{}", run.all());
    assert_eq!(
        run.stdout,
        "pasejo did not release a registry login; the reason is on standard error.\n"
    );
    assert!(
        run.stderr
            .contains("Could not answer the registry login request from store 'team'"),
        "{}",
        run.all()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browser_host_creates_and_signs_with_passkeys_of_a_remote_store() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\nurl: https://github.com\n");
    let create = |name: &str| {
        json!({"request_id": 1, "action": "passkey_create", "store": "team", "name": name,
               "origin": "https://github.com", "rp_id": "github.com",
               "user_handle": "AwMDAwMDAwMDAwMDAwMDAw", "user_name": "alice", "algorithms": [-7]})
    };
    let hash = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    let messages = [
        create("web/github"),
        json!({"request_id": 2, "action": "passkey_query", "origin": "https://github.com", "rp_id": "github.com"}),
        json!({"request_id": 3, "action": "passkey_get", "store": "team", "name": "web/github",
               "origin": "https://github.com", "rp_id": "github.com", "client_data_hash": hash}),
        json!({"request_id": 4, "action": "passkey_get", "store": "team", "name": "web/github",
               "origin": "https://gitlab.com", "rp_id": "gitlab.com", "client_data_hash": hash}),
    ];
    let mut replies = Vec::new();
    for message in messages {
        replies.push(sync(|| exchange(&alice, &message)));
    }
    let credential_id = replies[0]["registration"]["credential_id"].clone();
    assert!(credential_id.is_string(), "{}", replies[0]);
    let found = replies[1]["passkeys"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{}", replies[1]);
    assert_eq!(found[0]["credential_id"], credential_id);
    assert_eq!(
        replies[2]["assertion"]["credential_id"], credential_id,
        "{}",
        replies[2]
    );
    assert!(replies[2]["assertion"]["signature"].is_string());
    assert!(
        !replies[2].to_string().contains("hunter2"),
        "an assertion fetches no password"
    );
    assert_eq!(replies[3]["error"], "not_matched", "{}", replies[3]);
    assert!(alice.ok(&["passkey", "list"]).stdout.contains("github.com"));
    let browser_log = alice.ok(&["browser", "log"]).stdout;
    assert!(browser_log.contains("passkey"), "{browser_log}");

    let _bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["store", "grant", "bob@example.com", "reader"]);
    let refused = sync(|| exchange(&alice, &create("web/other")));
    assert_eq!(refused["error"], "passkeys_refused", "{refused}");
    assert!(!alice.ok(&["passkey", "list"]).stdout.contains("web/other"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prf_passkey_of_a_remote_store_keeps_its_secret() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    let created = sync(|| {
        exchange(
            &alice,
            &json!({"request_id": 1, "action": "passkey_create", "store": "team", "name": "github",
                    "origin": "https://github.com", "rp_id": "github.com",
                    "user_handle": "AwMDAwMDAwMDAwMDAwMDAw", "user_name": "alice",
                    "algorithms": [-7], "prf": {}}),
        )
    });
    assert_eq!(created["registration"]["prf"]["enabled"], true, "{created}");
    // An assertion without inputs evaluates nothing, so the platform asks
    // nobody to verify.
    let signed = sync(|| {
        exchange(
            &alice,
            &json!({"request_id": 2, "action": "passkey_get", "store": "team", "name": "github",
                    "origin": "https://github.com", "rp_id": "github.com",
                    "client_data_hash": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE", "prf": {}}),
        )
    });
    assert!(signed["assertion"]["signature"].is_string(), "{signed}");
    assert_eq!(signed["assertion"]["prf"], json!({}));

    let values = pasejo_protocol::passkey::prf::Values {
        first: b"one".to_vec(),
        second: Some(b"two".to_vec()),
    };
    let outputs = || {
        let plaintext = alice.ok(&["store", "decrypt", "--yes-i-know"]).stdout;
        let store: pasejo_store::PasswordStore = toml::from_str(&plaintext).unwrap();
        store.passkeys["github"]
            .evaluate_prf(&values, true)
            .unwrap()
    };
    let before = outputs();
    let setting = alice.ok(&["passkey", "setting", "allow"]).stdout;
    assert!(setting.contains("same PRF results"), "{setting}");
    assert_eq!(outputs(), before);
}

/// Sends one native-messaging message to a fresh `browser host` and returns
/// its reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_access_review_revokes_grants_through_pending_actions() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("db", "s3cret");
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    let carol = person(&harness, &alice, &org, &fingerprint, "carol").await;
    alice.ok(&["store", "grant", "bob@example.com", "reader"]);
    alice.ok(&["store", "grant", "carol@example.com", "reader"]);
    let store = alice.store_id("team");
    bob.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(bob.ok(&["secret", "show", "db"]).stdout, "s3cret\n");

    assert!(
        alice
            .ok(&["org", "review", "list"])
            .all()
            .contains("No access reviews")
    );
    let unknown = alice.fails(&[
        "org",
        "review",
        "open",
        "--reviewer",
        "nobody@example.com",
        "--due",
        "2099-01-31",
    ]);
    assert!(unknown.contains("nobody@example.com"), "{unknown}");
    let bad_date = alice.fails(&[
        "org",
        "review",
        "open",
        "--reviewer",
        "carol@example.com",
        "--due",
        "2099-02-30",
    ]);
    assert!(bad_date.contains("is not a date"), "{bad_date}");
    let opened = alice
        .ok(&[
            "org",
            "review",
            "open",
            "--reviewer",
            "carol@example.com",
            "--due",
            "2099-01-31",
        ])
        .all();
    assert!(
        opened.contains("for store team, due 2099-01-31"),
        "{opened}"
    );
    let review = between(&opened, "Opened access review ", " for store").unwrap();

    let listed = carol.ok(&["org", "review", "list"]).stdout;
    assert!(
        listed.lines().any(|line| line.starts_with(&review)
            && line.contains("2099-01-31")
            && line.ends_with("open")),
        "carol has not registered the store, so the identifier stands in: {listed}"
    );
    assert!(listed.contains(&store), "{listed}");
    assert!(
        listed.contains("- bob@example.com  reader  pending"),
        "{listed}"
    );
    assert!(
        listed.contains("- carol@example.com  reader  pending"),
        "{listed}"
    );

    // A reviewer never decides on their own access.
    let own = carol.fails(&[
        "org",
        "review",
        "decide",
        &review,
        "carol@example.com",
        "keep",
    ]);
    assert!(!own.is_empty());
    // Bob is no reviewer.
    let not_reviewer = bob.fails(&[
        "org",
        "review",
        "decide",
        &review,
        "carol@example.com",
        "keep",
    ]);
    assert!(!not_reviewer.is_empty());
    let not_under_review = carol.fails(&["org", "review", "decide", &review, "dave-team", "keep"]);
    assert!(not_under_review.contains("dave-team"), "{not_under_review}");
    let unknown_review = carol.fails(&[
        "org",
        "review",
        "decide",
        "0123456789abcdef0123456789abcdef",
        "bob@example.com",
        "keep",
    ]);
    assert!(
        unknown_review.contains("No access review"),
        "{unknown_review}"
    );

    let decided = carol
        .ok(&[
            "org",
            "review",
            "decide",
            &review,
            "bob@example.com",
            "revoke",
        ])
        .all();
    assert!(
        decided.contains("Recorded 'revoke' for bob@example.com")
            && decided.contains("pasejo org actions --run"),
        "{decided}"
    );
    let listed = alice.ok(&["org", "review", "list"]).stdout;
    assert!(
        listed.contains("- bob@example.com  reader  revoke"),
        "{listed}"
    );

    let pending = alice.ok(&["org", "actions"]).all();
    assert!(pending.contains("bob@example.com"), "{pending}");
    alice.ok(&["org", "actions", "--run"]);
    // The grant is gone and the store's keys rotated past it.
    alice.ok(&["org", "actions", "--run"]);
    let after = bob.fails(&["secret", "show", "db"]);
    assert!(!after.is_empty());
    assert!(
        !alice
            .ok(&["org", "actions"])
            .all()
            .contains("bob@example.com")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scim_tokens_are_shown_once_listed_and_revoked() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    assert!(
        alice
            .ok(&["org", "scim-token", "list"])
            .all()
            .contains("No live SCIM tokens")
    );
    let created = alice.ok(&["org", "scim-token", "create"]);
    let token = created.stdout.trim().to_owned();
    assert!(token.starts_with("pasejo-scim-"), "{}", created.all());
    assert_eq!(
        created.stdout.lines().count(),
        1,
        "only the token goes to stdout"
    );
    let id = between(&created.stderr, "Created SCIM token ", ".").unwrap();
    assert!(created.stderr.contains("cannot be shown again"));
    let listed = alice.ok(&["org", "scim-token", "list"]).stdout;
    assert!(
        listed.starts_with(&id) && !listed.contains(&token),
        "{listed}"
    );

    let users = harness
        .http
        .get(format!("{}/scim/v2/{org}/Users", harness.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(users.status(), StatusCode::OK);

    let bob = member(&harness, &alice, &org, &fingerprint).await;
    assert!(!bob.fails(&["org", "scim-token", "create"]).is_empty());
    assert!(!bob.fails(&["org", "scim-token", "list"]).is_empty());

    assert!(
        alice
            .ok(&["org", "scim-token", "revoke", &id])
            .all()
            .contains(&format!("Revoked SCIM token {id}"))
    );
    assert!(
        alice
            .ok(&["org", "scim-token", "list"])
            .all()
            .contains("No live SCIM tokens")
    );
    let refused = harness
        .http
        .get(format!("{}/scim/v2/{org}/Users", harness.url))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert!(
        alice
            .fails(&["org", "scim-token", "revoke", "nonsense"])
            .contains("nonsense")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_organization_webhook_prints_its_secret_once_and_is_removed() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let url = "https://hooks.example.com/pasejo";
    assert!(
        alice
            .ok(&["org", "webhook", "show"])
            .all()
            .contains("The organization has no webhook.")
    );
    let set = alice.ok(&["org", "webhook", "set", url]);
    let secret = set.stdout.trim().to_owned();
    assert!(secret.starts_with("pasejo-whsec-"), "{}", set.all());
    assert_eq!(
        set.stdout.lines().count(),
        1,
        "only the secret goes to stdout"
    );
    assert!(
        set.stderr.contains("cannot be shown again"),
        "{}",
        set.all()
    );
    let shown = alice.ok(&["org", "webhook", "show"]).stdout;
    assert!(
        shown.starts_with(url) && !shown.contains(&secret),
        "{shown}"
    );
    // Another URL keeps the secret and prints none.
    let changed = alice.ok(&["org", "webhook", "set", "https://hooks.example.org/"]);
    assert!(changed.stdout.trim().is_empty(), "{}", changed.all());
    let rotated = alice.ok(&["org", "webhook", "rotate"]);
    let new_secret = rotated.stdout.trim();
    assert!(new_secret.starts_with("pasejo-whsec-") && new_secret != secret);
    // The server refuses targets the hosted service would refuse too.
    assert!(
        alice
            .fails(&["org", "webhook", "set", "https://127.0.0.1/hook"])
            .contains("public host")
    );
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    assert!(!bob.fails(&["org", "webhook", "show"]).is_empty());
    assert!(!bob.fails(&["org", "webhook", "set", url]).is_empty());
    assert!(
        alice
            .ok(&["org", "webhook", "remove"])
            .all()
            .contains("Removed the organization's webhook")
    );
    assert!(
        alice
            .ok(&["org", "webhook", "show"])
            .all()
            .contains("The organization has no webhook.")
    );
    assert!(!alice.fails(&["org", "webhook", "remove"]).is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_signs_in_through_the_emergency_window_without_the_identity_provider() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("db", "s3cret");
    alice.ok(&["server", "logout"]);
    assert!(!alice.fails(&["secret", "show", "db"]).is_empty());

    let closed = alice.fails(&["server", "login", &harness.url, "--emergency"]);
    assert!(!closed.is_empty());
    let unknown = alice.fails(&[
        "server",
        "login",
        "https://elsewhere.example",
        "--emergency",
    ]);
    assert!(
        unknown.contains("Emergency sign-in needs a device that is already registered"),
        "{unknown}"
    );
    let conflicting = alice.fails(&[
        "server",
        "login",
        &harness.url,
        "--emergency",
        "--label",
        "laptop",
    ]);
    assert!(conflicting.contains("cannot be used with"), "{conflicting}");

    let until = harness.now() + 600_000;
    sqlx::query(
        &harness
            .state
            .db
            .sql("INSERT INTO settings (name, value) VALUES ($1, $2)"),
    )
    .bind("emergency_until")
    .bind(until.to_string())
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    let signed_in = alice
        .ok(&["server", "login", &harness.url, "--emergency"])
        .all();
    assert!(
        signed_in.contains("as alice@example.com through the emergency window"),
        "{signed_in}"
    );
    assert_eq!(alice.ok(&["secret", "show", "db"]).stdout, "s3cret\n");

    // The window admits only devices that already exist; it creates none.
    let mallory = Installation::new(&harness);
    let unregistered = mallory.fails(&["server", "login", &harness.url, "--emergency"]);
    assert!(
        unregistered.contains("already registered"),
        "{unregistered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_are_named_with_their_rule_name() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("deploy", "t0ken");
    let machine = Installation::new(&harness);
    let token = machine.path().join("token");
    std::fs::write(
        &token,
        harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600),
    )
    .unwrap();
    machine.ok(&[
        "server",
        "login",
        &harness.url,
        "--allow-classic",
        "--workload-token",
        token.to_str().unwrap(),
        "--label",
        "runner",
    ]);
    let (device, device_fingerprint) = machine.join(&org, &fingerprint);
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices
            .lines()
            .any(|line| line.contains(&device) && line.contains("machine:ci")),
        "{devices}"
    );
    let unknown = alice.fails(&["org", "role", "machine:deploy", "member"]);
    assert!(unknown.contains("machine:deploy"), "{unknown}");
    alice.ok(&["org", "role", "machine:ci", "member"]);
    alice.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    alice.ok(&["store", "grant", "machine:ci", "reader"]);
    let store = alice.store_id("team");
    machine.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(machine.ok(&["secret", "show", "deploy"]).stdout, "t0ken\n");
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices.lines().any(|line| line.contains(&device)
            && line.contains("machine:ci")
            && line.contains("active")),
        "{devices}"
    );
    let log = alice.ok(&["audit", "log"]).stdout;
    assert!(log.contains("machine:ci"), "{log}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_named_like_a_machine_is_not_shown_as_one() {
    let harness = Harness::start_with(common::passkeys::options()).await;
    let sign_in = async |installation: &Installation, name: &str| {
        let mut authenticator = Authenticator::new(&harness.url, Algorithm::EdDsa);
        installation
            .login_with("laptop", async |url: String| {
                let approval = harness
                    .passkey_approval(&mut authenticator, &url, name)
                    .await;
                assert_eq!(
                    harness.approve(&approval, "approve").await.status,
                    StatusCode::OK
                );
            })
            .await
    };
    let alice = Installation::new(&harness);
    sign_in(&alice, "Alice").await;
    let (org, fingerprint) = alice.create_org("acme");
    let mallory = Installation::new(&harness);
    let login = sign_in(&mallory, "machine:ci").await;
    assert!(login.contains(" as machine:ci (account "), "{login}");
    let token = alice.ok(&["org", "invitation", "create"]).stdout;
    let joined = mallory
        .ok(&[
            "org",
            "join",
            &harness.url,
            &org,
            "--fingerprint",
            &fingerprint,
            "--invitation",
            token.trim(),
        ])
        .all();
    let device = between(&joined, "its identifier ", " and fingerprint").unwrap();

    let devices = alice.ok(&["org", "devices"]).stdout;
    let line = devices
        .lines()
        .find(|line| line.contains(&device))
        .unwrap_or_else(|| panic!("no line for {device}:\n{devices}"));
    assert!(line.contains("  machine:ci (account "), "{line}");
    assert!(devices.contains("  Alice (account "), "{devices}");
    let actions = alice.ok(&["org", "actions"]).stdout;
    assert!(
        actions.contains("add machine:ci (account "),
        "the person asks to join:\n{actions}"
    );
    assert_eq!(
        actions.matches("machine:ci").count(),
        actions.matches("machine:ci (account ").count(),
        "{actions}"
    );
    let unknown = alice.fails(&["org", "role", "machine:ci", "member"]);
    assert!(unknown.contains("machine:ci"), "{unknown}");
}

fn exchange(installation: &Installation, message: &Value) -> Value {
    let mut child = installation
        .command(&["browser", "host"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let body = message.to_string();
    let mut stdin = child.stdin.take().unwrap();
    stdin
        .write_all(&u32::try_from(body.len()).unwrap().to_le_bytes())
        .unwrap();
    stdin.write_all(body.as_bytes()).unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut length = [0; 4];
    stdout.read_exact(&mut length).unwrap_or_else(|_| {
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        panic!("no reply: {stderr}");
    });
    let mut reply = vec![0; u32::from_le_bytes(length) as usize];
    stdout.read_exact(&mut reply).unwrap();
    drop(stdin);
    wait(&mut child, Duration::from_secs(20));
    serde_json::from_slice(&reply).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn organization_policies_refuse_copies_and_exports_of_remote_stores_only() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\n");
    let file = alice.path().join("personal.age");
    alice.ok(&[
        "store",
        "add",
        "--name",
        "personal",
        "--path",
        file.to_str().unwrap(),
    ]);
    alice.ok(&[
        "recipient",
        "add",
        "--allow-classic",
        "--store",
        "personal",
        "--public-key",
        &alice.recipient(),
    ]);
    alice.ok(&["secret", "add", "--store", "personal", "mail"]);

    alice.ok(&[
        "org",
        "policy",
        "set",
        "clipboard_allowed=false",
        "export_allowed=false",
        "clipboard_clear_seconds=20",
    ]);
    let copy = alice.fails(&["secret", "show", "web/github", "--clip"]);
    assert!(
        copy.contains(
            "acme does not allow copying secrets to the clipboard. An admin set this in log entry"
        ),
        "{copy}"
    );
    let otp = alice.fails(&["otp", "show", "missing", "--clip"]);
    assert!(otp.contains("clipboard"), "{otp}");
    let generated = alice.fails(&["secret", "generate", "web/new", "--clip"]);
    assert!(
        generated.contains(
            "acme does not allow copying secrets to the clipboard. An admin set this in log entry"
        ),
        "{generated}"
    );
    let unwritten = alice.fails(&["secret", "show", "web/new"]);
    assert!(
        unwritten.contains("No secret found at 'web/new'"),
        "{unwritten}"
    );
    for args in [
        &["export", "bitwarden"][..],
        &["store", "decrypt", "--yes-i-know"][..],
    ] {
        let refused = alice.fails(args);
        assert!(
            refused.contains("acme does not allow exporting or decrypting its stores"),
            "{args:?}: {refused}"
        );
    }
    let leaving = alice.fails(&[
        "secret",
        "copy",
        "--to-store",
        "personal",
        "web/github",
        "github",
    ]);
    assert!(
        leaving.contains("acme does not allow exporting or decrypting its stores"),
        "{leaving}"
    );
    alice.ok(&[
        "secret",
        "copy",
        "--store",
        "personal",
        "--to-store",
        "team",
        "mail",
        "mail",
    ]);
    assert_eq!(
        alice.ok(&["secret", "show", "web/github"]).stdout,
        "hunter2\n\n"
    );
    let decrypted = alice.ok(&["store", "decrypt", "--yes-i-know", "--store", "personal"]);
    assert!(decrypted.stdout.contains("mail"), "{}", decrypted.all());

    let shown = alice.ok(&["org", "policy", "show"]).stdout;
    assert!(
        shown.contains("clipboard_allowed = false (log entry"),
        "{shown}"
    );
    assert!(
        shown.contains("unlock_max_seconds = none (default)"),
        "{shown}"
    );
    assert!(
        shown.contains("offline_reads = false (log entry 0,"),
        "{shown}"
    );

    alice.ok(&["org", "policy", "unset", "clipboard_allowed"]);
    std::fs::write(
        alice.path().join("policy.toml"),
        "clipboard_allowed = false\n",
    )
    .unwrap();
    let device = alice.fails(&["secret", "show", "web/github", "--clip"]);
    assert!(
        device.contains("This computer's administrator set this."),
        "{device}"
    );
    assert!(
        alice
            .ok(&["org", "policy", "show"])
            .stdout
            .contains("clipboard_allowed = false (this computer)")
    );
    std::fs::write(alice.path().join("policy.toml"), "clipboard_allowed = [").unwrap();
    let broken = alice.fails(&["secret", "show", "web/github"]);
    assert!(broken.contains("Cannot read the device policy"), "{broken}");
    std::fs::remove_file(alice.path().join("policy.toml")).unwrap();

    let history = alice.ok(&["org", "policy", "history"]).stdout;
    assert!(
        history.contains("set clipboard_allowed = false (tightened)"),
        "{history}"
    );
    assert!(
        history.contains("unset clipboard_allowed (loosened)"),
        "{history}"
    );
    assert!(history.contains("signed by alice@example.com"), "{history}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_release_below_the_minimum_version_is_told_to_upgrade() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\n");
    alice.ok(&["org", "policy", "set", "min_client_version=9999.1.1"]);
    for args in [
        &["secret", "show", "web/github"][..],
        &["secret", "grep", "hunter"],
        &["secret", "audit"],
    ] {
        let reveal = alice.fails(args);
        assert!(
            reveal.contains("acme requires pasejo 9999.1.1 or later, and this is pasejo 1.0.0"),
            "{args:?}: {reveal}"
        );
    }
    let change = alice.fails(&["org", "policy", "unset", "min_client_version"]);
    assert!(change.contains("requires pasejo 9999.1.1"), "{change}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_server_refuses_a_policy_value_the_cli_would_refuse_too() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    let refused = alice.fails(&["org", "policy", "set", "--server", "allowed_networks=[]"]);
    assert!(
        refused.contains("membership log refused the change"),
        "{refused}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_browser_host_names_the_policy_that_refuses_it() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\nurl: https://github.com\n");
    alice.ok(&["org", "policy", "set", "min_client_version=9999.1.1"]);
    for message in [
        json!({"request_id": 1, "action": "query", "origin": "https://github.com"}),
        json!({"request_id": 2, "action": "reveal", "store": "team", "name": "web/github", "origin": "https://github.com"}),
    ] {
        let reply = sync(|| exchange(&alice, &message));
        assert_eq!(reply["error"], "policy_forbidden", "{reply}");
        assert_eq!(
            reply["policy"],
            json!({
                "key": "min_client_version",
                "reason": "outdated",
                "source": "organization",
                "minimum": "9999.1.1",
            }),
            "{reply}"
        );
        assert_eq!(reply["store"], "team");
        assert!(!reply.to_string().contains("hunter2"));
    }
    let browser_log = alice.ok(&["browser", "log"]).stdout;
    assert!(!browser_log.contains("web/github"), "{browser_log}");
}

/// `secret grep` and `secret audit` read every value of a store, so they
/// need what `secret show` needs, and printing values counts as printing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn grep_and_audit_follow_the_organization_policy() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\n");
    // The pattern is a part of the value, so the whole value in an output
    // comes from the store.
    let print = &["secret", "grep", "--show-values", "hunter"][..];
    let grep = &["secret", "grep", "hunter"][..];
    let audit = &["secret", "audit"][..];

    let printed = alice.ok(print).stdout;
    assert!(printed.contains("hunter2"), "{printed}");
    let reads_without_printing = || {
        assert_eq!(alice.ok(grep).stdout, "web/github\n");
        let scores = alice.ok(audit).all();
        assert!(scores.contains("web/github: "), "{scores}");
    };
    reads_without_printing();

    alice.ok(&["org", "policy", "set", "stdout_reveal_allowed=false"]);
    let refused = alice.fails(print);
    assert!(
        refused.contains(
            "acme does not allow printing secret values; copy them with `pasejo secret show --clip` instead"
        ),
        "{refused}"
    );
    assert!(!refused.contains("hunter2"), "{refused}");
    let refused = german(&alice, print);
    assert!(!refused.success);
    assert!(
        refused
            .all()
            .contains("acme erlaubt nicht, Geheimniswerte auszugeben"),
        "{}",
        refused.all()
    );
    assert!(!refused.all().contains("hunter2"), "{}", refused.all());
    reads_without_printing();

    alice.ok(&["org", "policy", "unset", "stdout_reveal_allowed"]);
    alice.ok(&["org", "policy", "set", "key_protection=verified"]);
    for args in [
        &["secret", "show", "web/github"][..],
        print,
        grep,
        audit,
        &["secret", "audit", "web/github"],
    ] {
        let refused = alice.fails(args);
        assert!(
            refused
                .contains("acme requires identities protected by a passphrase or a hardware key"),
            "{args:?}: {refused}"
        );
        assert!(!refused.contains("hunter2"), "{args:?}: {refused}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn export_controls_refuse_printing_values_and_file_stores() {
    let harness = Harness::start().await;
    let (alice, _, _) = founder(&harness).await;
    alice.add_secret("web/github", "hunter2\n");
    let file = alice.path().join("personal.age");
    alice.ok(&[
        "store",
        "add",
        "--name",
        "personal",
        "--path",
        file.to_str().unwrap(),
    ]);
    alice.ok(&[
        "recipient",
        "add",
        "--allow-classic",
        "--store",
        "personal",
        "--public-key",
        &alice.recipient(),
    ]);

    alice.ok(&[
        "org",
        "policy",
        "set",
        "stdout_reveal_allowed=false",
        "file_stores_allowed=false",
    ]);
    let printed = alice.fails(&["secret", "show", "web/github"]);
    assert!(
        printed.contains(
            "acme does not allow printing secret values; copy them with `pasejo secret show --clip` instead. An admin set this in log entry"
        ),
        "{printed}"
    );
    let run = alice.ok(&[
        "exec",
        "--no-redact",
        "--env",
        "TOKEN=web/github",
        "--",
        "sh",
        "-c",
        "printf %s \"$TOKEN\"",
    ]);
    assert_eq!(run.stdout, "hunter2");
    for args in [
        &["secret", "list", "--store", "personal"][..],
        &[
            "store",
            "add",
            "--name",
            "other",
            "--path",
            alice.path().join("other.age").to_str().unwrap(),
        ][..],
    ] {
        let refused = alice.fails(args);
        assert!(
            refused
                .contains("acme does not allow file stores on an installation holding its stores"),
            "{args:?}: {refused}"
        );
    }
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["secret", "show", "web/github"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!german.success);
    assert!(
        german
            .all()
            .contains("acme erlaubt nicht, Geheimniswerte auszugeben"),
        "{}",
        german.all()
    );

    alice.ok(&["org", "policy", "unset", "file_stores_allowed"]);
    alice.ok(&["secret", "list", "--store", "personal"]);
    std::fs::write(
        alice.path().join("policy.toml"),
        "file_stores_allowed = false\n",
    )
    .unwrap();
    let device = alice.fails(&["secret", "list", "--store", "personal"]);
    assert!(
        device.contains("This computer's administrator set this."),
        "{device}"
    );
    std::fs::remove_file(alice.path().join("policy.toml")).unwrap();
    let shown = alice.ok(&["org", "policy", "show"]).stdout;
    assert!(
        shown.contains("stdout_reveal_allowed = false (log entry"),
        "{shown}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approver_refuses_a_device_short_of_the_attestation_the_organization_requires() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = Installation::new(&harness);
    bob.login(&harness, "bob").await;
    let (device, device_fingerprint) = bob.join(&org, &fingerprint);
    alice.ok(&["org", "role", "bob@example.com", "member"]);
    alice.ok(&[
        "org",
        "policy",
        "set",
        "--server",
        "attestation_required=\"hardware\"",
    ]);
    let refused = alice.fails(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    assert!(
        refused.contains("falls short of the attestation the organization requires: it carries no attestation of its keys."),
        "{refused}"
    );

    // Automatic approval leaves the device pending instead of failing the run.
    alice.ok(&["org", "settings", "--device-approval", "automatic"]);
    let ran = alice.ok(&["org", "actions", "--run"]).all();
    assert!(
        ran.contains("the device carries no attestation of its keys"),
        "{ran}"
    );
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices
            .lines()
            .any(|line| line.contains(&device) && line.contains("pending")),
        "{devices}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paper_device_approves_a_new_device_after_the_others_are_lost() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("db", "s3cret");
    let store = alice.store_id("team");
    let key = alice.path().join("paper.toml");
    let key_arg = key.to_str().unwrap();
    let created = alice
        .ok(&["org", "paper-device", "create", "--output", key_arg])
        .all();
    assert!(
        created.contains("wrapped the keys of 1 stores"),
        "{created}"
    );
    let paper = between(&created, "paper device ", " with fingerprint").unwrap();
    let again = alice.fails(&["org", "paper-device", "create", "--output", key_arg]);
    assert!(again.contains("already exists"), "{again}");
    let devices = alice.ok(&["org", "devices"]).stdout;
    assert!(
        devices
            .lines()
            .any(|line| line.contains(&paper) && line.contains("active")),
        "{devices}"
    );
    let config: toml::Table = std::fs::read_to_string(alice.path().join("config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let laptop = config["servers"][0]["device"].as_str().unwrap().to_owned();

    // Alice lost her laptop and signs in on a new one.
    let phone = Installation::new(&harness);
    let owner = "alice";
    phone.login(&harness, owner).await;
    let (device, device_fingerprint) = phone.join(&org, &fingerprint);
    let other = Installation::new(&harness);
    let wrong = other.fails(&[
        "org",
        "paper-device",
        "approve",
        "--key",
        key_arg,
        &device,
        "--fingerprint",
        "0000 0000",
    ]);
    assert!(wrong.contains("does not match"), "{wrong}");
    let approved = other
        .ok(&[
            "org",
            "paper-device",
            "approve",
            "--key",
            key_arg,
            &device,
            "--fingerprint",
            &device_fingerprint,
        ])
        .all();
    assert!(
        approved.contains("wrapped the keys of 1 stores"),
        "{approved}"
    );
    other.ok(&["org", "paper-device", "revoke", "--key", key_arg, &laptop]);
    phone.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(phone.ok(&["secret", "show", "db"]).stdout, "s3cret\n");
    assert!(!alice.fails(&["secret", "show", "db"]).is_empty());

    // Once revoked, the paper key signs in no more.
    phone.ok(&["org", "revoke", &paper]);
    let revoked = other.fails(&["org", "paper-device", "revoke", "--key", key_arg, &device]);
    assert!(revoked.contains("no active paper device"), "{revoked}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn entries_copy_and_move_between_file_and_remote_stores() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["store", "create-remote", "ops"]);
    alice.ok(&["store", "create-remote", "solo"]);
    alice.ok(&[
        "store",
        "grant",
        "--store",
        "ops",
        "bob@example.com",
        "reader",
    ]);
    let file = alice.path().join("personal.age");
    alice.ok(&[
        "store",
        "add",
        "--name",
        "personal",
        "--path",
        file.to_str().unwrap(),
    ]);
    alice.ok(&[
        "recipient",
        "add",
        "--allow-classic",
        "--store",
        "personal",
        "--name",
        "laptop",
        "--public-key",
        &alice.recipient(),
    ]);
    let added = alice.run_with_input(&["secret", "add", "--store", "personal", "mail"], "pw\n");
    assert!(added.success, "{}", added.all());
    alice.ok(&[
        "otp",
        "add",
        "--store",
        "personal",
        "code",
        "--secret",
        "JBSWY3DPEHPK3PXP",
    ]);

    // A store file into a remote store: the people of the remote store
    // read the value from now on.
    let copied = alice
        .ok(&[
            "secret",
            "copy",
            "--store",
            "personal",
            "--to-store",
            "team",
            "mail",
            "web/mail",
        ])
        .all();
    assert!(
        copied.contains("Store 'team' has other readers than store 'personal': alice@example.com"),
        "{copied}"
    );
    assert!(
        copied.contains("Copied secret 'mail' from store 'personal' to 'web/mail' in store 'team'"),
        "{copied}"
    );
    assert_eq!(
        alice
            .ok(&["secret", "show", "--store", "team", "web/mail"])
            .stdout,
        "pw\n\n"
    );
    assert_eq!(
        alice
            .ok(&["secret", "list", "--store", "personal"])
            .stdout
            .trim(),
        "mail"
    );

    // Between two remote stores of the organization, with other people.
    let moved = alice
        .ok(&[
            "secret",
            "move",
            "--store",
            "team",
            "--to-store",
            "ops",
            "web/mail",
            "mail",
        ])
        .all();
    let readers = moved
        .lines()
        .find(|line| line.contains("has other readers"))
        .unwrap_or_else(|| panic!("{moved}"));
    assert!(
        readers.contains("alice@example.com") && readers.contains("bob@example.com"),
        "{readers}"
    );
    assert!(
        alice
            .ok(&["secret", "list", "--store", "team"])
            .stdout
            .trim()
            .is_empty()
    );
    let ops = alice.store_id("ops");
    bob.ok(&["store", "add-remote", &ops, "--name", "ops"]);
    assert_eq!(
        bob.ok(&["secret", "show", "--store", "ops", "mail"]).stdout,
        "pw\n\n"
    );

    // The same people read both stores: nothing to announce.
    let missing = alice.fails(&[
        "secret",
        "copy",
        "--store",
        "team",
        "--to-store",
        "solo",
        "missing",
        "x",
    ]);
    assert!(
        missing.contains("No secret found at 'missing'"),
        "{missing}"
    );
    alice.add_secret("kept", "v\n");
    let same = alice
        .ok(&[
            "secret",
            "copy",
            "--store",
            "team",
            "--to-store",
            "solo",
            "kept",
            "kept",
        ])
        .all();
    assert!(!same.contains("has other readers"), "{same}");

    // A one-time password moves out of the store file and back.
    alice.ok(&[
        "otp",
        "move",
        "--store",
        "personal",
        "--to-store",
        "team",
        "code",
        "code",
    ]);
    assert!(
        alice
            .ok(&["otp", "list", "--store", "personal"])
            .stdout
            .trim()
            .is_empty()
    );
    let back = alice
        .ok(&[
            "otp",
            "copy",
            "--store",
            "team",
            "--to-store",
            "personal",
            "code",
            "code",
        ])
        .all();
    assert!(
        back.contains(&format!(
            "Store 'personal' has other readers than store 'team': laptop ({})",
            alice.recipient()
        )),
        "{back}"
    );
    // Two reads can straddle the end of a 30-second period, but not two
    // periods in a row, so a second pair of reads settles it.
    let codes = || {
        (
            alice
                .ok(&["otp", "show", "--store", "personal", "code"])
                .stdout,
            alice.ok(&["otp", "show", "--store", "team", "code"]).stdout,
        )
    };
    let (copied, original) = codes();
    if copied != original {
        let (copied, original) = codes();
        assert_eq!(copied, original);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invitations_bring_people_in_until_the_plan_is_full_or_lapsed() {
    let harness = Harness::start_with(Options {
        extra: "[plans]\ndefault = \"team\"\n[plans.catalog.team]\nseats = 2\n".into(),
        ..Options::default()
    })
    .await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let created = alice.ok(&["org", "invitation", "create"]);
    let token = created.stdout.trim().to_owned();
    assert!(token.starts_with("pasejo-invite-"), "{}", created.all());
    assert_eq!(
        created.stdout.lines().count(),
        1,
        "only the token goes to stdout"
    );
    let id = between(&created.stderr, "Created invitation ", ",").unwrap();
    assert!(
        created.stderr.contains(&format!(
            "pasejo org join {} {org} --fingerprint \"{fingerprint}\" --invitation TOKEN",
            harness.url
        )),
        "{}",
        created.stderr
    );
    let listed = alice.ok(&["org", "invitation", "list"]).stdout;
    assert!(
        listed.starts_with(&id) && listed.contains("open"),
        "{listed}"
    );
    assert!(!listed.contains(&token));

    let bob = Installation::new(&harness);
    bob.login(&harness, "bob").await;
    let joined = bob.ok(&[
        "org",
        "join",
        &harness.url,
        &org,
        "--fingerprint",
        &fingerprint,
        "--invitation",
        &token,
    ]);
    assert!(
        joined.all().contains("Redeemed the invitation"),
        "{}",
        joined.all()
    );
    let device = between(&joined.all(), "its identifier ", " and fingerprint").unwrap();
    let device_fingerprint = between(&joined.all(), "and fingerprint ", ".").unwrap();
    assert!(
        alice
            .ok(&["org", "invitation", "list"])
            .stdout
            .contains("used")
    );

    let second = alice.ok(&["org", "invitation", "create"]);
    let second_id = between(&second.stderr, "Created invitation ", ",").unwrap();
    assert!(
        alice
            .ok(&["org", "invitation", "revoke", &second_id])
            .all()
            .contains(&format!("Revoked invitation {second_id}"))
    );
    assert!(
        alice
            .ok(&["org", "invitation", "list"])
            .stdout
            .contains("revoked")
    );
    assert!(
        !alice
            .fails(&["org", "invitation", "revoke", &second_id])
            .is_empty()
    );

    alice.ok(&["org", "role", "bob@example.com", "member"]);
    alice.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    let full = alice.fails(&["org", "invitation", "create"]);
    assert!(full.contains("plan allows no more"), "{full}");

    pasejo_server::plans::set_plan(
        &harness.state,
        org.parse().unwrap(),
        None,
        Some(pasejo_server_core::plans::Status::Lapsed),
    )
    .await
    .unwrap();
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["org", "invitation", "create"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!german.success);
    assert!(
        german
            .all()
            .contains("Das Abonnement der Organisation ist abgelaufen"),
        "{}",
        german.all()
    );
    // Reads go on while the organization is lapsed.
    alice.ok(&["org", "invitation", "list"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hotp_codes_advance_while_lapsed_up_to_the_daily_allowance() {
    let harness = Harness::start_with(Options {
        extra:
            "[plans]\ndefault = \"team\"\nlapsed_replacements_per_day = 2\n[plans.catalog.team]\n"
                .into(),
        ..Options::default()
    })
    .await;
    let (alice, org, _) = founder(&harness).await;
    alice.ok(&[
        "otp",
        "add",
        "bank",
        "--type",
        "hotp",
        "--secret",
        "JBSWY3DPEHPK3PXP",
    ]);
    pasejo_server::plans::set_plan(
        &harness.state,
        org.parse().unwrap(),
        None,
        Some(pasejo_server_core::plans::Status::Lapsed),
    )
    .await
    .unwrap();

    let first = alice.ok(&["otp", "show", "bank"]).stdout;
    let second = alice.ok(&["otp", "show", "bank"]).stdout;
    assert_ne!(first, second, "the counter advanced");
    let added = alice.fails(&["otp", "add", "mail", "--secret", "JBSWY3DPEHPK3PXP"]);
    assert!(
        added.contains("updating existing entries one at a time"),
        "{added}"
    );
    let spent = alice.fails(&["otp", "show", "bank"]);
    assert!(
        spent.contains("today's updates of existing entries are used up"),
        "{spent}"
    );
    let german = sync(|| {
        Run::from(
            &alice
                .command(&["otp", "show", "bank"])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!german.success);
    assert!(
        german
            .all()
            .contains("die heutigen Änderungen bestehender Einträge sind aufgebraucht"),
        "{}",
        german.all()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_exports_the_organization_and_another_server_imports_it() {
    let harness = Harness::start().await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("root", "toor\n");
    alice.add_secret("db", "hunter2\nurl: https://db.example.com\n");
    let bob = member(&harness, &alice, &org, &fingerprint).await;

    // Members are refused, in their own language, and nothing is written.
    let refused_file = bob.path().join("acme.json");
    let refused = sync(|| {
        Run::from(
            &bob.command(&["org", "export", "--output", refused_file.to_str().unwrap()])
                .env("LANG", "de")
                .env("LC_ALL", "de")
                .output()
                .unwrap(),
        )
    });
    assert!(!refused.success, "{}", refused.all());
    assert!(
        refused.all().contains("Nur ein Admin der Organisation"),
        "{}",
        refused.all()
    );
    assert!(!refused_file.exists());

    let file = alice.path().join("acme.json");
    let path = file.to_str().unwrap();
    let run = alice.ok(&["org", "export", "--output", path]);
    let source_key = pasejo_protocol::envelope::Signer::public_key(&harness.state.keys.checkpoint);
    assert_eq!(run.stdout, format!("{}\n", b64(source_key.bytes())));
    assert!(
        run.stderr
            .contains(&format!("Exported the organization acme to {path}")),
        "{}",
        run.stderr
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let exists = alice.fails(&["org", "export", "--output", path]);
    assert!(exists.contains("Pass --force to replace it"), "{exists}");
    alice.ok(&["org", "export", "--output", path, "--force"]);
    let bytes = std::fs::read(&file).unwrap();

    // The printed key is exactly what the import takes.
    let target = Harness::start_with(Options {
        master_key: Some([7; 32]),
        idp: Some(std::sync::Arc::clone(&harness.idp)),
        ..Options::default()
    })
    .await;
    let printed = pasejo_protocol::envelope::PublicKey::from_parts(
        pasejo_protocol::composite::ALGORITHM,
        &unb64(run.stdout.trim()).unwrap(),
    )
    .unwrap();
    let imported = pasejo_server::import::import(&target.state, &bytes, &printed, None)
        .await
        .unwrap();
    assert_eq!(imported.org.to_string(), org);
    assert_eq!(imported.stores, 1);

    // The organization's log, stores and objects arrived as exported.
    let signed: Value = serde_json::from_slice(&bytes).unwrap();
    let archived: OrgArchive = serde_json::from_value(signed["archive"].clone()).unwrap();
    let target_key = pasejo_protocol::envelope::Signer::public_key(&target.state.keys.checkpoint);
    let moved = export::export(
        &target.state.db,
        imported.org,
        &target_key,
        target.state.now(),
    )
    .await
    .unwrap();
    assert_eq!(moved.log, archived.log);
    assert_eq!(moved.stores, archived.stores);
    assert_eq!(moved.stores[0].id.to_string(), alice.store_id("team"));
    assert!(!moved.stores[0].objects.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_classic_device_registers_only_when_it_accepts_classic_keys() {
    let harness = Harness::start().await;
    let alice = Installation::new(&harness);
    let refused = alice.fails(&["server", "login", &harness.url, "--label", "laptop"]);
    assert!(
        refused.contains("is classic") && refused.contains("--allow-classic"),
        "{refused}"
    );
}

/// Runs a command with the German locale.
fn german(installation: &Installation, args: &[&str]) -> Run {
    localized(installation, "de", args)
}

fn localized(installation: &Installation, language: &str, args: &[&str]) -> Run {
    sync(|| {
        Run::from(
            &installation
                .command(args)
                .env("LANG", language)
                .env("LC_ALL", language)
                .output()
                .unwrap(),
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_without_a_plan_shows_unlimited_usage() {
    let harness = Harness::start().await;
    let (alice, ..) = founder(&harness).await;
    let shown = alice.ok(&["org", "plan"]).stdout;
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(
        lines[..4],
        [
            "No plan: the server sets this organization no limits.",
            "Seats: 1, unlimited",
            "Most devices held by one person: 1, unlimited",
            "Stores: 1, unlimited",
        ],
        "{shown}"
    );
    assert_eq!(lines.len(), 5, "{shown}");
    assert!(
        lines[4].starts_with("Storage: ") && lines[4].ends_with(", unlimited"),
        "{shown}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admins_see_the_plan_its_usage_and_its_lapse_until_after_it_is_disabled() {
    const DAY: u64 = 86_400_000;
    let harness = Harness::start_with(Options {
        extra: "[plans]\ndefault = \"team\"\n[plans.catalog.team]\nseats = 5\n\
                devices_per_person = 1\nstores = 3\nstorage_bytes = 1048576\n"
            .into(),
        ..Options::default()
    })
    .await;
    let (alice, org, fingerprint) = founder(&harness).await;
    alice.add_secret("db", "hunter2");
    let id: Id = org.parse().unwrap();
    let bytes = harness.state.db.storage_bytes(id).await.unwrap();
    assert!((1024..1 << 20).contains(&bytes), "{bytes}");
    let tenths = bytes * 10 / 1024;
    let active = alice.ok(&["org", "plan"]).stdout;
    assert_eq!(
        active.lines().collect::<Vec<_>>(),
        [
            "Plan: team",
            "Status: active",
            "Seats: 1 of 5",
            "Most devices held by one person: 1 of 1",
            "Stores: 1 of 3",
            &format!("Storage: {}.{} KiB of 1.0 MiB", tenths / 10, tenths % 10),
            "At the device limit: alice@example.com",
        ],
        "{active}"
    );

    let bob = member(&harness, &alice, &org, &fingerprint).await;
    let refused = bob.fails(&["org", "plan"]);
    assert!(
        refused.contains("you lack the permission for this"),
        "{refused}"
    );
    assert!(!refused.contains("Plan: "), "{refused}");

    pasejo_server::plans::set_plan(&harness.state, id, None, Some(Status::Lapsed))
        .await
        .unwrap();
    let lapsed = alice.ok(&["org", "plan"]).stdout;
    assert!(lapsed.contains("Status: lapsed since 20"), "{lapsed}");
    assert!(lapsed.contains("The organization is read-only"), "{lapsed}");
    assert!(lapsed.contains("its data may be deleted from"), "{lapsed}");
    assert!(
        lapsed.contains("At the device limit: ") && lapsed.contains("bob@example.com"),
        "{lapsed}"
    );
    let german = german(&alice, &["org", "plan"]);
    assert!(german.success, "{}", german.all());
    assert!(
        german.stdout.contains("Status: abgelaufen seit 20"),
        "{}",
        german.stdout
    );

    // Moving the lapse back leaves the clock, and so the session, alone.
    let record = harness.state.db.plan(id).await.unwrap().unwrap();
    let lapsed_at = record.lapsed_at.unwrap() - 8 * DAY;
    harness
        .state
        .db
        .put_plan(
            id,
            &PlanRecord {
                lapsed_at: Some(lapsed_at),
                ..record
            },
        )
        .await
        .unwrap();
    let members = alice.fails(&["org", "members"]);
    assert!(
        members.contains("The organization is disabled"),
        "{members}"
    );
    let disabled = alice.ok(&["org", "plan"]).stdout;
    assert!(disabled.contains("Status: disabled since 20"), "{disabled}");
    let at_limit = disabled
        .lines()
        .find_map(|line| line.strip_prefix("At the device limit: "))
        .unwrap();
    let users: Vec<&str> = at_limit.split(", ").collect();
    assert_eq!(users.len(), 2, "{disabled}");
    assert!(
        users.iter().all(|user| user.parse::<Id>().is_ok()),
        "{disabled}"
    );
}

/// A server released before the plan route answers its path like any path
/// it does not know.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_without_the_plan_route_is_not_taken_for_an_unlimited_plan() {
    let harness = Harness::start_with(Options {
        wrap: Some(Arc::new(|router: axum::Router| {
            axum::Router::new()
                .route(
                    "/v1/orgs/{org}/plan",
                    axum::routing::any(|| async { StatusCode::NOT_FOUND }),
                )
                .fallback_service(router)
        })),
        ..Options::default()
    })
    .await;
    let (alice, ..) = founder(&harness).await;
    let run = alice.run(&["org", "plan"]);
    assert!(!run.success, "{}", run.all());
    assert!(run.stdout.is_empty(), "{}", run.stdout);
    assert!(
        run.stderr.contains(&format!(
            "The server at {} does not report the plans of organizations.",
            harness.url
        )),
        "{}",
        run.stderr
    );
}

/// A plan the sample subscription's price maps to.
const TEAM: &str = "[plans.catalog.team]\nseats = 2\n";

/// The token every link of the portal sample carries.
const PORTAL_TOKEN: &str = "pga_placeholder";

/// Lets the sample subscription pay for `org`.
async fn subscribe(harness: &Harness, org: &str) -> Id {
    let org = org.parse().unwrap();
    paddle::delivered(harness, &paddle::sample("subscription.created")).await;
    pasejo_server::billing::attach(&harness.state, org, "paddle", paddle::SUBSCRIPTION)
        .await
        .unwrap();
    org
}

/// How many events of `action` the organization's audit chain holds.
async fn recorded(harness: &Harness, org: Id, action: &str) -> usize {
    pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap()
        .iter()
        .filter(|event| event.action == action)
        .count()
}

/// The text of the byte dump ureq-proto logs at trace level: rows of eight
/// groups of hex digits, a space, and the 16 bytes as ASCII.
fn dumped(stderr: &str) -> String {
    stderr
        .lines()
        .filter(|line| line.is_ascii() && line.len() == 57)
        .map(|line| &line[41..])
        .collect()
}

#[test]
fn a_byte_dump_is_read_back() {
    let rows = "7067 615f 706c 6163 6568 6f6c 6465 7222  pga_placeholder\"\n\
                7d-- ---- ---- ---- ---- ---- ---- ----  }...............\n";
    assert_eq!(dumped(rows), "pga_placeholder\"}...............");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_admin_gets_the_links_into_the_billing_portal_on_standard_output_only() {
    let api = PaddleApi::start().await;
    let harness = paddle::start_with_portal(TEAM, &api).await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let org_id = subscribe(&harness, &org).await;

    let link = |action: &str| {
        format!(
            "https://customer-portal.paddle.com/cpl_01j7zbyqs3vah3c4fd2xb5bwg7?action={action}&token={PORTAL_TOKEN}"
        )
    };
    let deep = |action: &str| {
        link(&format!(
            "{action}&subscription_id={}",
            paddle::SUBSCRIPTION
        ))
    };
    let shown = alice.ok(&["org", "billing"]);
    assert_eq!(
        shown.stdout.lines().collect::<Vec<_>>(),
        [
            format!("Billing portal: {}", link("overview")),
            format!("Subscription: {}", deep("view_subscription")),
            format!(
                "Change the payment method: {}",
                deep("update_subscription_payment_method")
            ),
            format!("Cancel the subscription: {}", deep("cancel_subscription")),
        ]
    );
    assert!(
        shown.stderr.contains("without a password and expire soon"),
        "{}",
        shown.stderr
    );
    assert!(
        !shown.stderr.contains("customer-portal"),
        "{}",
        shown.stderr
    );
    assert_eq!(recorded(&harness, org_id, "billing.portal").await, 1);

    let german = german(&alice, &["org", "billing"]);
    assert!(german.success, "{}", german.all());
    assert!(
        german
            .stdout
            .contains(&format!("Kundenportal: {}", link("overview")))
            && german.stdout.contains("Zahlungsmethode ändern: https://")
            && german.stderr.contains("laufen bald ab"),
        "{}",
        german.all()
    );

    // The most verbose log names the request and holds neither the links
    // nor the bytes they arrived in.
    let verbose = alice.ok(&["org", "billing", "-vv"]);
    assert!(
        verbose
            .stderr
            .lines()
            .any(|line| line.starts_with("POST ") && line.contains("/billing/portal")),
        "{}",
        verbose.stderr
    );
    assert!(verbose.stdout.contains(PORTAL_TOKEN));
    assert!(
        !verbose.stderr.contains(PORTAL_TOKEN) && !dumped(&verbose.stderr).contains(PORTAL_TOKEN),
        "{}",
        verbose.stderr
    );

    let bob = member(&harness, &alice, &org, &fingerprint).await;
    let asked = api.received().len();
    let refused = bob.run(&["org", "billing"]);
    assert!(
        !refused.success && refused.stdout.is_empty(),
        "{}",
        refused.all()
    );
    assert!(
        refused.stderr.contains("you lack the permission for this"),
        "{}",
        refused.stderr
    );
    assert_eq!(api.received().len(), asked);
}

/// Runs `org billing` in English and German, which must both fail with
/// nothing on standard output and their own message.
fn billing_fails(alice: &Installation, english: &str, german_text: &str) {
    for (run, expected) in [
        (alice.run(&["org", "billing"]), english),
        (german(alice, &["org", "billing"]), german_text),
    ] {
        assert!(!run.success && run.stdout.is_empty(), "{}", run.all());
        assert!(run.stderr.contains(expected), "{}", run.stderr);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn org_billing_tells_a_missing_subscription_from_a_failing_provider() {
    let api = PaddleApi::start().await;
    let harness = paddle::start_with_portal(TEAM, &api).await;
    let (alice, org, _) = founder(&harness).await;
    billing_fails(
        &alice,
        "No subscription pays for this organization.",
        "Für diese Organisation zahlt kein Abonnement.",
    );
    assert!(api.received().is_empty());

    subscribe(&harness, &org).await;
    api.status.store(500, std::sync::atomic::Ordering::SeqCst);
    billing_fails(
        &alice,
        "The billing portal could not be opened. Try again later.",
        "Das Kundenportal konnte nicht geöffnet werden.",
    );
    assert_eq!(api.received().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn org_billing_asks_a_server_without_a_portal_for_none() {
    let harness = paddle::start_with_billing(TEAM, "").await;
    let (alice, org, _) = founder(&harness).await;
    let org = subscribe(&harness, &org).await;
    let refusals = recorded(&harness, org, "request.refused").await;
    billing_fails(
        &alice,
        &format!("The server at {} opens no billing portal.", harness.url),
        &format!("Der Server unter {} öffnet kein Kundenportal", harness.url),
    );
    assert_eq!(recorded(&harness, org, "request.refused").await, refusals);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disabled_organization_still_reaches_the_billing_portal() {
    let api = PaddleApi::start().await;
    let harness = paddle::start_with_portal(TEAM, &api).await;
    let (alice, org, _) = founder(&harness).await;
    let org = subscribe(&harness, &org).await;
    pasejo_server::plans::set_plan(&harness.state, org, None, Some(Status::Lapsed))
        .await
        .unwrap();
    // Moving the lapse back leaves the clock, and so the session, alone.
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    let lapsed_at = record.lapsed_at.map(|at| at - 8 * 86_400_000);
    harness
        .state
        .db
        .put_plan(
            org,
            &PlanRecord {
                lapsed_at,
                ..record
            },
        )
        .await
        .unwrap();
    let members = alice.fails(&["org", "members"]);
    assert!(
        members.contains("The organization is disabled")
            && members.contains("'pasejo org billing'")
            && members.contains("is disabled until its subscription is paid again"),
        "{members}"
    );
    let shown = alice.ok(&["org", "billing"]).stdout;
    assert_eq!(shown.lines().count(), 4, "{shown}");
}

/// The arguments that create a paper device in `key`.
fn create_paper(key: &str) -> [&str; 5] {
    ["org", "paper-device", "create", "--output", key]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_that_excludes_paper_devices_stops_their_creation_before_the_file() {
    let harness = Harness::start().await;
    let (alice, ..) = founder(&harness).await;
    let key = alice.path().join("paper.toml");
    let key_arg = key.to_str().unwrap();
    let devices = alice.ok(&["org", "devices"]).stdout.lines().count();
    for (policy, set) in [
        ("key_protection", &["key_protection=verified"][..]),
        (
            "attestation_required",
            &["--server", "attestation_required=\"hardware\""],
        ),
    ] {
        alice.ok(&[&["org", "policy", "set"], set].concat());
        let refused = alice.fails(&create_paper(key_arg));
        assert!(
            refused.contains(&format!("policy {policy} forbids")),
            "{refused}"
        );
        assert!(!key.exists());
        assert_eq!(
            alice.ok(&["org", "devices"]).stdout.lines().count(),
            devices
        );
        alice.ok(&["org", "policy", "unset", policy]);
    }
    alice.ok(&create_paper(key_arg));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paper_key_outlives_a_lost_answer() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::response::IntoResponse as _;

    // A front that carries out appends and loses the server's answer.
    let losing = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&losing);
    let harness = Harness::start_with(Options {
        wrap: Some(Arc::new(move |router: axum::Router| {
            let flag = Arc::clone(&flag);
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let lost = flag.load(Ordering::SeqCst)
                        && request.method() == axum::http::Method::POST
                        && request.uri().path().ends_with("/log");
                    async move {
                        let answer = next.run(request).await;
                        if lost {
                            StatusCode::BAD_GATEWAY.into_response()
                        } else {
                            answer
                        }
                    }
                },
            ))
        })),
        ..Options::default()
    })
    .await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let english = alice.path().join("english.toml");
    let other = alice.path().join("german.toml");
    let (english, other) = (english.to_str().unwrap(), other.to_str().unwrap());
    losing.store(true, Ordering::SeqCst);
    let failed = alice.fails(&create_paper(english));
    let run = german(&alice, &create_paper(other));
    losing.store(false, Ordering::SeqCst);
    assert!(
        failed.contains("It is not known whether the paper device")
            && failed.contains(&format!("{english} was kept")),
        "{failed}"
    );
    assert!(!run.success);
    assert!(
        run.stderr
            .contains("Es ist nicht bekannt, ob das Papiergerät")
            && run.stderr.contains(&format!("{other} wurde behalten")),
        "{}",
        run.stderr
    );

    let phone = Installation::new(&harness);
    phone.login(&harness, "alice").await;
    let (device, device_fingerprint) = phone.join(&org, &fingerprint);
    alice.ok(&[
        "org",
        "paper-device",
        "approve",
        "--key",
        english,
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    phone.ok(&["org", "members"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_excluded_paper_device_names_the_recovery_identity_as_the_last_way() {
    use pasejo_protocol::policy::Protection;

    let harness = Harness::start().await;
    let (alice, org, _) = founder(&harness).await;
    let key = alice.path().join("paper.toml");
    let key_arg = key.to_str().unwrap();
    alice.ok(&create_paper(key_arg));
    let org: Id = org.parse().unwrap();
    // Bob and Carol hold the store's keys on devices the coming policy
    // admits.
    let mut members = Vec::new();
    for (name, role) in [("bob", "admin"), ("carol", "reader")] {
        let mut reader = harness.member(name).await;
        reader.record.protection = Some(Protection::Hardware);
        reader.enroll(org).await.ok::<Value>();
        let (address, device) = (format!("{name}@example.com"), reader.record.id.to_string());
        alice.ok(&["org", "role", &address, "member"]);
        alice.ok(&[
            "org",
            "approve",
            &device,
            "--fingerprint",
            &reader.record.fingerprint(),
        ]);
        alice.ok(&["store", "grant", &address, role]);
        members.push(reader);
    }
    alice.ok(&["org", "policy", "set", "key_protection=verified"]);
    let rotated = alice
        .ok(&["store", "grant", "carol@example.com", "none"])
        .all();
    // The policy excludes Alice's device as well, so Bob's rotates.
    assert!(
        rotated.contains("failed: rotate the keys of store")
            && rotated.contains("This device could not open the keys it would create"),
        "{rotated}"
    );
    let store = alice.store_id("team");
    let id: Id = store.parse().unwrap();
    let bob = &members[0];
    let held: pasejo_protocol::api::Keys = bob
        .client
        .get(&format!("/v1/orgs/{org}/stores/{id}/keys"))
        .await
        .ok();
    let wrapped = &held.wrappings[0].ciphertext.0;
    let current = pasejo_protocol::wrapping::unwrap_age(id, 0, wrapped, &bob.identities()).unwrap();
    let next = pasejo_protocol::crypto::EpochKeys::generate();
    bob.start_epoch(
        org,
        id,
        1,
        &next,
        Some(&current),
        &[common::stores::Target::Age(bob)],
    )
    .await
    .ok::<Value>();

    for language in ["en", "de"] {
        let mut phone = harness.member("alice").await;
        phone.record.protection = Some(Protection::Hardware);
        phone.enroll(org).await.ok::<Value>();
        let device = phone.record.id.to_string();
        let code = phone.record.approval_code();
        let args = [
            "org",
            "paper-device",
            "approve",
            "--key",
            key_arg,
            &device,
            "--fingerprint",
            &code,
        ];
        let (run, expected) = if language == "de" {
            (
                german(&alice, &args),
                format!("hält keine aktuellen Schlüssel des Speichers {store}"),
            )
        } else {
            (
                alice.run(&args),
                format!("holds no current keys of store {store}"),
            )
        };
        assert!(run.success, "{}", run.all());
        assert!(
            run.stderr.contains(&expected) && run.stderr.contains("'pasejo org recover'"),
            "{}",
            run.stderr
        );
    }
}

/// The stores of `org` the server's log holds as live.
async fn live_stores(harness: &Harness, org: &str) -> Vec<Id> {
    let entries = harness
        .state
        .db
        .log_after(org.parse().unwrap(), None)
        .await
        .unwrap();
    let log = OrgLog::replay(entries).unwrap();
    log.state()
        .stores
        .iter()
        .filter(|(_, store)| !store.deleted)
        .map(|(id, _)| *id)
        .collect()
}

/// The words of the command that ends the line of `text` containing
/// `marker`, without the leading `pasejo`.
fn next_command(text: &str, marker: &str) -> Vec<String> {
    let line = text
        .lines()
        .find(|line| line.contains(marker))
        .unwrap_or_else(|| panic!("no line with {marker:?}:\n{text}"));
    let start = line.rfind(": pasejo ").unwrap() + ": pasejo ".len();
    line[start..].split(' ').map(str::to_owned).collect()
}

/// `command` with its upper-case placeholders filled in.
fn fill<'a>(command: &'a [String], values: &[(&str, &'a str)]) -> Vec<&'a str> {
    command
        .iter()
        .map(|word| {
            values
                .iter()
                .find(|(placeholder, _)| placeholder == word)
                .map_or(word.as_str(), |(_, value)| *value)
        })
        .collect()
}

fn words(command: &[String]) -> Vec<&str> {
    fill(command, &[])
}

/// What a front does to a request instead of passing it through.
enum Fault {
    /// The server never sees the request.
    Refuse,
    /// The server carries the request out, and its answer is lost.
    LoseAnswer,
    /// The front gives up, and the server carries the request out once
    /// notified.
    Late(Arc<tokio::sync::Notify>),
}

/// A front that answers a request with a gateway error when `fault` names
/// one for its method and path.
fn faulty(fault: impl Fn(&str, &str) -> Option<Fault> + Send + Sync + 'static) -> Options {
    use axum::response::IntoResponse as _;

    let fault = Arc::new(fault);
    Options {
        wrap: Some(Arc::new(move |router: axum::Router| {
            let fault = Arc::clone(&fault);
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let fault = fault(request.method().as_str(), request.uri().path());
                    async move {
                        if matches!(fault, Some(Fault::Refuse)) {
                            return StatusCode::BAD_GATEWAY.into_response();
                        }
                        if let Some(Fault::Late(release)) = fault {
                            let (parts, body) = request.into_parts();
                            let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                            let request = axum::extract::Request::from_parts(parts, body.into());
                            tokio::spawn(async move {
                                release.notified().await;
                                next.run(request).await;
                            });
                            return StatusCode::GATEWAY_TIMEOUT.into_response();
                        }
                        let answer = next.run(request).await;
                        if fault.is_some() {
                            return StatusCode::BAD_GATEWAY.into_response();
                        }
                        answer
                    }
                },
            ))
        })),
        ..Options::default()
    }
}

/// Whether a request starts an epoch of a store.
fn starts_epoch(method: &str, path: &str) -> bool {
    method == "POST" && path.ends_with("/epochs")
}

/// Whether a request appends to an organization's log.
fn appends(method: &str, path: &str) -> bool {
    method == "POST" && path.ends_with("/log")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_sign_in_names_commands_that_found_or_join_an_organization() {
    let harness = Harness::start().await;
    let other = Harness::start().await;
    let alice = Installation::new(&harness);
    let first = alice.login(&harness, "alice").await;
    // A second registered server leaves only the URL to tell them apart.
    let elsewhere = Installation {
        dir: alice.dir,
        url: other.url.clone(),
        recipient: alice.recipient,
    };
    elsewhere.login(&other, "alice").await;
    let alice = Installation {
        url: harness.url.clone(),
        ..elsewhere
    };

    let create = next_command(&first, "To create your own with its first store");
    alice.ok(&fill(&create, &[("NAME", "acme"), ("LABEL", "team")]));
    alice.ok(&["secret", "list", "--store", "team"]);
    let again = alice.login(&harness, "alice").await;
    assert!(again.contains("Signed in to"), "{again}");
    assert!(!again.contains("pasejo org"), "{again}");

    let status = alice.ok(&["server", "status"]).all();
    let line = status
        .lines()
        .find(|line| line.contains("organization acme"))
        .unwrap();
    let org = between(line, "acme (", ")").unwrap();
    let fingerprint = line.rsplit("fingerprint ").next().unwrap().trim();
    let bob = Installation::new(&harness);
    let invited = bob.login(&harness, "bob").await;
    assert!(invited.contains("--invitation TOKEN"), "{invited}");
    let join = next_command(&invited, "somebody invited you");
    let mut join = fill(&join, &[("ORG", &org)]);
    join.extend(["--fingerprint", fingerprint]);
    let joined = bob.ok(&join).all();
    assert!(joined.contains("waits for approval"), "{joined}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_reads_neither_next_steps_nor_the_paper_device_reminder() {
    let harness = Harness::start().await;
    let machine = Installation::new(&harness);
    let token = machine.path().join("token");
    std::fs::write(
        &token,
        harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600),
    )
    .unwrap();
    let signed_in = machine
        .ok(&[
            "server",
            "login",
            &harness.url,
            "--allow-classic",
            "--workload-token",
            token.to_str().unwrap(),
        ])
        .all();
    assert!(signed_in.contains("Signed in to"), "{signed_in}");
    assert!(!signed_in.contains("pasejo org"), "{signed_in}");
    let founded = machine
        .ok(&["org", "create", "machines", "--pq-wrappings", "false"])
        .all();
    assert!(founded.contains("Created organization"), "{founded}");
    assert!(!founded.contains("paper-device"), "{founded}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hosted_service_names_the_console_until_founding_is_granted() {
    let front = Arc::new(common::hosted::Front::default());
    let harness = Harness::start_with(Options {
        wrap: Some(front.wrap()),
        ..Options::default()
    })
    .await;
    let alice = Installation::post_quantum(&harness);
    let console = format!("in the console: {}/console/", harness.url);
    let ask = async || {
        let reply = harness
            .raw(
                reqwest::Method::POST,
                "/v1/founding/request",
                Some(json!({})),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    };

    let undecided = alice.login(&harness, "alice").await;
    assert!(
        undecided.contains(&format!("Request early access {console}")),
        "{undecided}"
    );
    assert!(!undecided.contains("--invitation"), "{undecided}");
    ask().await;
    let pending = alice.login(&harness, "alice").await;
    assert!(
        pending.contains("waits for the server's operator"),
        "{pending}"
    );
    front.decide(false);
    let declined = alice.login(&harness, "alice").await;
    assert!(
        declined.contains("was declined")
            && declined.contains(&format!("You can ask again {console}")),
        "{declined}"
    );
    ask().await;
    front.decide(true);
    let granted = alice.login(&harness, "alice").await;
    assert!(!granted.contains("--store"), "{granted}");
    let create = next_command(&granted, "To create your own");
    alice.ok(&fill(&create, &[("NAME", "acme")]));

    let bob = Installation::new(&harness);
    let classic = bob.login(&harness, "bob").await;
    assert!(!classic.contains("--pq-wrappings"), "{classic}");
    let keys = next_command(&classic, "this device's key is classic");
    let recipient = age::pq::Identity::generate().to_public().to_string();
    bob.ok(&fill(&keys, &[("RECIPIENT", &recipient)]));
    let create = next_command(&classic, "To create your own");
    bob.ok(&fill(&create, &[("NAME", "bravo")]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_is_founded_with_its_first_store() {
    let harness = Harness::start().await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    alice.create_org_with("other", &[]);
    let founded = alice
        .ok(&["org", "create", "acme", "--store", "team"])
        .all();
    let org = between(&founded, "with identifier ", " and fingerprint").unwrap();
    assert_eq!(
        live_stores(&harness, &org).await,
        [alice.store_id("team").parse::<Id>().unwrap()]
    );
    alice.add_secret("db", "hunter2\n");
    assert_eq!(alice.ok(&["secret", "show", "db"]).stdout, "hunter2\n\n");

    let paper = next_command(&founded, "the organization's only one");
    alice.ok(&fill(&paper, &[("FILE", "paper.toml")]));
    assert!(alice.path().join("paper.toml").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_taken_store_name_founds_nothing() {
    use pasejo_server_core::storage::Directory;

    let harness = Harness::start().await;
    let (alice, ..) = founder(&harness).await;
    let refused = alice.fails(&[
        "org",
        "create",
        "second",
        "--pq-wrappings",
        "false",
        "--store",
        "team",
    ]);
    assert!(
        refused.contains("A store named 'team' already exists."),
        "{refused}"
    );
    let orgs = harness.state.db.orgs().await.unwrap();
    assert_eq!(orgs.len(), 1, "{orgs:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_first_store_is_deleted_and_the_printed_command_creates_it() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let failures = Arc::new(AtomicU32::new(2));
    let left = Arc::clone(&failures);
    let harness = Harness::start_with(Options {
        extra: "[plans]\ndefault = \"solo\"\n[plans.catalog.solo]\nstores = 1\n".into(),
        ..faulty(move |method, path| {
            (starts_epoch(method, path)
                && left
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                        left.checked_sub(1)
                    })
                    .is_ok())
            .then_some(Fault::Refuse)
        })
    })
    .await;
    let alice = Installation::post_quantum(&harness);
    alice.login(&harness, "alice").await;
    let run = german(&alice, &["org", "create", "erste", "--store", "team"]);
    assert!(!run.success, "{}", run.all());
    assert!(
        run.stderr
            .contains("Die Organisation erste wurde erstellt und ist hier registriert")
            && run.stderr.contains("nichts davon ist übrig"),
        "{}",
        run.stderr
    );

    let failed = alice.fails(&["org", "create", "acme", "--store", "team"]);
    assert!(
        failed.contains("Do not run 'pasejo org create' again"),
        "{failed}"
    );
    let org = between(&failed, "with identifier ", " and fingerprint").unwrap();
    assert_eq!(live_stores(&harness, &org).await, [] as [Id; 0]);
    assert_eq!(failures.load(Ordering::SeqCst), 0);
    // The plan holds one store, so the deleted one no longer counts.
    let create = next_command(&failed, "nothing of it is left");
    alice.ok(&words(&create));
    alice.ok(&["secret", "list", "--store", "team"]);
    assert_eq!(live_stores(&harness, &org).await.len(), 1);

    let full = alice.fails(&["store", "create-remote", "more", "--org", &org]);
    assert!(
        full.contains("plan allows no more") && full.contains("nothing of it is left"),
        "{full}"
    );
    assert_eq!(live_stores(&harness, &org).await.len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_whose_creation_lost_its_answer_is_found_and_deleted() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let losing = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&losing);
    let harness = Harness::start_with(faulty(move |method, path| {
        (appends(method, path) && once.swap(false, Ordering::SeqCst)).then_some(Fault::LoseAnswer)
    }))
    .await;
    let alice = Installation::new(&harness);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org("acme");
    losing.store(true, Ordering::SeqCst);
    let failed = alice.fails(&["store", "create-remote", "team"]);
    assert!(failed.contains("nothing of it is left"), "{failed}");
    let entries = harness
        .state
        .db
        .log_after(org.parse().unwrap(), None)
        .await
        .unwrap();
    let log = OrgLog::replay(entries).unwrap();
    assert_eq!(log.state().stores.len(), 1, "the server took the store");
    assert_eq!(live_stores(&harness, &org).await, [] as [Id; 0]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_the_server_may_still_create_is_named() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let stalling = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&stalling);
    let release = Arc::new(tokio::sync::Notify::new());
    let late = Arc::clone(&release);
    let harness = Harness::start_with(faulty(move |method, path| {
        (appends(method, path) && once.swap(false, Ordering::SeqCst))
            .then(|| Fault::Late(Arc::clone(&late)))
    }))
    .await;
    let alice = Installation::new(&harness);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org("acme");
    stalling.store(true, Ordering::SeqCst);
    let failed = alice.fails(&["store", "create-remote", "team"]);
    assert_eq!(live_stores(&harness, &org).await, [] as [Id; 0]);
    let store = between(&failed, "may still hold what is left of it, ", ".").unwrap();

    release.notify_one();
    let mut live = Vec::new();
    for _ in 0..100 {
        live = live_stores(&harness, &org).await;
        if !live.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(live, [store.parse::<Id>().unwrap()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unfinished_store_that_cannot_be_deleted_is_named() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let broken = AtomicBool::new(false);
    let harness = Harness::start_with(faulty(move |method, path| {
        if starts_epoch(method, path) {
            broken.store(true, Ordering::SeqCst);
            return Some(Fault::Refuse);
        }
        (appends(method, path) && broken.load(Ordering::SeqCst)).then_some(Fault::Refuse)
    }))
    .await;
    let alice = Installation::new(&harness);
    alice.login(&harness, "alice").await;
    let (org, _) = alice.create_org("acme");
    let failed = alice.fails(&["store", "create-remote", "team"]);
    let live = live_stores(&harness, &org).await;
    assert_eq!(live.len(), 1);
    assert!(
        failed.contains(&format!("may still hold what is left of it, {}", live[0])),
        "{failed}"
    );
    let listed = alice.ok(&["org", "stores", "--org", &org]).stdout;
    assert!(listed.contains(&live[0].to_string()), "{listed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_an_unfinished_store_waits_for_a_second_admin_under_two_admin() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let failing = Arc::new(AtomicBool::new(false));
    let once = Arc::clone(&failing);
    let harness = Harness::start_with(faulty(move |method, path| {
        (starts_epoch(method, path) && once.swap(false, Ordering::SeqCst)).then_some(Fault::Refuse)
    }))
    .await;
    let (alice, org, fingerprint) = founder(&harness).await;
    let bob = member(&harness, &alice, &org, &fingerprint).await;
    alice.ok(&["org", "role", "bob@example.com", "admin"]);
    let proposed = alice.ok(&["org", "settings", "--two-admin", "true"]).all();
    bob.ok(&[
        "org",
        "cosign",
        &between(&proposed, "Proposal ", " waits").unwrap(),
    ]);

    failing.store(true, Ordering::SeqCst);
    let failed = alice.fails(&["store", "create-remote", "ops"]);
    let store = between(&failed, "What is left of it, ", ",").unwrap();
    let store: Id = store.parse().unwrap();
    assert!(live_stores(&harness, &org).await.contains(&store));
    assert!(
        failed.contains("any other change to the organization before that voids the proposal"),
        "{failed}"
    );
    let proposal = between(&failed, "and proposal ", " to delete it").unwrap();
    bob.ok(&["org", "cosign", &proposal]);
    assert!(!live_stores(&harness, &org).await.contains(&store));
    let create = next_command(&failed, "What is left of it");
    alice.ok(&words(&create));
}

const CI: &str = "spiffe://example.org/ci";

/// A server that reads the bundle of `example.org`, behind a front that
/// records every request.
struct Spiffe {
    harness: Harness,
    front: Faults,
    issuer: Issuer,
    _bundles: TempDir,
}

impl Spiffe {
    async fn start() -> Self {
        let bundles = tempfile::tempdir().unwrap();
        let issuer = Issuer::new("one");
        std::fs::write(
            bundles.path().join("example.org"),
            json!({"keys": [issuer.jwk("jwt-svid")]}).to_string(),
        )
        .unwrap();
        let front = Faults::default();
        let harness = Harness::start_with(Options {
            extra: bundle_config(bundles.path(), &["example.org"]),
            wrap: Some(front.wrap()),
            ..Options::default()
        })
        .await;
        Self {
            harness,
            front,
            issuer,
            _bundles: bundles,
        }
    }

    /// The statuses the server answered sign-ins with since the last call.
    fn sign_ins(&self) -> Vec<String> {
        self.front
            .take()
            .iter()
            .filter_map(|line| line.strip_prefix("POST /v1/auth/workload "))
            .map(str::to_owned)
            .collect()
    }

    /// Signs a new installation in to `org` with the tokens of `agent`, and
    /// returns it with its digest.
    fn machine(&self, agent: &Agent, org: &str) -> (Installation, String) {
        let machine = Installation::new(&self.harness);
        let login = machine.ok(&sign_in(&self.harness.url, org, &agent.command()));
        let digest = between(&login.stdout, "Digest of this device: ", "\n").unwrap();
        (machine, digest)
    }
}

fn sign_in<'a>(url: &'a str, org: &'a str, command: &'a str) -> [&'a str; 8] {
    [
        "server",
        "login",
        url,
        "--allow-classic",
        "--org",
        org,
        "--workload-token-command",
        command,
    ]
}

/// Trusts `example.org` in the admin's organization and binds the new
/// machine `ci` to its ID.
fn bind_ci(admin: &Installation, org: &str) {
    for args in [
        &["trust", "example.org", "--yes"][..],
        &["create", "ci"],
        &["bind", CI, "machine:ci"],
    ] {
        admin.ok(&[&["org", "workload"], args, &["--org", org]].concat());
    }
}

/// Lists the device with `digest` for `ci`, lets it join `org` and approves
/// it.
fn admit_ci(
    admin: &Installation,
    machine: &Installation,
    org: &str,
    fingerprint: &str,
    digest: &str,
) {
    admin.ok(&[
        "org",
        "workload",
        "bind",
        CI,
        "machine:ci",
        "--device",
        digest,
        "--org",
        org,
    ]);
    let (device, fingerprint) = machine.join(org, fingerprint);
    admin.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &fingerprint,
        "--org",
        org,
    ]);
}

/// Every file of an installation that holds one of `tokens`.
fn files_holding(machine: &Installation, tokens: &[String]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![machine.path().to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let content = std::fs::read(&path).unwrap();
            let text = String::from_utf8_lossy(&content);
            if tokens.iter().any(|token| text.contains(token)) {
                found.push(path);
            }
        }
    }
    found
}

/// The directory of the only device of an installation.
fn device_dir(installation: &Installation) -> PathBuf {
    let servers = installation.path().join("data/pasejo/servers");
    let mut devices: Vec<PathBuf> = std::fs::read_dir(servers)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(devices.len(), 1, "{devices:?}");
    devices.remove(0)
}

/// Sets when the session stored in `file` ends, as its own file says.
fn set_session_end(file: &Path, expires: u64) {
    let mut session: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    session["expires"] = expires.into();
    std::fs::write(file, session.to_string()).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_machine_signs_in_with_a_command_and_reads_a_secret() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    alice.add_secret("db", "s3cret");

    // The first entry about SPIFFE locks older releases out, so it takes a
    // confirmation, which nobody can give without a terminal.
    let unconfirmed = alice.fails(&["org", "workload", "trust", "example.org"]);
    assert!(unconfirmed.contains("2026.12.31"), "{unconfirmed}");
    let empty = alice.ok(&["org", "workload", "list"]).all();
    assert!(empty.contains("trusts no SPIFFE domain"), "{empty}");
    let untrusted = {
        alice.ok(&["org", "workload", "create", "ci"]);
        alice.fails(&["org", "workload", "bind", CI, "machine:ci"])
    };
    assert!(
        untrusted.contains("pasejo org workload trust example.org"),
        "{untrusted}"
    );

    bind_ci(&alice, &org);
    let again = alice.ok(&["org", "workload", "create", "ci"]).all();
    assert!(again.contains("machine:ci is a member already"), "{again}");
    let again = alice.ok(&["org", "workload", "trust", "example.org"]).all();
    assert!(again.contains("nothing was changed"), "{again}");
    let again = alice
        .ok(&["org", "workload", "bind", CI, "machine:ci"])
        .all();
    assert!(again.contains("nothing was changed"), "{again}");

    let agent = Agent::start(&spiffe.issuer, CI);
    let (machine, digest) = spiffe.machine(&agent, &org);
    admit_ci(&alice, &machine, &org, &fingerprint, &digest);
    let store = alice.store_id("team");
    alice.ok(&["store", "grant", "machine:ci", "reader"]);
    machine.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(machine.ok(&["secret", "show", "db"]).stdout, "s3cret\n");
    let tokens = agent.take();
    assert_eq!(tokens.len(), 1, "one session serves every command");
    assert_eq!(files_holding(&machine, &tokens), Vec::<PathBuf>::new());

    let listed = alice.ok(&["org", "workload", "list"]).stdout;
    for part in ["trusted domain example.org", "machine:ci (", CI, &digest] {
        assert!(listed.contains(part), "{part}: {listed}");
    }
    let members = alice.ok(&["org", "members"]).stdout;
    assert!(
        members
            .lines()
            .any(|line| line.starts_with("machine:ci  member") && line.ends_with(CI)),
        "{members}"
    );
    assert!(
        members
            .lines()
            .any(|line| line.starts_with("alice@") && !line.contains("spiffe")),
        "{members}"
    );
    let log = alice.ok(&["audit", "log"]).stdout;
    assert!(
        log.lines()
            .any(|line| line.contains("auth.session") && line.contains(CI)),
        "{log}"
    );
    let status = machine.ok(&["server", "status"]).stdout;
    for part in [&format!("{org}: signed in"), "#pasejo-key-", &digest] {
        assert!(status.contains(part), "{part}: {status}");
    }

    // A change of the list keeps the binding, and with it the session.
    let other = "ab".repeat(32);
    alice.ok(&[
        "org",
        "workload",
        "bind",
        CI,
        "machine:ci",
        "--device",
        &other,
    ]);
    let twice = alice.fails(&[
        "org",
        "workload",
        "bind",
        CI,
        "machine:ci",
        "--device",
        &other,
    ]);
    assert!(twice.contains("on the machine's list already"), "{twice}");
    machine.ok(&["secret", "show", "db"]);
    assert!(agent.take().is_empty());

    // A code names only a device the server knows. Distrust ends the
    // binding, and removing the member drops its record.
    let unknown = alice.fails(&[
        "org",
        "workload",
        "bind",
        CI,
        "machine:ci",
        "--device",
        "0000-0000-0000-0000",
    ]);
    assert!(unknown.contains("0000-0000-0000-0000"), "{unknown}");
    let distrusted = alice
        .ok(&["org", "workload", "distrust", "example.org"])
        .all();
    assert!(
        distrusted.contains(&format!("machine:ci loses its binding to {CI}")),
        "{distrusted}"
    );
    let unbound = alice.fails(&["org", "workload", "unbind", CI]);
    assert!(unbound.contains("binds no machine to"), "{unbound}");
    let listed = alice.ok(&["org", "workload", "list"]).stdout;
    assert!(listed.contains("not bound"), "{listed}");
    let removed = alice.ok(&["org", "role", "machine:ci", "none"]).all();
    assert!(removed.contains("also removes its record"), "{removed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_first_login_keeps_the_device_and_the_audience_of_its_token() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    bind_ci(&alice, &org);
    let url = &spiffe.harness.url;
    let machine = Installation::new(&spiffe.harness);
    let token = machine.path().join("token");
    let login = [
        "server",
        "login",
        url,
        "--allow-classic",
        "--org",
        &org,
        "--workload-token",
        token.to_str().unwrap(),
    ];
    let identity = |text: &str| {
        (
            between(text, "Audience of the token: ", "\n").unwrap(),
            between(text, "Digest of this device: ", "\n").unwrap(),
            between(text, "Fingerprint of this device: ", "\n").unwrap(),
        )
    };
    let failed = machine.fails(&login);
    assert!(failed.contains("cannot be read"), "{failed}");
    let first = identity(&failed);
    let config = || std::fs::read_to_string(machine.path().join("config.toml")).unwrap();
    assert!(!config().contains("checkpoint_key"), "{}", config());
    let dir = device_dir(&machine);

    // Nothing connects before the first sign-in succeeded.
    spiffe.front.take();
    let hint = format!("pasejo server login {url} --org {org}");
    for args in [
        &["org", "join", url, &org][..],
        &["server", "login", url, "--emergency"],
    ] {
        let refused = machine.fails(args);
        assert!(refused.contains(&hint), "{refused}");
    }
    assert_eq!(spiffe.front.take(), Vec::<String>::new());
    let status = machine.ok(&["server", "status"]).stdout;
    assert!(
        status.contains(&first.0) && status.contains(&first.1),
        "{status}"
    );
    assert!(
        status.contains(&format!("{org}: not signed in")),
        "{status}"
    );

    let exp = spiffe.harness.now() / 1000 + 300;
    std::fs::write(&token, spiffe.issuer.token(CI, &first.0, exp)).unwrap();
    let signed_in = machine.ok(&["server", "login", url]).all();
    assert_eq!(identity(&signed_in), first);
    assert_eq!(device_dir(&machine), dir);
    assert!(config().contains("checkpoint_key"), "{}", config());
    admit_ci(&alice, &machine, &org, &fingerprint, &first.1);
    machine.ok(&["org", "members"]);

    // A person's or a rule's failed first login leaves nothing behind.
    let other = Installation::new(&spiffe.harness);
    other.fails(&[
        "server",
        "login",
        url,
        "--allow-classic",
        "--workload-token",
        "/nonexistent/token",
    ]);
    let servers = other.path().join("data/pasejo/servers");
    assert!(!servers.exists() || std::fs::read_dir(servers).unwrap().next().is_none());
    let unregistered = other.ok(&["server", "status"]).all();
    assert!(
        unregistered.contains("No server is registered"),
        "{unregistered}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_for_another_key_origin_or_workload_is_refused_without_being_shown() {
    let spiffe = Spiffe::start().await;
    let (alice, org, _) = founder(&spiffe.harness).await;
    bind_ci(&alice, &org);
    let agent = Agent::start(&spiffe.issuer, CI);
    let url = &spiffe.harness.url;
    let machine = Installation::new(&spiffe.harness);
    let command = agent.command();
    let login = sign_in(url, &org, &command);

    let other_key = format!("{url}#pasejo-key-{}", "0".repeat(64));
    agent.change(|issue| issue.audience = Some(other_key));
    let refused = machine.fails(&login);
    let audience = between(&refused, "Audience of the token: ", "\n").unwrap();
    assert!(
        refused.contains(&format!("must carry the audience {audience}")),
        "{refused}"
    );
    let other_origin = audience.replace("127.0.0.1", "127.0.0.2");
    agent.change(|issue| issue.audience = Some(other_origin));
    let refused_origin = machine.fails(&login);
    assert!(
        refused_origin.contains("must carry the audience"),
        "{refused_origin}"
    );
    agent.change(|issue| {
        issue.audience = None;
        issue.subject = "spiffe://example.org/other".into();
    });
    let unbound = machine.fails(&login);
    assert!(
        unbound.contains("binds no machine to this workload"),
        "{unbound}"
    );
    let tokens = agent.take();
    assert_eq!(tokens.len(), 3);
    for output in [&refused, &refused_origin, &unbound] {
        assert!(
            !tokens.iter().any(|token| output.contains(token)),
            "{output}"
        );
    }
    assert_eq!(files_holding(&machine, &tokens), Vec::<PathBuf>::new());

    // Under another address, the machine names the server's public origin.
    agent.change(|issue| issue.subject = CI.into());
    let address = url.replace("127.0.0.1", "localhost");
    let elsewhere = Installation::new(&spiffe.harness);
    let login = sign_in(&address, &org, &command);
    elsewhere.fails(&login);
    let signed_in = elsewhere
        .ok(&["server", "login", &address, "--public-origin", url])
        .stdout;
    assert!(
        signed_in.contains(&format!("Audience of the token: {url}#")),
        "{signed_in}"
    );
    let needless = alice.fails(&["server", "login", url, "--public-origin", url]);
    assert!(needless.contains("Pass --org as well"), "{needless}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_holds_one_session_per_organization() {
    let spiffe = Spiffe::start().await;
    let (alice, first, first_fingerprint) = founder(&spiffe.harness).await;
    let (second, second_fingerprint) = alice.create_org("second");
    for org in [&first, &second] {
        bind_ci(&alice, org);
    }
    let agent = Agent::start(&spiffe.issuer, CI);
    let (machine, digest) = spiffe.machine(&agent, &first);
    admit_ci(&alice, &machine, &first, &first_fingerprint, &digest);
    let url = &spiffe.harness.url;
    let unlisted = machine.fails(&["org", "join", url, &second]);
    assert!(
        unlisted.contains(&format!("pasejo server login {url} --org {second}")),
        "{unlisted}"
    );
    machine.ok(&["server", "login", url, "--org", &second]);
    admit_ci(&alice, &machine, &second, &second_fingerprint, &digest);
    let unnamed = machine.fails(&["server", "login", url]);
    assert!(unnamed.contains("Name one with --org"), "{unnamed}");

    // What belongs to the account is refused before anything is sent.
    spiffe.front.take();
    for args in [
        &["org", "create", "third", "--pq-wrappings", "false"][..],
        &["audit", "account"],
        &[
            "org",
            "join",
            url,
            &second,
            "--invitation",
            "pasejo-invite-x",
        ],
    ] {
        let refused = machine.fails(args);
        assert!(
            refused.contains("does not reach the account")
                || refused.contains("Leave out --invitation"),
            "{refused}"
        );
    }
    assert_eq!(spiffe.front.take(), Vec::<String>::new());

    alice.ok(&["org", "workload", "unbind", CI, "--org", &first]);
    agent.take();
    spiffe.front.take();
    let ended = machine.fails(&["org", "members", "--org", &first]);
    assert!(
        ended.contains("binds no machine to this workload"),
        "{ended}"
    );
    assert_eq!(spiffe.sign_ins(), ["403"]);
    machine.ok(&["org", "members", "--org", &second]);
    assert_eq!(spiffe.sign_ins(), Vec::<String>::new());
    let log = alice.ok(&["audit", "log", "--org", &first]).stdout;
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("auth.workload"))
            .count(),
        1,
        "{log}"
    );

    let sessions = device_dir(&machine).join("sessions");
    assert_eq!(std::fs::read_dir(&sessions).unwrap().count(), 2);
    spiffe.front.take();
    machine.ok(&["server", "logout"]);
    assert_eq!(std::fs::read_dir(&sessions).unwrap().count(), 0);
    let logouts = spiffe.front.take();
    assert_eq!(logouts.len(), 2, "{logouts:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_session_that_ends_is_renewed_within_the_command() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    bind_ci(&alice, &org);
    let agent = Agent::start(&spiffe.issuer, CI);
    let (machine, digest) = spiffe.machine(&agent, &org);
    admit_ci(&alice, &machine, &org, &fingerprint, &digest);
    let store = alice.store_id("team");
    alice.ok(&["store", "grant", "machine:ci", "writer"]);
    machine.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);

    // Binding again does not revive the session of the binding before.
    alice.ok(&["org", "workload", "unbind", CI]);
    alice.ok(&["org", "workload", "bind", CI, "machine:ci"]);
    spiffe.front.take();
    machine.ok(&["org", "members"]);
    assert_eq!(spiffe.sign_ins(), ["200"]);
    machine.ok(&["org", "members"]);
    assert_eq!(
        spiffe.sign_ins(),
        Vec::<String>::new(),
        "the renewed one is kept"
    );

    // A session refused in the middle of a command, on a read and on the
    // write itself.
    for (method, suffix) in [("GET", "/index"), ("POST", "/commits")] {
        spiffe.front.add(
            method,
            suffix,
            faults::Fault::Coded(ErrorCode::Unauthorized),
        );
        machine.add_secret(&format!("from-{method}"), "value");
        assert_eq!(spiffe.sign_ins(), ["200"], "{method} {suffix}");
    }
    let names = alice.ok(&["secret", "list"]).stdout;
    assert!(
        names.contains("from-GET") && names.contains("from-POST"),
        "{names}"
    );

    // A stored session about to end is replaced before the first request.
    let file = device_dir(&machine)
        .join("sessions")
        .join(format!("{org}.json"));
    set_session_end(&file, spiffe.harness.now() + 20_000);
    machine.ok(&["org", "members"]);
    assert_eq!(spiffe.sign_ins(), ["200"]);

    // A token shorter than that margin still serves the command it was
    // fetched for.
    agent.change(|issue| issue.lifetime = 15);
    agent.take();
    for _ in 0..2 {
        set_session_end(&file, spiffe.harness.now() + 1_000);
        machine.ok(&["secret", "show", "from-GET"]);
        assert_eq!(agent.take().len(), 1);
        assert_eq!(spiffe.sign_ins(), ["200"]);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ruled_machine_renews_within_a_command_and_a_person_does_not() {
    let spiffe = Spiffe::start().await;
    let refuse = || {
        spiffe
            .front
            .add("GET", "/log", faults::Fault::Coded(ErrorCode::Unauthorized));
        spiffe.front.take_passed();
    };
    let machine = machine_installation(&spiffe.harness);
    machine.create_org("machines");
    refuse();
    machine.ok(&["org", "members"]);
    assert_eq!(spiffe.sign_ins(), ["200"]);

    let (alice, _, _) = founder(&spiffe.harness).await;
    refuse();
    let refused = alice.fails(&["org", "members"]);
    assert!(refused.contains("no longer accepts"), "{refused}");
    assert_eq!(spiffe.front.take().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ruled_machine_moves_to_a_binding_and_keeps_its_grants() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    alice.add_secret("db", "s3cret");
    let machine = machine_installation(&spiffe.harness);
    let (device, device_fingerprint) = machine.join(&org, &fingerprint);
    alice.ok(&["org", "role", "machine:ci", "member"]);
    alice.ok(&[
        "org",
        "approve",
        &device,
        "--fingerprint",
        &device_fingerprint,
    ]);
    let store = alice.store_id("team");
    alice.ok(&["store", "grant", "machine:ci", "reader"]);
    machine.ok(&["store", "add-remote", &store, "--name", "team", "--default"]);
    assert_eq!(machine.ok(&["secret", "show", "db"]).stdout, "s3cret\n");

    alice.ok(&["org", "workload", "trust", "example.org", "--yes"]);
    alice.ok(&[
        "org",
        "workload",
        "bind",
        CI,
        "machine:ci",
        "--device",
        &device_fingerprint,
    ]);
    let agent = Agent::start(&spiffe.issuer, CI);
    let old = device_dir(&machine).join("session.json");
    assert!(old.exists());
    spiffe.front.take();
    let url = &spiffe.harness.url;
    machine.ok(&sign_in(url, &org, &agent.command()));
    assert!(!old.exists());
    let passed = spiffe.front.take();
    assert!(
        passed.iter().any(|line| line.contains("/auth/logout 2")),
        "{passed:?}"
    );
    assert_eq!(machine.ok(&["secret", "show", "db"]).stdout, "s3cret\n");

    // An emergency session stands beside the one of the organization.
    let until = spiffe.harness.now() + 600_000;
    sqlx::query(
        &spiffe
            .harness
            .state
            .db
            .sql("INSERT INTO settings (name, value) VALUES ($1, $2)"),
    )
    .bind("emergency_until")
    .bind(until.to_string())
    .execute(spiffe.harness.state.db.pool())
    .await
    .unwrap();
    machine.ok(&["server", "login", url, "--emergency"]);
    assert!(old.exists());
    let confined = device_dir(&machine)
        .join("sessions")
        .join(format!("{org}.json"));
    std::fs::remove_file(&confined).unwrap();
    agent.take();
    machine.ok(&["secret", "show", "db"]);
    assert!(agent.take().is_empty(), "the emergency session serves it");
    machine.ok(&["server", "login", url]);
    assert!(confined.exists() && old.exists());
    machine.ok(&["server", "logout"]);
    assert!(!confined.exists() && !old.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machines_of_one_name_are_told_apart() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    alice.ok(&["org", "workload", "trust", "example.org", "--yes"]);
    let created = alice.ok(&["org", "workload", "create", "ci"]).all();
    let id = between(&created, "has the identifier ", ".").unwrap();
    // The machine of a rule of the server's configuration has the name too.
    let ruled = machine_installation(&spiffe.harness);
    ruled.join(&org, &fingerprint);
    for args in [
        &["org", "workload", "bind", CI, "machine:ci"][..],
        &["org", "role", "machine:ci", "member"],
        &["store", "grant", "machine:ci", "reader"],
    ] {
        let ambiguous = alice.fails(args);
        assert!(
            ambiguous.contains("Several users go by 'machine:ci'") && ambiguous.contains(&id),
            "{ambiguous}"
        );
    }
    alice.ok(&["org", "workload", "bind", CI, &id]);
    alice.ok(&["store", "grant", &id, "reader"]);
    let listed = alice.ok(&["org", "workload", "list"]).stdout;
    assert!(listed.contains(&format!("({id})  {CI}")), "{listed}");
    let unknown = alice.fails(&["org", "workload", "bind", CI, "machine:other"]);
    assert!(unknown.contains("no machine 'machine:other'"), "{unknown}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_repeated_binding_names_the_proposal_that_waits() {
    let spiffe = Spiffe::start().await;
    let (alice, org, fingerprint) = founder(&spiffe.harness).await;
    let bob = member(&spiffe.harness, &alice, &org, &fingerprint).await;
    alice.ok(&["org", "role", "bob@example.com", "admin"]);
    alice.ok(&["org", "workload", "trust", "example.org", "--yes"]);
    let proposed = alice.ok(&["org", "settings", "--two-admin", "true"]).all();
    let proposal = |text: &str| between(text, "Proposal ", " waits").unwrap();
    bob.ok(&["org", "cosign", &proposal(&proposed)]);

    let created = alice.ok(&["org", "workload", "create", "ci"]).all();
    assert!(created.contains("Recorded member.role"), "{created}");
    let bind = ["org", "workload", "bind", CI, "machine:ci"];
    let first = alice.ok(&bind).all();
    assert!(first.contains("needs a second admin"), "{first}");
    let repeated = alice.ok(&bind).all();
    assert!(repeated.contains("is proposed already"), "{repeated}");
    assert_eq!(proposal(&first), proposal(&repeated));
    let open = bob.ok(&["org", "proposals"]).stdout;
    assert_eq!(open.lines().count(), 1, "{open}");
    bob.ok(&["org", "cosign", &proposal(&first)]);
    let listed = alice.ok(&["org", "workload", "list"]).stdout;
    assert!(listed.contains(CI), "{listed}");
}
