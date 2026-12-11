// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `secret resolve` and `exec` started by another program, with every
//! standard stream a pipe: plugin and passphrase requests go to pinentry,
//! never to a terminal. The fake `age-plugin-pasejotest` and the fake
//! pinentry of `common::plugin` stand in for a hardware key and its dialog.

#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::cargo::cargo_bin;
use assert_fs::TempDir;

mod common;
use common::plugin::{
    FAKE_PLUGIN, PIN_BASE64, PLUGIN_IDENTITY, fake_pinentry, reencrypt_for_plugin, write_executable,
};
use common::{TEST_PRIVATE_KEY, TEST_PUBLIC_KEY, pasejo};

/// Long enough for a debug build on a loaded CI runner, short enough that a
/// command stuck on a prompt fails the test instead of hanging the suite.
const TIMEOUT: Duration = Duration::from_secs(20);

/// The passphrase the fake pinentry answers every `GETPIN` with.
const PINENTRY_ANSWER: &str = "123456";

const REQUEST: &str = r#"{"password":{"secret":"alice"}}"#;
const RESOLVED: &str = "{\"password\":\"hunter2\"}\n";

/// A temp directory holding the config, one store named `key`, its identity
/// file, and a `bin` directory with the fake plugin. Commands run with `bin`
/// as their whole `PATH`, so no real pinentry is found unless a test names
/// one.
struct World {
    temp: TempDir,
    config: PathBuf,
}

/// What a finished command wrote, and whether it succeeded.
struct Outcome {
    success: bool,
    stdout: String,
    stderr: String,
}

impl World {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let config = temp.path().join("config.toml");
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_executable(&bin.join("age-plugin-pasejotest"), FAKE_PLUGIN);
        let world = Self { temp, config };
        world.add_store();
        world
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    fn identity(&self) -> PathBuf {
        self.path("key.identity")
    }

    /// Registers store `key` holding the secret `alice`, encrypted to the
    /// test key, whose identity file is unencrypted.
    fn add_store(&self) {
        let store = self.path("key.store");
        std::fs::write(self.identity(), TEST_PRIVATE_KEY).unwrap();
        std::fs::set_permissions(self.identity(), std::fs::Permissions::from_mode(0o600)).unwrap();
        pasejo(&self.config)
            .args(["store", "add", "--name", "key", "--path"])
            .arg(&store)
            .assert()
            .success();
        pasejo(&self.config)
            .args(["identity", "add", "--store", "key", "--file"])
            .arg(self.identity())
            .assert()
            .success();
        pasejo(&self.config)
            .args(["recipient", "add", "--allow-classic", "--store", "key"])
            .args(["--public-key", TEST_PUBLIC_KEY])
            .assert()
            .success();
        pasejo(&self.config)
            .args(["secret", "add", "--store", "key", "alice"])
            .write_stdin("hunter2\n")
            .assert()
            .success();
    }

    /// Re-encrypts the store so that only the plugin identity unwraps it,
    /// and points the identity file at that identity.
    fn with_plugin_identity(self) -> Self {
        reencrypt_for_plugin(&self.path("key.store"));
        std::fs::write(self.identity(), format!("{PLUGIN_IDENTITY}\n")).unwrap();
        self
    }

    /// Replaces the identity file with the test key encrypted to the
    /// passphrase the fake pinentry answers with.
    fn with_passphrase_protected_identity(self) -> Self {
        let mut recipient = age::scrypt::Recipient::new(age::secrecy::SecretString::from(
            String::from(PINENTRY_ANSWER),
        ));
        recipient.set_work_factor(10);
        let armored = age::encrypt_and_armor(&recipient, TEST_PRIVATE_KEY.as_bytes()).unwrap();
        std::fs::write(self.identity(), armored).unwrap();
        self
    }

    fn pinentry(&self) -> PathBuf {
        fake_pinentry(&self.path("bin"), &self.pinentry_log())
    }

    fn pinentry_log(&self) -> PathBuf {
        self.path("pinentry.log")
    }

    fn pinentry_requests(&self) -> Vec<String> {
        std::fs::read_to_string(self.pinentry_log()).map_or_else(
            |_| Vec::new(),
            |log| log.lines().map(String::from).collect(),
        )
    }

    /// Runs pasejo with `args` in `language`, with stdin, stdout and stderr
    /// all pipes, writes `stdin` and closes it. A command still running after
    /// [`TIMEOUT`] is killed and fails the test.
    fn run(&self, language: &str, args: &[&str], env: &[(&str, &Path)], stdin: &str) -> Outcome {
        let mut command = Command::new(cargo_bin("pasejo"));
        command
            .args(args)
            .env_clear()
            .env("PATH", self.path("bin"))
            .env("HOME", self.temp.path())
            .env("PASEJO_CONFIG", &self.config)
            .env("PASEJO_DATA_DIR", self.temp.path())
            .env("LANG", language)
            .env("LC_ALL", language)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().unwrap();
        let mut child_stdin = child.stdin.take().unwrap();
        child_stdin.write_all(stdin.as_bytes()).unwrap();
        drop(child_stdin);
        let stdout = read_on_thread(child.stdout.take().unwrap());
        let stderr = read_on_thread(child.stderr.take().unwrap());

        let deadline = Instant::now() + TIMEOUT;
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                // A prompt loop repeats its prompt until killed, so only
                // the start of stderr goes into the message.
                let stderr: String = stderr.join().unwrap().chars().take(500).collect();
                panic!(
                    "pasejo {} did not finish within {TIMEOUT:?}; stderr starts with: {stderr}",
                    args.join(" "),
                );
            }
            thread::sleep(Duration::from_millis(20));
        };
        Outcome {
            success: status.success(),
            stdout: stdout.join().unwrap(),
            stderr: stderr.join().unwrap(),
        }
    }

    fn resolve(&self, env: &[(&str, &Path)]) -> Outcome {
        self.run("en", &["secret", "resolve"], env, REQUEST)
    }
}

fn read_on_thread(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut output = String::new();
        let _ = pipe.read_to_string(&mut output);
        output
    })
}

#[test]
fn resolve_without_a_terminal_answers_a_plugin_pin_through_pinentry() {
    let world = World::new().with_plugin_identity();
    let pinentry = world.pinentry();

    let outcome = world.resolve(&[
        ("PASEJO_TEST_PLUGIN_PIN", Path::new(PIN_BASE64)),
        ("PINENTRY_PROGRAM", &pinentry),
    ]);

    assert!(outcome.success, "stderr: {}", outcome.stderr);
    assert_eq!(outcome.stdout, RESOLVED);
    let requests = world.pinentry_requests();
    assert!(requests.iter().any(|line| line == "GETPIN"), "{requests:?}");
    assert!(
        requests.iter().any(|line| line == "SETDESC PIN"),
        "{requests:?}"
    );
}

#[test]
fn resolve_without_a_terminal_answers_a_plugin_confirmation_through_pinentry() {
    let world = World::new().with_plugin_identity();
    let pinentry = world.pinentry();

    let outcome = world.resolve(&[
        ("PASEJO_TEST_PLUGIN_CONFIRM", Path::new("1")),
        ("PINENTRY_PROGRAM", &pinentry),
    ]);

    assert!(outcome.success, "stderr: {}", outcome.stderr);
    assert_eq!(outcome.stdout, RESOLVED);
    let requests = world.pinentry_requests();
    assert!(
        requests.iter().any(|line| line == "CONFIRM"),
        "{requests:?}"
    );
    assert!(
        requests.iter().any(|line| line == "SETDESC Insert the key"),
        "{requests:?}"
    );
}

#[test]
fn resolve_without_a_terminal_refuses_a_plugin_pin_when_no_pinentry_is_available() {
    let world = World::new().with_plugin_identity();

    let outcome = world.resolve(&[("PASEJO_TEST_PLUGIN_PIN", Path::new(PIN_BASE64))]);

    assert!(!outcome.success);
    assert_eq!(outcome.stdout, "");
    assert!(
        outcome.stderr.contains("PIN rejected"),
        "stderr: {}",
        outcome.stderr
    );
}

#[test]
fn resolve_without_a_terminal_refuses_a_plugin_confirmation_when_no_pinentry_is_available() {
    let world = World::new().with_plugin_identity();

    let outcome = world.resolve(&[("PASEJO_TEST_PLUGIN_CONFIRM", Path::new("1"))]);

    assert!(!outcome.success);
    assert_eq!(outcome.stdout, "");
    assert!(
        outcome.stderr.contains("Key not found"),
        "stderr: {}",
        outcome.stderr
    );
}

#[test]
fn resolve_without_a_terminal_asks_for_the_passphrase_of_an_encrypted_identity_through_pinentry() {
    let world = World::new().with_passphrase_protected_identity();
    let pinentry = world.pinentry();

    let outcome = world.resolve(&[("PINENTRY_PROGRAM", &pinentry)]);

    assert!(outcome.success, "stderr: {}", outcome.stderr);
    assert_eq!(outcome.stdout, RESOLVED);
    let requests = world.pinentry_requests();
    assert_eq!(
        requests.iter().filter(|line| *line == "GETPIN").count(),
        1,
        "{requests:?}"
    );
    let identity = world.identity().display().to_string();
    assert!(
        requests
            .iter()
            .any(|line| line.starts_with("SETDESC ") && line.contains(&identity)),
        "the dialog does not name the identity file; {requests:?}"
    );
}

#[test]
fn resolve_without_a_terminal_refuses_an_encrypted_identity_when_no_pinentry_is_available() {
    let world = World::new().with_passphrase_protected_identity();

    let outcome = world.resolve(&[]);

    assert!(!outcome.success);
    assert_eq!(outcome.stdout, "");
    assert!(
        outcome.stderr.contains(
            "Every identity of this store is protected by a passphrase. Without a terminal on \
             stderr, pasejo asks for it through pinentry, and no pinentry was found."
        ),
        "stderr: {}",
        outcome.stderr
    );
}

#[test]
fn resolve_without_a_terminal_names_the_missing_pinentry_in_the_user_language() {
    let world = World::new().with_passphrase_protected_identity();

    let outcome = world.run("de", &["secret", "resolve"], &[], REQUEST);

    assert!(!outcome.success);
    assert!(
        outcome.stderr.contains(
            "Ohne Terminal an stderr fragt pasejo über pinentry danach, und es wurde kein \
             pinentry gefunden."
        ),
        "stderr: {}",
        outcome.stderr
    );
}

#[test]
fn exec_without_a_terminal_answers_a_plugin_pin_through_pinentry() {
    let world = World::new().with_plugin_identity();
    let pinentry = world.pinentry();

    let outcome = world.run(
        "en",
        &[
            "exec",
            "--no-redact",
            "--env",
            "PASSWORD=alice",
            "--",
            "/bin/sh",
            "-c",
            "printf %s \"$PASSWORD\"",
        ],
        &[
            ("PASEJO_TEST_PLUGIN_PIN", Path::new(PIN_BASE64)),
            ("PINENTRY_PROGRAM", &pinentry),
        ],
        "",
    );

    assert!(outcome.success, "stderr: {}", outcome.stderr);
    assert_eq!(outcome.stdout, "hunter2");
    let requests = world.pinentry_requests();
    assert!(requests.iter().any(|line| line == "GETPIN"), "{requests:?}");
}
