// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `systemd-credential serve` against a real service manager: a transient
//! unit started with `systemd-run --user` loads a credential from a socket
//! this test answers with the pasejo binary. The tests need a user service
//! manager on a Linux 6.5+ kernel, which CI runners do not offer, so they
//! run only when `PASEJO_TEST_SYSTEMD` is set.

#![cfg(target_os = "linux")]

use std::fmt::Write;
use std::io::Read;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::thread;

use assert_cmd::cargo::cargo_bin;

mod common;

const SECRET: &str = "s3cret-for-systemd-test";

fn enabled() -> bool {
    if std::env::var_os("PASEJO_TEST_SYSTEMD").is_some() {
        return true;
    }
    eprintln!("skipped: set PASEJO_TEST_SYSTEMD to run against the user service manager");
    false
}

/// A store holding `service/key`, and an allowlist granting it to `unit`
/// as the credential `key`.
fn scaffold(unit: &str) -> common::StoreScaffold {
    scaffold_with(unit, SECRET)
}

/// Like `scaffold`, with `value` as the secret.
fn scaffold_with(unit: &str, value: &str) -> common::StoreScaffold {
    let scaffold = common::StoreScaffold::new()
        .store("test")
        .identity()
        .recipient()
        .secret("service/key", value);
    let mut config = std::fs::read_to_string(&scaffold.config).unwrap();
    writeln!(
        config,
        "\n[[systemd_credentials]]\nunit = \"{unit}\"\ncredential = \"key\"\nstore = \"test\"\nsecret = \"service/key\""
    )
    .unwrap();
    std::fs::write(&scaffold.config, config).unwrap();
    scaffold
}

/// Starts `unit` with `systemd-run`, loading the credential `key` from a
/// socket answered by one `pasejo systemd-credential serve`. Returns what
/// the unit printed and how pasejo ended.
fn load_credential(scaffold: &common::StoreScaffold, unit: &str) -> (Output, Output) {
    let socket = scaffold.path().join("credentials.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let config = scaffold.config.clone();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        Command::new(cargo_bin("pasejo"))
            .args(["systemd-credential", "serve"])
            .env("PASEJO_CONFIG", &config)
            .env("PASEJO_DATA_DIR", common::data_dir(&config))
            .env_remove("LANGUAGE")
            .env("LANG", "en")
            .env("LC_ALL", "en")
            .stdin(Stdio::from(OwnedFd::from(stream)))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .unwrap()
    });
    let service = run_unit(unit, &socket);
    (service, server.join().unwrap())
}

fn run_unit(unit: &str, socket: &Path) -> Output {
    Command::new("systemd-run")
        .args(["--user", "--wait", "--pipe", "--quiet", "--collect"])
        .arg(format!("--unit={unit}"))
        .arg(format!(
            "--property=LoadCredential=key:{}",
            socket.display()
        ))
        .args(["/bin/sh", "-c", "cat \"$CREDENTIALS_DIRECTORY/key\""])
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn unit_name(case: &str) -> String {
    format!("pasejo-test-{case}-{}.service", std::process::id())
}

#[test]
fn an_allowlisted_unit_loads_its_secret() {
    if !enabled() {
        return;
    }
    let unit = unit_name("allowed");
    let scaffold = scaffold(&unit);
    let (service, pasejo) = load_credential(&scaffold, &unit);
    assert!(
        pasejo.status.success(),
        "{}",
        String::from_utf8_lossy(&pasejo.stderr)
    );
    assert!(service.status.success(), "{service:?}");
    assert_eq!(String::from_utf8_lossy(&service.stdout).trim_end(), SECRET);
}

/// A refusal sends more than systemd reads for a credential, so the
/// service manager fails the unit at its credentials step (exit status 243)
/// and the unit's command never runs.
#[test]
fn a_unit_off_the_allowlist_fails_to_start() {
    if !enabled() {
        return;
    }
    let unit = unit_name("refused");
    let scaffold = scaffold("another.service");
    let (service, pasejo) = load_credential(&scaffold, &unit);
    assert!(!pasejo.status.success());
    let stderr = String::from_utf8_lossy(&pasejo.stderr);
    assert!(stderr.contains("not in the allowlist"), "{stderr}");
    assert_eq!(service.status.code(), Some(243), "{service:?}");
    assert!(service.stdout.is_empty(), "{service:?}");
}

/// An allowlisted secret that is empty is refused too, because the unit
/// would otherwise start with an empty credential.
#[test]
fn a_unit_whose_secret_is_empty_fails_to_start() {
    if !enabled() {
        return;
    }
    let unit = unit_name("empty");
    let scaffold = scaffold_with(&unit, "");
    let (service, pasejo) = load_credential(&scaffold, &unit);
    assert!(!pasejo.status.success());
    let stderr = String::from_utf8_lossy(&pasejo.stderr);
    assert!(stderr.contains("is empty"), "{stderr}");
    assert_eq!(service.status.code(), Some(243), "{service:?}");
}

/// A configuration that does not load still refuses on the connection: the
/// process would otherwise exit without answering and systemd would start
/// the unit with an empty credential. Needs no service manager, only a
/// connected socket as standard input.
#[test]
fn a_configuration_that_does_not_load_still_refuses() {
    let scaffold = scaffold("any.service");
    let mut config = std::fs::read_to_string(&scaffold.config).unwrap();
    config.push_str("unknown_field = true\n");
    std::fs::write(&scaffold.config, config).unwrap();

    let (server, mut client) = UnixStream::pair().unwrap();
    let reader = thread::spawn(move || {
        let mut received = Vec::new();
        client.read_to_end(&mut received).unwrap();
        received
    });
    let output = Command::new(cargo_bin("pasejo"))
        .args(["systemd-credential", "serve"])
        .env("PASEJO_CONFIG", &scaffold.config)
        .env_remove("LANGUAGE")
        .env("LANG", "en")
        .env("LC_ALL", "en")
        .stdin(Stdio::from(OwnedFd::from(server)))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    let received = reader.join().unwrap();

    assert!(!output.status.success());
    assert!(received.len() > 1024 * 1024, "{} bytes", received.len());
    assert!(received.iter().all(|byte| *byte == b'!'));
}
