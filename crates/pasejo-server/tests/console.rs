// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The browser console's modules, run by Node against the real server.
//! Without Node the test is skipped locally and fails when `CI` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::path::Path;
use std::process::Command;

use common::stores::{Target, Write, commit, draft};
use common::{Harness, Member, Options, totp_now};
use ed25519_dalek::SigningKey;
use pasejo_mobile::{generate_mlkem_seed, software_agreement, split_xwing};
use pasejo_protocol::Id;
use pasejo_protocol::api::{Committed, LogPage};
use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Fixed, b64};
use pasejo_protocol::log::{Body, Role, RoleChange, Settings};
use pasejo_protocol::policy::Protection;
use pasejo_protocol::store::IndexPlain;
use pasejo_protocol::wrapping::hpke_keypair;
use rand_core::{OsRng, RngCore};
use reqwest::StatusCode;
use serde_json::{Value, json};

fn node() -> Option<String> {
    let node = std::env::var("PASEJO_NODE").unwrap_or_else(|_| "node".into());
    let found = Command::new(&node)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if found {
        return Some(node);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "Node is required to test the console in CI"
    );
    eprintln!("skipping the console test: Node is not installed");
    None
}

#[tokio::test]
async fn the_console_signs_in_opens_stores_approves_devices_and_verifies_the_audit_log() {
    let Some(node) = node() else {
        return;
    };
    // Frequent checkpoints, so the break-glass page verifies signed ones.
    let harness = Harness::start_with(Options {
        extra: "[audit]\ncheckpoint_every = 2\n".into(),
        ..Options::default()
    })
    .await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;

    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = DeviceRecord {
        ml_dsa_key: None,
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: Fixed(browser_key.verifying_key().to_bytes()),
        label: "Firefox console".into(),
        protection: None,
        attestation: None,
    };
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: browser.clone(),
            },
        )
        .await
        .ok::<Value>();

    let store = alice.create_store(org).await;
    let keys = EpochKeys::generate();
    let uploaded = alice
        .start_epoch(
            org,
            store,
            0,
            &keys,
            None,
            &[Target::Age(&alice), Target::Hpke(browser.id, &hpke_public)],
        )
        .await;
    assert_eq!(
        uploaded.status,
        StatusCode::NO_CONTENT,
        "{}",
        uploaded.text()
    );
    let base = IndexPlain {
        label: "Production — prod".into(),
        ..IndexPlain::default()
    };
    let version = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &base,
        &[Write {
            name: "db/password",
            id: Id::random(),
            version: 1,
            value: "hunter2",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &version.sign(&alice))
        .await
        .ok::<Committed>();

    let phone = Member::new(harness.sign_in("bob").await);
    phone.enroll(org).await.ok::<Value>();

    let cookie = console_cookie(&harness, "alice").await;

    let break_glass = pasejo_server::auth::break_glass::create(&harness.state, "operator")
        .await
        .unwrap();
    let config = json!({
        "url": harness.url,
        "break_glass": {
            "username": "operator",
            "password": break_glass.password.as_str(),
            "totp": totp_now(&harness, &break_glass.totp_secret, 0),
        },
        "cookie": cookie,
        "org": org,
        "store": store,
        "label": "Production — prod",
        "bob": bob.user(),
        "approve": phone.record.id,
        "device": {
            "id": browser.id,
            "signing_seed": b64(&seed),
            "hpke_private": b64(&hpke_private),
            "hpke_public": b64(&hpke_public),
        },
    });
    let stdout = run_console(node, "e2e.js", &config).await;
    assert!(stdout.contains("signed out"), "{stdout}");
    assert!(
        stdout.contains("verified the server audit chain"),
        "{stdout}"
    );

    let log = alice.log(org).await;
    let approved = log.state().devices.get(&phone.record.id).unwrap();
    assert!(approved.active);
    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    let last = page.entries.last().unwrap();
    assert_eq!(last.signatures[0].device, browser.id);
}

#[tokio::test]
async fn a_post_quantum_browser_device_reads_store_names_in_an_organization_requiring_post_quantum_wrappings()
 {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;

    // The browser's split X-Wing key, as the console holds it: an X25519
    // secret and a 64-byte ML-KEM seed.
    let (browser_key, seed, x25519_private, _) = browser_keys();
    let mlkem_seed = generate_mlkem_seed();
    let xwing = split_xwing(
        software_agreement(x25519_private.to_vec()).unwrap(),
        mlkem_seed.clone(),
    )
    .unwrap();
    let public = xwing.public_key();
    let browser = DeviceRecord {
        ml_dsa_key: None,
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&public),
        signing_key: Fixed(browser_key.verifying_key().to_bytes()),
        label: "Firefox console".into(),
        protection: Some(Protection::Browser),
        attestation: None,
    };
    assert!(browser.post_quantum());
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: browser.clone(),
            },
        )
        .await
        .ok::<Value>();
    alice
        .append(
            org,
            Body::OrgSettings {
                settings: Settings {
                    pq_wrappings: true,
                    ..Settings::default()
                },
            },
        )
        .await
        .ok::<Value>();

    // Alice's CLI device is classic, so only the browser is entitled.
    let store = alice.create_store(org).await;
    let keys = EpochKeys::generate();
    let uploaded = alice
        .start_epoch(
            org,
            store,
            0,
            &keys,
            None,
            &[Target::Hpke(browser.id, &public)],
        )
        .await;
    assert_eq!(
        uploaded.status,
        StatusCode::NO_CONTENT,
        "{}",
        uploaded.text()
    );
    let base = IndexPlain {
        label: "Quantum — prod".into(),
        ..IndexPlain::default()
    };
    let version = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &base,
        &[Write {
            name: "db/password",
            id: Id::random(),
            version: 1,
            value: "hunter2",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &version.sign(&alice))
        .await
        .ok::<Committed>();

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(
        node,
        "e2e-pq.js",
        &json!({
            "url": harness.url,
            "cookie": cookie,
            "org": org,
            "store": store,
            "label": "Quantum — prod",
            "device": {
                "id": browser.id,
                "signing_seed": b64(&seed),
                "x25519_private": b64(&x25519_private),
                "mlkem_seed": b64(&mlkem_seed),
            },
        }),
    )
    .await;
    assert!(stdout.contains("read the store's names"), "{stdout}");
}

/// The single-use console sign-in cookie of `subject`, from the identity
/// provider's callback.
async fn console_cookie(harness: &Harness, subject: &str) -> String {
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &common::capitalize(subject),
    );
    let reply = harness
        .follow_to_callback(&format!("{}/auth/web/start", harness.url))
        .await;
    reply
        .header("set-cookie")
        .expect("a console sign-in cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// Runs `script` of `web/tests` under Node with `config` and returns its
/// standard output; a failing script fails the test.
async fn run_console(node: String, script: &str, config: &Value) -> String {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("web/tests")
        .join(script);
    let config = config.to_string();
    let output = tokio::task::spawn_blocking(move || {
        Command::new(node)
            .arg(script)
            .env("PASEJO_CONSOLE_E2E", config)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the console failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    stdout
}

/// A browser device's keys as the scripts rebuild them: the Ed25519 seed and
/// the X25519 key pair.
fn browser_keys() -> (SigningKey, [u8; 32], [u8; 32], [u8; 32]) {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let (hpke_private, hpke_public) = hpke_keypair();
    (
        SigningKey::from_bytes(&seed),
        seed,
        hpke_private,
        hpke_public,
    )
}

#[tokio::test]
async fn the_console_founds_an_organization_and_approves_the_founders_cli_device() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = Id::random();
    let device = json!({
        "id": browser,
        "signing_seed": b64(&seed),
        "hpke_private": b64(&hpke_private),
        "hpke_public": b64(&hpke_public),
    });

    let cookie = console_cookie(&harness, "carol").await;
    let stdout = run_console(
        node.clone(),
        "e2e-found.js",
        &json!({
            "phase": "found",
            "url": harness.url,
            "cookie": cookie,
            "name": "Carolco",
            "device": device,
        }),
    )
    .await;
    let org: Id = stdout
        .lines()
        .find_map(|line| line.strip_prefix("founded "))
        .expect("the founded organization")
        .parse()
        .unwrap();

    let cli = harness.member("carol").await;
    let log = cli.log(org).await;
    assert_eq!(log.state().name, "Carolco");
    assert_eq!(log.state().members.get(&cli.user()), Some(&Role::Admin));
    let founding = &log.state().devices.get(&browser).unwrap().record;
    assert_eq!(founding.kind, DeviceKind::Hpke);
    assert_eq!(founding.protection, Some(Protection::Browser));
    assert_eq!(
        founding.signing_key.0,
        browser_key.verifying_key().to_bytes()
    );
    cli.enroll(org).await.ok::<Value>();

    let cookie = console_cookie(&harness, "carol").await;
    let stdout = run_console(
        node,
        "e2e-found.js",
        &json!({
            "phase": "approve",
            "url": harness.url,
            "cookie": cookie,
            "approve": cli.record.id,
            "device": device,
        }),
    )
    .await;
    assert!(
        stdout.contains("approved the founder's next device"),
        "{stdout}"
    );
    assert!(
        cli.log(org)
            .await
            .state()
            .devices
            .get(&cli.record.id)
            .unwrap()
            .active
    );
    let store = cli.create_store(org).await;
    assert!(cli.log(org).await.state().stores.contains_key(&store));
}

#[tokio::test]
async fn the_console_founds_a_hybrid_organization() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let cookie = console_cookie(&harness, "dora").await;
    let stdout = run_console(
        node,
        "e2e-hybrid.js",
        &json!({
            "phase": "found",
            "url": harness.url,
            "cookie": cookie,
            "name": "Doraco",
        }),
    )
    .await;
    let (org, browser) = stdout
        .lines()
        .find_map(|line| line.strip_prefix("founded "))
        .and_then(|rest| rest.split_once(" by "))
        .expect("the founded organization");
    let org: Id = org.parse().unwrap();
    let browser: Id = browser.parse().unwrap();

    let reader = harness.member("dora").await;
    let log = reader.log(org).await;
    assert_eq!(log.anchor().map(|(seq, _)| seq), Some(0));
    let founding = &log.state().devices.get(&browser).unwrap().record;
    assert!(founding.hybrid());
    let page: LogPage = reader.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    assert!(page.entries[0].signatures[0].ml_dsa.is_some());
}

#[tokio::test]
async fn a_classic_browser_admin_gains_a_hybrid_key_and_acts_after_the_cutover() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;

    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = DeviceRecord {
        ml_dsa_key: None,
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: Fixed(browser_key.verifying_key().to_bytes()),
        label: "Firefox console".into(),
        protection: None,
        attestation: None,
    };
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: browser.clone(),
            },
        )
        .await
        .ok::<Value>();

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(
        node,
        "e2e-hybrid.js",
        &json!({
            "phase": "upgrade",
            "url": harness.url,
            "cookie": cookie,
            "promote": bob.user(),
            "device": {
                "id": browser.id,
                "signing_seed": b64(&seed),
                "hpke_private": b64(&hpke_private),
                "hpke_public": b64(&hpke_public),
            },
        }),
    )
    .await;
    assert!(stdout.contains("acted after the cutover"), "{stdout}");

    let log = alice.log(org).await;
    assert!(log.anchor().is_some());
    let record = &log.state().devices.get(&browser.id).unwrap().record;
    assert!(record.hybrid());
    assert_eq!(log.state().members.get(&bob.user()), Some(&Role::Admin));
    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    let last = page.entries.last().unwrap();
    assert_eq!(last.signatures[0].device, browser.id);
    assert!(last.signatures[0].ml_dsa.is_some());
}
