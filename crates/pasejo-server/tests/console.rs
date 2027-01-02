// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The browser console's modules, run by Node against the real server.
//! Without Node the test is skipped locally and fails when `CI` is set.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use common::passkeys::{Algorithm, Authenticator};
use common::stores::{Target, Write, commit, draft};
use common::{Harness, Member, Options, totp_now};
use pasejo_mobile::{generate_mlkem_seed, software_agreement, split_xwing};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    AccountSessions, Action, Actions, Committed, CreateMachine, Enrollments, InvitationCreated,
    LogPage, Redeemed, TokenResponse, UserSummary,
};
use pasejo_protocol::composite::{ALGORITHM, CompositeKey};
use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::device::{DeviceKind, DeviceRecord, digest_text, org_fingerprint};
use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::envelope::{PublicKey, Signer};
use pasejo_protocol::log::{
    Body, OrgLog, Principal, Role, RoleChange, Settings, StoreRoleChange, open_entry,
};
use pasejo_protocol::policy::Protection;
use pasejo_protocol::store::IndexPlain;
use pasejo_protocol::wrapping::hpke_keypair;
use pasejo_server::auth::{Binding, create_bound_session};
use pasejo_server_core::plans::{PlanRecord, Status};
use pasejo_server_core::storage::LogStorage;
use pasejo_server_core::storage::plans::PlanStorage;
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
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: browser_key.public_key(),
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

    let store = named_store(
        &alice,
        org,
        &[Target::Age(&alice), Target::Hpke(browser.id, &hpke_public)],
        "Production — prod",
    )
    .await;

    let phone = Member::new(harness.sign_in("bob").await);
    phone.enroll(org).await.ok::<Value>();

    let spare = harness.sign_in("alice").await;
    let sessions: AccountSessions = spare.get("/v1/me/sessions").await.ok();
    let spare_session = sessions.sessions[0].id.clone();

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
        "spare_session": spare_session,
        "org": org,
        "store": store,
        "label": "Production — prod",
        "bob": bob.user(),
        "approve": phone.record.id,
        "device": {
            "id": browser.id,
            "signing_seed": seed,
            "hpke_private": b64(&hpke_private),
            "hpke_public": b64(&hpke_public),
        },
    });
    let stdout = run_console(node, "e2e.js", &config).await;
    assert!(stdout.contains("signed out"), "{stdout}");
    assert!(stdout.contains("opened an access review"), "{stdout}");
    assert!(
        stdout.contains("verified the account audit chain"),
        "{stdout}"
    );
    assert!(
        stdout.contains("listed the account's sessions and ended one"),
        "{stdout}"
    );
    assert_eq!(spare.get("/v1/me").await.status, StatusCode::UNAUTHORIZED);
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
    let mut alice = harness.member("alice").await;
    alice.record.recipient = age::pq::Identity::generate().to_public().to_string();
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
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&public),
        signing_key: browser_key.public_key(),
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

    let store = named_store(
        &alice,
        org,
        &[Target::Age(&alice), Target::Hpke(browser.id, &public)],
        "Quantum — prod",
    )
    .await;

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
                "signing_seed": seed,
                "x25519_private": b64(&x25519_private),
                "mlkem_seed": b64(&mlkem_seed),
            },
        }),
    )
    .await;
    assert!(stdout.contains("read the store's names"), "{stdout}");
}

#[tokio::test]
async fn the_console_revokes_devices_and_a_revoked_browser_returns_with_new_keys() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;

    let mut phone = Member::new(harness.sign_in("bob").await);
    phone.record.label = "Bob's phone".into();
    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = DeviceRecord {
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: browser_key.public_key(),
        label: "Firefox console".into(),
        protection: Some(Protection::Browser),
        attestation: None,
    };
    for device in [phone.record.clone(), browser.clone()] {
        alice
            .append(org, Body::DeviceAdd { device })
            .await
            .ok::<Value>();
    }
    phone
        .client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .ok::<LogPage>();

    let config = json!({
        "url": harness.url,
        "cookies": [
            console_cookie(&harness, "alice").await,
            console_cookie(&harness, "alice").await,
            console_cookie(&harness, "alice").await,
        ],
        "revoke": phone.record.label,
        "device": {
            "id": browser.id,
            "signing_seed": seed,
            "hpke_private": b64(&hpke_private),
            "hpke_public": b64(&hpke_public),
        },
    });
    // The script waits on its pending screen until Alice's laptop approves
    // the browser's new device.
    let (stdout, renewed) = tokio::join!(
        run_console(node, "e2e-revoke.js", &config),
        approve_next_enrollment(&alice, org),
    );
    assert!(stdout.contains("returned with new device keys"), "{stdout}");

    let log = alice.log(org).await;
    let devices = &log.state().devices;
    assert!(!devices.get(&phone.record.id).unwrap().active);
    assert!(!devices.get(&browser.id).unwrap().active);
    let returned = devices.get(&renewed.id).unwrap();
    assert!(returned.active);
    assert_eq!(returned.record.user, alice.user());
    assert_ne!(returned.record.signing_key, browser.signing_key);
    assert_eq!(
        phone
            .client
            .get(&format!("/v1/orgs/{org}/log"))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn the_console_creates_lists_and_revokes_invitations() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = DeviceRecord {
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: browser_key.public_key(),
        label: "Firefox console".into(),
        protection: Some(Protection::Browser),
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
    let fingerprint = org_fingerprint(&alice.log(org).await.fingerprint_hash());
    let config = |phase: &str, cookie: String| {
        json!({
            "phase": phase,
            "url": harness.url,
            "cookie": cookie,
            "org": org,
            "fingerprint": fingerprint,
            "device": {
                "id": browser.id,
                "signing_seed": seed,
                "hpke_private": b64(&hpke_private),
                "hpke_public": b64(&hpke_public),
            },
        })
    };

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(
        node.clone(),
        "e2e-invitations.js",
        &config("create", cookie),
    )
    .await;
    let token = stdout
        .lines()
        .find_map(|line| line.strip_prefix("token "))
        .expect("the token of the open invitation");

    // Enrolling makes Bob one of the people the organization's directory
    // names.
    let bob = harness.member("bob").await;
    let redeemed: Redeemed = bob
        .client
        .post("/v1/invitations/redeem", &json!({ "token": token }))
        .await
        .ok();
    assert_eq!(redeemed.org, org);
    bob.enroll(org).await.ok::<Value>();

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(node, "e2e-invitations.js", &config("used", cookie)).await;
    assert!(
        stdout.contains("listed the redeemed invitation as used"),
        "{stdout}"
    );
}

/// The keys of a browser no organization knows yet, as the scripts rebuild
/// its device.
fn new_browser() -> (Id, Value) {
    let (_, seed, hpke_private, hpke_public) = browser_keys();
    let id = Id::random();
    let device = json!({
        "id": id,
        "signing_seed": seed,
        "hpke_private": b64(&hpke_private),
        "hpke_public": b64(&hpke_public),
    });
    (id, device)
}

#[tokio::test]
async fn an_invited_person_joins_through_the_console() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start_with(Options {
        extra: "[passkeys]\nenabled = true\nregistration = \"invited\"\n".into(),
        ..Options::default()
    })
    .await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let fingerprint = org_fingerprint(&alice.log(org).await.fingerprint_hash());
    let mut invitations = Vec::new();
    for _ in 0..2 {
        let created: InvitationCreated = alice
            .client
            .post_empty(&format!("/v1/orgs/{org}/invitations"))
            .await
            .ok();
        invitations.push(created.token);
    }
    let web_start = format!("{}/auth/web/start", harness.url);

    // Dana has an account at the identity provider and redeems the token in
    // the console.
    let (dana_browser, device) = new_browser();
    let cookies = harness
        .oidc_through_page(&web_start, "dana")
        .await
        .cookies();
    let stdout = run_console(
        node.clone(),
        "e2e-invite.js",
        &json!({
            "phase": "redeem",
            "url": harness.url,
            "cookie": cookies.join("; "),
            "org": org,
            "fingerprint": fingerprint,
            "invitation": invitations[0],
            "device": device,
        }),
    )
    .await;
    assert!(stdout.contains("joined by invitation"), "{stdout}");

    // Erin signs up with the invitation, which spends it, and finds the
    // organization listed in the console.
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    harness
        .passkey_sign_up_invited(&mut authenticator, "Erin", &invitations[1])
        .await
        .ok::<Value>();
    let flow = harness.passkey_flow(&web_start).await;
    let signed_in = harness
        .passkey_sign_in(&mut authenticator, Some(&flow))
        .await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.text());
    let (erin_browser, device) = new_browser();
    let stdout = run_console(
        node,
        "e2e-invite.js",
        &json!({
            "phase": "signed-up",
            "url": harness.url,
            "cookie": signed_in.cookies().join("; "),
            "org": org,
            "fingerprint": fingerprint,
            "device": device,
        }),
    )
    .await;
    assert!(
        stdout.contains("opened the organization of the sign-up"),
        "{stdout}"
    );

    let Actions { actions } = alice
        .client
        .get(&format!("/v1/orgs/{org}/actions"))
        .await
        .ok();
    for browser in [dana_browser, erin_browser] {
        let owner = actions
            .iter()
            .find_map(|action| match action {
                Action::ApproveDevice { enrollment, .. } if enrollment.device.id == browser => {
                    Some(enrollment.device.user)
                }
                _ => None,
            })
            .expect("the browser asks for approval");
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, Action::JoinMember { user, .. } if *user == owner))
        );
    }
    let carol = harness.oidc_member("carol").await;
    for token in invitations {
        carol
            .client
            .post("/v1/invitations/redeem", &json!({ "token": token }))
            .await
            .expect(StatusCode::NOT_FOUND, "not_found");
    }
}

/// Waits for a device to ask to join `org`, adds it as `approver` and
/// returns its record.
async fn approve_next_enrollment(approver: &Member, org: Id) -> DeviceRecord {
    for _ in 0..600 {
        let waiting: Enrollments = approver
            .client
            .get(&format!("/v1/orgs/{org}/enrollments"))
            .await
            .ok();
        if let Some(enrollment) = waiting.enrollments.into_iter().next() {
            let device = enrollment.device;
            approver
                .append(
                    org,
                    Body::DeviceAdd {
                        device: device.clone(),
                    },
                )
                .await
                .ok::<Value>();
            return device;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("no device asked to join");
}

#[tokio::test]
async fn the_console_changes_roles_and_grants() {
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
        id: Id::random(),
        user: alice.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: browser_key.public_key(),
        label: "Firefox console".into(),
        protection: Some(Protection::Browser),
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
    let store = named_store(
        &alice,
        org,
        &[Target::Age(&alice), Target::Hpke(browser.id, &hpke_public)],
        "Production — prod",
    )
    .await;
    assert_eq!(bob.client.get("/v1/me").await.status, StatusCode::OK);
    let before = alice.log(org).await.state().next_seq;

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(
        node,
        "e2e-roles.js",
        &json!({
            "url": harness.url,
            "cookie": cookie,
            "store": store,
            "label": "Production — prod",
            "bob": bob.user(),
            "day": "2099-12-31",
            "device": {
                "id": browser.id,
                "signing_seed": seed,
                "hpke_private": b64(&hpke_private),
                "hpke_public": b64(&hpke_public),
            },
        }),
    )
    .await;
    assert!(stdout.contains("removed the member"), "{stdout}");

    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    let recorded: Vec<Body> = page
        .entries
        .iter()
        .skip(usize::try_from(before).unwrap())
        .map(|envelope| {
            assert_eq!(envelope.signatures[0].device, browser.id);
            open_entry(envelope).unwrap().body
        })
        .collect();
    let role = |role| Body::MemberRole {
        user: bob.user(),
        role,
    };
    let grant = |role, expires| Body::StoreGrant {
        store,
        principal: Principal::User(bob.user()),
        role,
        expires,
    };
    // The end of 2099-12-31 in UTC.
    let expires = Some(4_102_444_800_000);
    assert_eq!(
        recorded,
        [
            role(RoleChange::Auditor),
            grant(StoreRoleChange::Reader, expires),
            grant(StoreRoleChange::Writer, expires),
            grant(StoreRoleChange::None, None),
            role(RoleChange::None),
        ]
    );
    let refused = bob.client.get("/v1/me").await;
    assert_eq!(
        refused.status,
        StatusCode::UNAUTHORIZED,
        "{}",
        refused.text()
    );
}

#[tokio::test]
async fn the_console_creates_a_team_manages_its_members_and_deletes_it() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let device = add_browser(&alice, org).await;
    let browser: Id = serde_json::from_value(device["id"].clone()).unwrap();
    let hpke_public: [u8; 32] = unb64(device["hpke_public"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let store = named_store(
        &alice,
        org,
        &[Target::Age(&alice), Target::Hpke(browser, &hpke_public)],
        "Production — prod",
    )
    .await;
    assert_eq!(bob.client.get("/v1/me").await.status, StatusCode::OK);
    let before = alice.log(org).await.state().next_seq;

    let cookie = console_cookie(&harness, "alice").await;
    let stdout = run_console(
        node,
        "e2e-teams.js",
        &json!({
            "url": harness.url,
            "cookie": cookie,
            "label": "Production — prod",
            "bob": bob.user(),
            "device": device,
        }),
    )
    .await;
    assert!(stdout.contains("deleted the team"), "{stdout}");

    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    let recorded: Vec<Body> = page
        .entries
        .iter()
        .skip(usize::try_from(before).unwrap())
        .map(|envelope| {
            assert_eq!(envelope.signatures[0].device, browser);
            open_entry(envelope).unwrap().body
        })
        .collect();
    let Some(&Body::TeamCreate { team, .. }) = recorded.first() else {
        panic!("the first entry creates no team: {recorded:?}");
    };
    let member = |member| Body::TeamMember {
        team,
        user: bob.user(),
        member,
    };
    assert_eq!(
        recorded,
        [
            Body::TeamCreate {
                team,
                name: "Operations".into(),
            },
            Body::StoreGrant {
                store,
                principal: Principal::Team(team),
                role: StoreRoleChange::Writer,
                expires: None,
            },
            member(true),
            member(false),
            Body::TeamDelete { team },
        ]
    );
    let log = alice.log(org).await;
    assert!(log.state().teams.is_empty());
    assert!(
        !log.state().stores[&store]
            .grants
            .contains_key(&Principal::Team(team))
    );
}

/// A store of `member` named `label`, holding one secret, whose first epoch
/// goes to `targets`.
async fn named_store(member: &Member, org: Id, targets: &[Target<'_>], label: &str) -> Id {
    let store = member.create_store(org).await;
    let keys = EpochKeys::generate();
    let started = member
        .start_epoch(org, store, 0, &keys, None, targets)
        .await;
    assert_eq!(started.status, StatusCode::OK, "{}", started.text());
    let base = IndexPlain {
        label: label.into(),
        ..IndexPlain::default()
    };
    let version = draft(
        member,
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
    commit(member, org, store, &version.sign(member))
        .await
        .ok::<Committed>();
    store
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

/// A browser device's keys as the scripts rebuild them: the composite
/// signing key, its halves in the scripts' JSON form and the X25519 key
/// pair.
fn browser_keys() -> (CompositeKey, Value, [u8; 32], [u8; 32]) {
    let key = CompositeKey::generate();
    let seed = json!({
        "ml_dsa_seed": b64(&*key.ml_dsa.seed()),
        "ecdsa_scalar": b64(&*key.ecdsa.scalar()),
    });
    let (hpke_private, hpke_public) = hpke_keypair();
    (key, seed, hpke_private, hpke_public)
}

#[tokio::test]
async fn the_console_founds_an_organization_approves_a_device_and_reads_its_plan_once_disabled() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start_with(Options {
        extra:
            "[plans.catalog.team]\nseats = 5\ndevices_per_person = 3\nstorage_bytes = 1073741824\n"
                .into(),
        ..Options::default()
    })
    .await;
    let (browser_key, seed, hpke_private, hpke_public) = browser_keys();
    let browser = Id::random();
    let device = json!({
        "id": browser,
        "signing_seed": seed,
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
    let join = format!(
        "pasejo org join {} {org} --fingerprint \"{}\"",
        harness.url,
        org_fingerprint(&log.fingerprint_hash())
    );
    assert!(stdout.lines().any(|line| line == join), "{join}\n{stdout}");
    assert_eq!(log.state().members.get(&cli.user()), Some(&Role::Admin));
    let founding = &log.state().devices.get(&browser).unwrap().record;
    assert_eq!(founding.kind, DeviceKind::Hpke);
    assert_eq!(founding.protection, Some(Protection::Browser));
    assert_eq!(founding.signing_key, browser_key.public_key());
    cli.enroll(org).await.ok::<Value>();

    let cookie = console_cookie(&harness, "carol").await;
    let stdout = run_console(
        node.clone(),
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

    // Eight days after the lapse the organization is disabled.
    let lapsed = harness.now() - 8 * 24 * 60 * 60 * 1000;
    let record = PlanRecord::active("team", lapsed).with_status(Status::Lapsed, lapsed);
    harness.state.db.put_plan(org, &record).await.unwrap();
    let cookie = console_cookie(&harness, "carol").await;
    let stdout = run_console(
        node,
        "e2e-found.js",
        &json!({
            "phase": "plan",
            "url": harness.url,
            "cookie": cookie,
            "limits": ["5", "3", "unlimited", "1\u{a0}GiB"],
            "device": device,
        }),
    )
    .await;
    assert!(
        stdout.contains("read the disabled organization's plan"),
        "{stdout}"
    );
}

/// Adds a browser device to `member` and returns what the scripts rebuild
/// it from.
async fn add_browser(member: &Member, org: Id) -> Value {
    let (key, seed, hpke_private, hpke_public) = browser_keys();
    let device = DeviceRecord {
        id: Id::random(),
        user: member.user(),
        kind: DeviceKind::Hpke,
        recipient: b64(&hpke_public),
        signing_key: key.public_key(),
        label: "Firefox console".into(),
        protection: Some(Protection::Browser),
        attestation: None,
    };
    let id = device.id;
    member
        .append(org, Body::DeviceAdd { device })
        .await
        .ok::<Value>();
    json!({
        "id": id,
        "signing_seed": seed,
        "hpke_private": b64(&hpke_private),
        "hpke_public": b64(&hpke_public),
    })
}

#[tokio::test]
async fn the_console_sets_the_recovery_recipient_and_downloads_an_archive_another_server_imports() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let device = add_browser(&alice, org).await;
    let store = named_store(&alice, org, &[Target::Age(&alice)], "Production — prod").await;
    let recipient = age::pq::Identity::generate().to_public().to_string();
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("archive.json");

    let stdout = run_console(
        node,
        "e2e-recovery.js",
        &json!({
            "url": harness.url,
            "cookie": console_cookie(&harness, "alice").await,
            "org": org,
            "recipient": recipient,
            "archive": file,
            "device": device,
        }),
    )
    .await;
    let log = alice.log(org).await;
    assert_eq!(log.state().recovery.as_deref(), Some(recipient.as_str()));

    let import_key = stdout
        .lines()
        .find_map(|line| line.strip_prefix("import-key "))
        .expect("the import key");
    let source_key = PublicKey::from_parts(ALGORITHM, &unb64(import_key).unwrap()).unwrap();
    let archive = std::fs::read(&file).unwrap();
    let target = Harness::start_with(Options {
        master_key: Some([7; 32]),
        ..Options::default()
    })
    .await;
    let imported = pasejo_server::import::import(&target.state, &archive, &source_key, None)
        .await
        .unwrap();
    assert_eq!((imported.org, imported.stores), (org, 1));
    assert_ne!(imported.checkpoint_key, source_key);
    let copy = target.state.db.log_after(org, None).await.unwrap();
    let copy = OrgLog::replay(copy).unwrap();
    assert_eq!(copy.head(), log.head());
    assert!(copy.state().stores.contains_key(&store));
}

/// The browser the save test drives: `PASEJO_CHROME`, or Chrome where its
/// installer puts it.
fn chrome() -> Option<String> {
    let installed = if cfg!(target_os = "macos") {
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
    } else {
        "google-chrome"
    };
    let chrome = std::env::var("PASEJO_CHROME").unwrap_or_else(|_| installed.into());
    let found = Command::new(&chrome)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    if found {
        return Some(chrome);
    }
    assert!(
        std::env::var_os("CI").is_none(),
        "Chrome is required to test saving a file in CI"
    );
    eprintln!("skipping the save test: Chrome is not installed");
    None
}

#[tokio::test]
async fn a_browser_saves_a_file_under_the_consoles_security_policy() {
    let (Some(node), Some(chrome)) = (node(), chrome()) else {
        return;
    };
    let harness = Harness::start().await;
    let directory = tempfile::tempdir().unwrap();
    let stdout = run_console(
        node,
        "e2e-save.js",
        &json!({
            "url": harness.url,
            "chrome": chrome,
            "directory": directory.path(),
        }),
    )
    .await;
    assert!(stdout.contains("saved a file"), "{stdout}");
}

#[tokio::test]
async fn two_admins_change_settings_and_policies_in_the_console() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start_with(Options {
        extra: "[policy]\nclipboard_clear_seconds = 30\noffline_reads = false\ndevice_approval = \"manual\"\n"
            .into(),
        ..Options::default()
    })
    .await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Admin).await;

    let mut config = json!({"url": harness.url});
    for (name, admin) in [("alice", &alice), ("bob", &bob)] {
        config[name] = json!({
            "device": add_browser(admin, org).await,
            "cookie": console_cookie(&harness, name).await,
        });
    }
    let stdout = run_console(node, "e2e-settings.js", &config).await;
    assert!(stdout.contains("co-signed a proposal"), "{stdout}");

    let log = alice.log(org).await;
    let state = log.state();
    assert_eq!(
        state.settings,
        Settings {
            two_admin: true,
            auto_join: true,
            ..Settings::default()
        }
    );
    let policy: Vec<(&str, &Value)> = state
        .policy
        .iter()
        .map(|(key, held)| (key.as_str(), &held.value))
        .collect();
    assert_eq!(
        policy,
        [
            ("allowed_networks", &json!(["127.0.0.0/8", "192.0.2.0/24"])),
            ("clipboard_clear_seconds", &json!(20)),
            ("export_allowed", &json!(false)),
        ]
    );
    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    assert_eq!(page.entries.last().unwrap().signatures.len(), 2);
}

/// Waits for `org` to bind `user` and returns the binding.
async fn next_binding(admin: &Member, org: Id, user: Id) -> Binding {
    for _ in 0..600 {
        let log = admin.log(org).await;
        let bound = log
            .state()
            .workloads
            .get(&user)
            .and_then(|workload| workload.spiffe_id.clone().zip(workload.bound_seq));
        if let Some((spiffe_id, seq)) = bound {
            return Binding {
                org,
                spiffe_id,
                seq,
            };
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("nobody bound the machine");
}

#[tokio::test]
async fn an_admin_binds_a_machine_and_approves_its_device_in_the_console() {
    let Some(node) = node() else {
        return;
    };
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let created: UserSummary = alice
        .client
        .post(
            &format!("/v1/orgs/{org}/machines"),
            &CreateMachine { name: "ci".into() },
        )
        .await
        .ok();
    let user = created.id;
    let role = RoleChange::Member;
    alice
        .append(org, Body::MemberRole { user, role })
        .await
        .ok::<Value>();

    // The session starts only once the console bound the machine, so the
    // device the machine will enroll is made before its session.
    let key = CompositeKey::generate();
    let session = |token: String, expires| {
        harness.client(
            key.clone(),
            TokenResponse {
                token,
                expires,
                user: Some(user),
                org: None,
            },
        )
    };
    let mut machine = Member::new(session(String::new(), 0));
    let before = alice.log(org).await.state().next_seq;
    let config = json!({
        "url": harness.url,
        "device": add_browser(&alice, org).await,
        "cookie": console_cookie(&harness, "alice").await,
        "machine": {
            "user": user,
            "code": machine.record.approval_code(),
            "fingerprint": machine.record.fingerprint(),
            "digest": digest_text(&machine.record.digest()),
        },
    });
    let enrolled = async {
        let binding = next_binding(&alice, org, user).await;
        let (token, expires) = create_bound_session(
            &harness.state,
            user,
            &key.public_key(),
            &binding,
            harness.now() + 3_600_000,
        )
        .await
        .unwrap();
        machine.client = session(token, expires);
        machine.enroll(org).await.ok::<Value>();
        machine
    };
    let (stdout, machine) = tokio::join!(run_console(node, "e2e-workloads.js", &config), enrolled);
    assert!(stdout.contains("distrusted the domain"), "{stdout}");

    let page: LogPage = alice.client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    let kinds: Vec<_> = page
        .entries
        .iter()
        .map(|entry| open_entry(entry).unwrap())
        .filter(|entry| entry.seq > before)
        .map(|entry| entry.body.kind())
        .collect();
    assert_eq!(
        kinds,
        [
            "spiffe.trust",
            "member.workload",
            "member.workload",
            "device.add",
            "member.workload",
            "spiffe.trust",
        ]
    );
    let log = alice.log(org).await;
    let state = log.state();
    assert!(state.trust_domains.is_empty());
    let workload = &state.workloads[&user];
    assert!(workload.spiffe_id.is_none());
    assert!(workload.devices.contains(&machine.record.digest()));
    assert!(state.devices[&machine.record.id].active);
    machine
        .client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}
