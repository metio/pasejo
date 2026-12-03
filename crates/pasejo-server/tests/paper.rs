// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paper devices: an admin adds one from their own device, it signs in by
//! signing a server challenge, approves a new device of its user after the
//! others are lost, and is refused everything else.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::passkeys::{self, Algorithm, Authenticator};
use common::{Client, Harness, Member, Reply};
use ed25519_dalek::SigningKey;
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Append, Appended, Enrollment, Enrollments, LogPage, PaperChallenge, TokenRequest, TokenResponse,
};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::Fixed;
use pasejo_protocol::envelope::{Context, Envelope, TokenClaim};
use pasejo_protocol::log::{Body, OrgLog, RoleChange, Settings, next_entry, seal_entry};
use pasejo_protocol::policy::Protection;
use pasejo_server::audit;
use pasejo_server_core::storage::Directory;
use rand_core::OsRng;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// A paper device's keys and record.
struct Paper {
    key: SigningKey,
    record: DeviceRecord,
}

/// Has `admin` add a paper device of their own to `org`.
async fn add_paper(admin: &Member, org: Id) -> Paper {
    let key = SigningKey::generate(&mut OsRng);
    let record = DeviceRecord {
        id: Id::random(),
        user: admin.user(),
        kind: DeviceKind::Age,
        recipient: age::x25519::Identity::generate().to_public().to_string(),
        signing_key: Fixed(key.verifying_key().to_bytes()),
        ml_dsa_key: None,
        label: "paper".into(),
        protection: Some(Protection::Paper),
        attestation: None,
    };
    admin
        .append(
            org,
            Body::DeviceAdd {
                device: record.clone(),
            },
        )
        .await
        .ok::<Appended>();
    Paper { key, record }
}

async fn challenge(harness: &Harness) -> String {
    let challenge: PaperChallenge = harness
        .raw(Method::POST, "/v1/auth/paper/challenge", None)
        .await
        .ok();
    assert!(challenge.expires > harness.now());
    challenge.challenge
}

async fn answer(harness: &Harness, claim: Envelope) -> Reply {
    harness
        .raw(
            Method::POST,
            "/v1/auth/paper",
            Some(
                serde_json::to_value(TokenRequest {
                    claim,
                    jwt: None,
                    verifier: None,
                })
                .unwrap(),
            ),
        )
        .await
}

async fn sign_in(harness: &Harness, key: &SigningKey) -> Reply {
    let challenge = challenge(harness).await;
    answer(harness, harness.claim(key, "paper", &challenge)).await
}

async fn paper_client(harness: &Harness, paper: &Paper) -> Client {
    let response: TokenResponse = sign_in(harness, &paper.key).await.ok();
    harness.client(paper.key.clone(), response)
}

async fn log_of(client: &Client, org: Id) -> OrgLog {
    let page: LogPage = client.get(&format!("/v1/orgs/{org}/log")).await.ok();
    OrgLog::replay(page.entries).unwrap()
}

/// Appends `body` as the paper device.
async fn paper_append(
    harness: &Harness,
    client: &Client,
    paper: &Paper,
    org: Id,
    body: Body,
) -> Reply {
    let log = log_of(client, org).await;
    let entry = next_entry(&log, paper.record.id, harness.now(), body);
    let entry = seal_entry(&entry, &paper.key).unwrap();
    client
        .post(&format!("/v1/orgs/{org}/log"), &Append { entry })
        .await
}

/// Alice's organization with a paper device, and bob as a member.
async fn organization(harness: &Harness) -> (Member, Member, Id, Paper) {
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let paper = add_paper(&alice, org).await;
    (alice, bob, org, paper)
}

/// Approves `phone`, which enrolled through its own sign-in, with the paper
/// device, and revokes `lost`.
async fn recover(harness: &Harness, paper: &Paper, org: Id, phone: &Member, lost: Id) {
    let client = paper_client(harness, paper).await;
    let pending: Enrollments = client
        .get(&format!("/v1/orgs/{org}/enrollments"))
        .await
        .ok();
    let enrollment: &Enrollment = pending
        .enrollments
        .iter()
        .find(|enrollment| enrollment.device.id == phone.record.id)
        .expect("the phone's enrollment");
    assert_eq!(enrollment.fingerprint, phone.record.fingerprint());
    paper_append(
        harness,
        &client,
        paper,
        org,
        Body::DeviceAdd {
            device: enrollment.device.clone(),
        },
    )
    .await
    .ok::<Appended>();
    paper_append(
        harness,
        &client,
        paper,
        org,
        Body::DeviceRevoke { device: lost },
    )
    .await
    .ok::<Appended>();
    client
        .post_empty("/v1/auth/logout")
        .await
        .expect(StatusCode::NO_CONTENT, "");
}

#[tokio::test]
async fn a_paper_device_approves_a_new_device_after_the_others_are_lost() {
    let harness = Harness::start().await;
    let (alice, _, org, paper) = organization(&harness).await;
    // Alice lost her laptop and signs in on a new phone through the
    // identity provider; the phone waits for approval.
    let phone = harness.member("alice").await;
    assert_eq!(phone.user(), alice.user());
    phone.enroll(org).await.ok::<Value>();
    phone
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");

    recover(&harness, &paper, org, &phone, alice.record.id).await;

    let log = phone.log(org).await;
    assert!(log.state().active_device(phone.record.id).is_some());
    assert!(log.state().active_device(alice.record.id).is_none());
    phone
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .ok::<Value>();
    alice
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");

    // The organization's trail names the paper sign-in and every change
    // its session made.
    let events = audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap();
    let sign_in = events
        .iter()
        .find(|event| event.action == "auth.paper" && event.outcome == "ok")
        .expect("the paper sign-in");
    assert_eq!(sign_in.session_kind.as_deref(), Some("paper"));
    assert_eq!(sign_in.actor_user, Some(alice.user()));
    assert_eq!(sign_in.actor_device, Some(paper.record.id));
    let appends: Vec<_> = events
        .iter()
        .filter(|event| {
            event.action == "log.append" && event.session_kind.as_deref() == Some("paper")
        })
        .map(|event| (event.outcome.as_str(), event.detail.as_deref()))
        .collect();
    assert_eq!(
        appends,
        [("ok", Some("device.add")), ("ok", Some("device.revoke"))]
    );
}

#[tokio::test]
async fn a_paper_device_signs_in_on_a_passkey_only_server() {
    let harness = Harness::start_with(passkeys::options()).await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let alice = Member::new(harness.passkey_client(&mut authenticator, "Alice").await);
    let org = harness.org(&alice, Settings::default()).await;
    let paper = add_paper(&alice, org).await;
    let phone = Member::new(harness.passkey_client(&mut authenticator, "Alice").await);
    assert_eq!(phone.user(), alice.user());
    phone.enroll(org).await.ok::<Value>();
    recover(&harness, &paper, org, &phone, alice.record.id).await;
    let log = phone.log(org).await;
    assert!(log.state().active_device(phone.record.id).is_some());
}

#[tokio::test]
async fn the_session_is_short_and_reaches_only_its_scope() {
    let harness = Harness::start().await;
    let (alice, _, org, paper) = organization(&harness).await;
    let response: TokenResponse = sign_in(&harness, &paper.key).await.ok();
    assert_eq!(response.user, Some(alice.user()));
    assert!(response.expires <= harness.now() + 15 * 60_000);
    let client = harness.client(paper.key.clone(), response);
    for path in [
        "/v1/me".to_owned(),
        format!("/v1/orgs/{org}/stores"),
        format!("/v1/orgs/{org}/actions"),
        format!("/v1/orgs/{org}/users"),
        format!("/v1/orgs/{org}/audit"),
        format!("/v1/orgs/{org}/recovery"),
        format!("/v1/orgs/{org}/stores/{}/index", Id::random()),
        "/v1/break-glass/users".to_owned(),
    ] {
        client
            .get(&path)
            .await
            .expect(StatusCode::FORBIDDEN, "forbidden");
    }
    client
        .post("/v1/orgs", &json!({}))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    // The log it may read and append to.
    log_of(&client, org).await;
    // The server lets it append nothing but device changes, and the log
    // lets it change nothing but its own user's devices.
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::MemberRole {
            user: alice.user(),
            role: RoleChange::Member,
        },
    )
    .await
    .expect(StatusCode::FORBIDDEN, "forbidden");
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::StoreCreate {
            store: Id::random(),
        },
    )
    .await
    .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn a_paper_device_cannot_bring_in_a_device_of_whoever_holds_it() {
    let harness = Harness::start().await;
    let (alice, bob, org, paper) = organization(&harness).await;
    let client = paper_client(&harness, &paper).await;
    // A device of alice's that never signed in.
    let stranger = SigningKey::generate(&mut OsRng);
    let mut record = alice.record.clone();
    record.id = Id::random();
    record.signing_key = Fixed(stranger.verifying_key().to_bytes());
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::DeviceAdd { device: record },
    )
    .await
    .expect(StatusCode::FORBIDDEN, "forbidden");
    // Bob's new device, which bob enrolled: the paper session does not even
    // see it, and the log refuses it.
    let laptop = harness.member("bob").await;
    laptop.enroll(org).await.ok::<Value>();
    let pending: Enrollments = client
        .get(&format!("/v1/orgs/{org}/enrollments"))
        .await
        .ok();
    assert!(pending.enrollments.is_empty(), "{:?}", pending.enrollments);
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::DeviceAdd {
            device: laptop.record.clone(),
        },
    )
    .await
    .expect(StatusCode::BAD_REQUEST, "rejected");
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::DeviceRevoke {
            device: bob.record.id,
        },
    )
    .await
    .expect(StatusCode::BAD_REQUEST, "rejected");
}

#[tokio::test]
async fn a_revoked_paper_device_cannot_sign_in() {
    let harness = Harness::start().await;
    let (alice, _, org, paper) = organization(&harness).await;
    let client = paper_client(&harness, &paper).await;
    alice
        .append(
            org,
            Body::DeviceRevoke {
                device: paper.record.id,
            },
        )
        .await
        .ok::<Appended>();
    // Revoking ends its session at once.
    client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let reply = sign_in(&harness, &paper.key).await;
    reply.expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(
        reply.text().contains("no active paper device"),
        "{}",
        reply.text()
    );
    let events = audit::events(&harness.state, audit::SERVER_CHAIN, 0, 1000)
        .await
        .unwrap();
    assert!(events.iter().any(|event| event.action == "auth.paper"
        && event.outcome == "denied"
        && event.detail.as_deref() == Some("no active paper device has this key")));
}

#[tokio::test]
async fn a_forged_signature_is_refused() {
    let harness = Harness::start().await;
    let (_, _, _, paper) = organization(&harness).await;
    let challenge = challenge(&harness).await;
    // A claim naming the paper device's key, signed by another key.
    let forger = SigningKey::generate(&mut OsRng);
    let claim = Envelope::seal(
        Context::Token,
        &TokenClaim {
            purpose: "paper".into(),
            value: challenge.clone(),
            signing_key: Fixed(paper.key.verifying_key().to_bytes()),
            ml_dsa_key: None,
            time: harness.now(),
        },
        Id::random(),
        &forger,
    )
    .unwrap();
    answer(&harness, claim)
        .await
        .expect(StatusCode::UNAUTHORIZED, "invalid_proof");
    // A claim for another purpose.
    answer(&harness, harness.claim(&paper.key, "emergency", &challenge))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    // A challenge the server did not issue.
    let (payload, _) = challenge.split_once('.').unwrap();
    let forged = format!("{payload}.{}", pasejo_protocol::encoding::b64(&[0; 32]));
    answer(&harness, harness.claim(&paper.key, "paper", &forged))
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    // A key no device holds.
    sign_in(&harness, &forger)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn a_challenge_answers_once_and_expires() {
    let harness = Harness::start().await;
    let (_, _, _, paper) = organization(&harness).await;
    let challenge = challenge(&harness).await;
    let claim = harness.claim(&paper.key, "paper", &challenge);
    answer(&harness, claim.clone()).await.ok::<TokenResponse>();
    let replayed = answer(&harness, claim).await;
    replayed.expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(
        replayed.text().contains("answered before"),
        "{}",
        replayed.text()
    );
    // A second signature over the same challenge is a replay too.
    answer(&harness, harness.claim(&paper.key, "paper", &challenge))
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let late = self::challenge(&harness).await;
    harness.advance(5 * 60_000 + 1);
    let expired = answer(&harness, harness.claim(&paper.key, "paper", &late)).await;
    expired.expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert!(expired.text().contains("expired"), "{}", expired.text());
}

#[tokio::test]
async fn a_paper_key_works_only_in_a_paper_session() {
    let harness = Harness::start().await;
    let (alice, _, org, paper) = organization(&harness).await;
    // The emergency window does not admit it.
    harness
        .state
        .db
        .set_emergency_until(harness.now() + 3_600_000)
        .await
        .unwrap();
    let claim = harness.claim(&paper.key, "emergency", "");
    harness
        .raw(
            Method::POST,
            "/v1/auth/emergency",
            Some(
                serde_json::to_value(TokenRequest {
                    claim,
                    jwt: None,
                    verifier: None,
                })
                .unwrap(),
            ),
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    // Signed in through the identity provider, the key is no device of the
    // organization.
    let (authorization, approval) = harness.device_grant(&paper.key, "alice").await;
    harness.approve(&approval, "approve").await;
    let response: TokenResponse = harness
        .poll(&paper.key, &authorization.device_code)
        .await
        .ok();
    assert_eq!(response.user, Some(alice.user()));
    let person = harness.client(paper.key.clone(), response);
    person
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");
    let log = log_of(&person, org).await;
    let phone = harness.member("alice").await;
    phone.enroll(org).await.ok::<Value>();
    let entry = next_entry(
        &log,
        paper.record.id,
        harness.now(),
        Body::DeviceAdd {
            device: phone.record.clone(),
        },
    );
    person
        .post(
            &format!("/v1/orgs/{org}/log"),
            &Append {
                entry: seal_entry(&entry, &paper.key).unwrap(),
            },
        )
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");
}

#[tokio::test]
async fn paper_devices_come_only_from_an_admins_own_session() {
    let harness = Harness::start().await;
    let (alice, bob, org, paper) = organization(&harness).await;
    // A member cannot hold one.
    let mut sheet = paper.record.clone();
    sheet.id = Id::random();
    sheet.user = bob.user();
    sheet.signing_key = Fixed(SigningKey::generate(&mut OsRng).verifying_key().to_bytes());
    bob.append(org, Body::DeviceAdd { device: sheet })
        .await
        .expect(StatusCode::BAD_REQUEST, "rejected");
    // A paper device does not add another one.
    let client = paper_client(&harness, &paper).await;
    let mut another = paper.record.clone();
    another.id = Id::random();
    another.signing_key = Fixed(SigningKey::generate(&mut OsRng).verifying_key().to_bytes());
    paper_append(
        &harness,
        &client,
        &paper,
        org,
        Body::DeviceAdd { device: another },
    )
    .await
    .expect(StatusCode::FORBIDDEN, "forbidden");
    // Its keys never enroll through a sign-in.
    let phone = harness.member("alice").await;
    let mut record = phone.record.clone();
    record.protection = Some(Protection::Paper);
    phone
        .client
        .post(
            &format!("/v1/orgs/{org}/enrollments"),
            &json!({
                "id": record.id,
                "kind": "age",
                "recipient": record.recipient,
                "label": "paper",
                "protection": "paper",
            }),
        )
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let _ = alice;
}

#[tokio::test]
async fn a_paper_session_reaches_no_other_organization() {
    let harness = Harness::start().await;
    let (alice, _, org, paper) = organization(&harness).await;
    let other = harness.org(&alice, Settings::default()).await;
    let client = paper_client(&harness, &paper).await;
    log_of(&client, org).await;
    client
        .get(&format!("/v1/orgs/{other}/log"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}
