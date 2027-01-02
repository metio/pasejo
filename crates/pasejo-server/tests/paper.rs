// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paper devices: an admin adds one from their own device, it signs in by
//! signing a server challenge, approves a new device of its user after the
//! others are lost, and is refused everything else.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::passkeys::{self, Algorithm, Authenticator};
use common::{Client, Harness, Member, Reply};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Append, Appended, Enrollment, Enrollments, LogPage, PaperChallenge, TokenRequest, TokenResponse,
};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::envelope::{Context, Envelope, TokenClaim};
use pasejo_protocol::log::{Body, OrgLog, RoleChange, Settings, next_entry, seal_entry};
use pasejo_protocol::policy::Protection;
use pasejo_server::audit;
use pasejo_server_core::storage::Directory;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// A paper device's keys and record.
struct Paper {
    key: CompositeKey,
    record: DeviceRecord,
}

/// Has `admin` add a paper device of their own to `org`.
async fn add_paper(admin: &Member, org: Id) -> Paper {
    let key = CompositeKey::generate();
    let record = DeviceRecord {
        id: Id::random(),
        user: admin.user(),
        kind: DeviceKind::Age,
        recipient: age::x25519::Identity::generate().to_public().to_string(),
        signing_key: key.public_key(),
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

async fn sign_in(harness: &Harness, key: &CompositeKey) -> Reply {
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
    let stranger = CompositeKey::generate();
    let mut record = alice.record.clone();
    record.id = Id::random();
    record.signing_key = stranger.public_key();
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
    let forger = CompositeKey::generate();
    let claim = Envelope::seal(
        Context::Token,
        &TokenClaim {
            purpose: "paper".into(),
            value: challenge.clone(),
            signing_key: paper.key.public_key(),
            time: harness.now(),
            org: None,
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
    sheet.signing_key = CompositeKey::generate().public_key();
    bob.append(org, Body::DeviceAdd { device: sheet })
        .await
        .expect(StatusCode::BAD_REQUEST, "rejected");
    // A paper device does not add another one.
    let client = paper_client(&harness, &paper).await;
    let mut another = paper.record.clone();
    another.id = Id::random();
    another.signing_key = CompositeKey::generate().public_key();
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

/// `pasejo_client::paper` against the real server.
mod shared_session {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use axum::response::IntoResponse as _;
    use common::Options;
    use pasejo_client::keys::KeyRing;
    use pasejo_client::paper::{PaperError, PaperKey, PaperSession};
    use pasejo_client::tls::KeyExchange;
    use pasejo_client::{Clock, DeviceIdentity, Error, Session, Unavailable};
    use pasejo_protocol::api::{ClientKind, ErrorBody, ErrorCode};
    use pasejo_protocol::attestation::testing::{Authority, Description, LeafKey};
    use pasejo_protocol::attestation::{BootState, DeviceAttestation, hex};
    use pasejo_protocol::device::agreement_key;
    use pasejo_protocol::log::PolicySetting;
    use pasejo_protocol::policy::{CalVer, ClientFacts, Policy, Scope};

    use super::*;

    fn sync<T>(work: impl FnOnce() -> T) -> T {
        tokio::task::block_in_place(work)
    }

    fn clock(harness: &Harness) -> Clock {
        let clock = Arc::clone(&harness.state.clock);
        Arc::new(move || clock.now())
    }

    /// The blocking client of `member`'s device and session.
    fn client_of(harness: &Harness, member: &Member) -> pasejo_client::Client {
        let device = DeviceIdentity {
            id: member.record.id,
            signer: Arc::new(member.client.key.clone()),
            kind: member.record.kind,
            recipient: member.record.recipient.clone(),
            label: member.record.label.clone(),
            protection: member.record.protection,
            attestation: member.record.attestation.clone(),
        };
        let mut client = pasejo_client::Client::new(
            &harness.url,
            device,
            clock(harness),
            Duration::from_secs(20),
        );
        client.set_session(Some(Session {
            token: member.client.token.clone().into(),
            expires: harness.now() + 3_600_000,
            user: member.client.user,
        }));
        client
    }

    fn open(harness: &Harness, key: &PaperKey) -> Result<PaperSession, PaperError> {
        sync(|| {
            let key = PaperKey::parse(&key.to_text()?)?;
            let client = key.client(
                clock(harness),
                Duration::from_secs(20),
                &[],
                &KeyExchange::Classic,
                ClientKind::Cli,
            );
            PaperSession::open(key, client)
        })
    }

    /// Alice's organization with one store, whose keys her paper device
    /// holds.
    struct Recovery {
        harness: Harness,
        alice: Member,
        client: pasejo_client::Client,
        log: OrgLog,
        ring: KeyRing,
        key: PaperKey,
    }

    impl Recovery {
        async fn start(options: Options) -> Self {
            let harness = Harness::start_with(options).await;
            let mut alice = harness.member("alice").await;
            alice.record.protection = Some(Protection::Hardware);
            let org = harness.org(&alice, Settings::default()).await;
            let client = client_of(&harness, &alice);
            let (log, ring, key) = sync(|| {
                let mut log = client.fetch_log(org, None, None).unwrap();
                let facts = ClientFacts {
                    kind: ClientKind::Cli,
                    version: CalVer(9999, 1, 1),
                    protection: Protection::Hardware,
                    machine: false,
                };
                let ring = client
                    .create_store(&mut log, &Policy::default(), facts, "team")
                    .unwrap()
                    .ring;
                let (key, record) = PaperKey::generate(&harness.url, &log, alice.user(), "paper");
                assert_eq!(client.paper_exclusion(&log, &record).unwrap(), None);
                client
                    .append_fresh(
                        &mut log,
                        Body::DeviceAdd {
                            device: record.clone(),
                        },
                    )
                    .unwrap();
                let handover = client.hand_over(&log, alice.user(), record.id, &alice.identities());
                assert_eq!(handover.wrapped, [ring.store]);
                assert!(handover.missed.is_empty() && !handover.excluded);
                (log, ring, key)
            });
            Self {
                harness,
                alice,
                client,
                log,
                ring,
                key,
            }
        }

        fn org(&self) -> Id {
            self.log.state().org
        }

        async fn set(&self, key: &str, scope: Scope, value: Value) {
            self.alice
                .append(self.org(), policy(key, scope, value))
                .await
                .ok::<Appended>();
        }

        /// A new device of alice's that waits for approval, changed by
        /// `prepare` before it enrolls.
        async fn waiting(&self, prepare: impl FnOnce(&Harness, &mut Member)) -> Member {
            let mut phone = self.harness.member("alice").await;
            phone.record.protection = Some(Protection::Hardware);
            prepare(&self.harness, &mut phone);
            phone.enroll(self.org()).await.ok::<Value>();
            phone
        }
    }

    fn policy(key: &str, scope: Scope, value: Value) -> Body {
        Body::OrgPolicy {
            set: [(key.to_owned(), PolicySetting { scope, value })].into(),
            unset: Default::default(),
        }
    }

    /// An attestation of `member`'s device keys, as `description` says.
    fn attest(
        authority: &Authority,
        harness: &Harness,
        member: &Member,
        description: &Description,
    ) -> DeviceAttestation {
        const DAY: u64 = 86_400;
        let now = harness.now() / 1000;
        let signing = member.record.signing_key.ecdsa_half().unwrap();
        let agreement = agreement_key(member.record.kind, &member.record.recipient).unwrap();
        let chain = |key| authority.chain(key, description, now - DAY, now + DAY);
        DeviceAttestation {
            platform: "android".into(),
            signing: chain(LeafKey::P384(signing.try_into().unwrap())),
            agreement: chain(LeafKey::X25519(agreement)),
        }
    }

    /// The policy key the server's `error` names.
    fn policy_of(error: &PaperError) -> Option<&str> {
        match error {
            PaperError::Client(Error::Api {
                code: Some(ErrorCode::Policy),
                policy,
                ..
            }) => policy.as_deref(),
            _ => None,
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_approves_the_confirmed_device_and_revokes_the_lost_one() {
        let recovery = Recovery::start(Options::default()).await;
        let org = recovery.org();
        let phone = recovery.waiting(|_, _| ()).await;
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        assert_eq!(session.key().device, recovery.key.device);
        let pending = sync(|| session.pending()).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].device, phone.record);

        let entries = recovery.alice.log(org).await.entries().len();
        let error = sync(|| session.approve(phone.record.id, "0000-0000-0000-0000")).unwrap_err();
        assert!(
            matches!(
                &error,
                PaperError::Unconfirmed { device, fingerprint }
                    if *device == phone.record.id && *fingerprint == phone.record.fingerprint()
            ),
            "{error}"
        );
        let absent = Id::random();
        let error = sync(|| session.approve(absent, "")).unwrap_err();
        assert!(matches!(error, PaperError::UnknownDevice(id) if id == absent));
        assert_eq!(recovery.alice.log(org).await.entries().len(), entries);

        let handover =
            sync(|| session.approve(phone.record.id, &phone.record.approval_code())).unwrap();
        assert_eq!(handover.wrapped, [recovery.ring.store]);
        assert!(handover.missed.is_empty() && !handover.excluded);
        let opened = sync(|| {
            client_of(&recovery.harness, &phone).keys(
                session.log(),
                recovery.ring.store,
                &phone.identities(),
            )
        })
        .unwrap();
        assert_eq!(opened.current(), recovery.ring.current());

        sync(|| session.revoke(recovery.alice.record.id)).unwrap();
        let error = sync(|| session.revoke(recovery.alice.record.id)).unwrap_err();
        assert!(matches!(error, PaperError::UnknownDevice(_)), "{error}");
        sync(|| session.close());
        let log = phone.log(org).await;
        assert!(log.state().active_device(phone.record.id).is_some());
        assert!(
            log.state()
                .active_device(recovery.alice.record.id)
                .is_none()
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_leaves_other_peoples_devices_alone() {
        let recovery = Recovery::start(Options::default()).await;
        let org = recovery.org();
        let bob = recovery.harness.member("bob").await;
        recovery
            .harness
            .join(&recovery.alice, &bob, org, RoleChange::Member)
            .await;
        let laptop = recovery.harness.member("bob").await;
        laptop.enroll(org).await.ok::<Value>();
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        assert!(sync(|| session.pending()).unwrap().is_empty());
        let code = laptop.record.approval_code();
        assert!(sync(|| session.approve(laptop.record.id, &code)).is_err());
        let error = sync(|| session.revoke(bob.record.id)).unwrap_err();
        assert!(matches!(error, PaperError::OtherUser(id) if id == bob.record.id));
        let log = recovery.alice.log(org).await;
        assert!(log.state().active_device(bob.record.id).is_some());
        assert!(log.state().active_device(laptop.record.id).is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_opens_only_for_the_active_device_the_key_describes() {
        let mut recovery = Recovery::start(Options::default()).await;
        let logouts = async |harness: &Harness| {
            audit::events(
                &harness.state,
                &pasejo_server_core::audit::account_chain(recovery.alice.user()),
                0,
                1000,
            )
            .await
            .unwrap()
            .iter()
            .filter(|event| event.action == "auth.logout")
            .count()
        };
        // A key the log contradicts leaves no session behind.
        let before = logouts(&recovery.harness).await;
        let mut other = PaperKey::parse(&recovery.key.to_text().unwrap())
            .ok()
            .unwrap();
        other.user = Id::random();
        let error = open(&recovery.harness, &other).err().unwrap();
        assert!(matches!(error, PaperError::Inactive { .. }), "{error}");
        assert_eq!(logouts(&recovery.harness).await, before + 1);

        let device = recovery.key.device;
        sync(|| {
            recovery
                .client
                .append_fresh(&mut recovery.log, Body::DeviceRevoke { device })
        })
        .unwrap();
        let error = open(&recovery.harness, &recovery.key).err().unwrap();
        assert!(
            matches!(&error, PaperError::Client(error) if error.is(ErrorCode::Unauthorized)),
            "{error}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_server_refuses_a_device_without_the_required_attestation() {
        let recovery = Recovery::start(Options::default()).await;
        let phone = recovery.waiting(|_, _| ()).await;
        recovery
            .set("attestation_required", Scope::Server, json!("hardware"))
            .await;
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        let fingerprint = phone.record.fingerprint();
        let error = sync(|| session.approve(phone.record.id, &fingerprint)).unwrap_err();
        assert_eq!(policy_of(&error), Some("attestation_required"), "{error}");
    }

    /// The client knows neither the boot keys of the operator nor every
    /// root the server trusts, so its own check would refuse this device.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_only_the_server_can_judge_is_approved() {
        let authority = Authority::new();
        let boot_key = [9u8; 32];
        let recovery = Recovery::start(Options {
            attestation: Some(authority.anchors()),
            extra: format!(
                "[policy]\nattestation_boot_keys = [\"{}\"]\n",
                hex(&boot_key)
            ),
            ..Options::default()
        })
        .await;
        recovery
            .set(
                "attestation_required",
                Scope::Server,
                json!("verified_boot"),
            )
            .await;
        let phone = recovery
            .waiting(|harness, phone| {
                let self_signed = Description {
                    boot: Some((boot_key.to_vec(), true, BootState::SelfSigned)),
                    ..Description::verified()
                };
                phone.record.attestation = Some(attest(&authority, harness, phone, &self_signed));
            })
            .await;
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        recovery
            .client
            .attestation_shortfall(session.log().state(), &phone.record)
            .unwrap_err();
        let fingerprint = phone.record.fingerprint();
        let handover = sync(|| session.approve(phone.record.id, &fingerprint)).unwrap();
        assert_eq!(handover.wrapped, [recovery.ring.store]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_paper_device_a_policy_excludes_hands_over_keys_until_the_store_rotates() {
        let mut recovery = Recovery::start(Options::default()).await;
        let store = recovery.ring.store;
        recovery
            .set("key_protection", Scope::Client, json!("verified"))
            .await;
        let phone = recovery.waiting(|_, _| ()).await;
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        let fingerprint = phone.record.fingerprint();
        let handover = sync(|| session.approve(phone.record.id, &fingerprint)).unwrap();
        assert_eq!(handover.wrapped, [store]);
        assert!(handover.missed.is_empty() && handover.excluded);

        let org = recovery.org();
        sync(|| {
            recovery.log = recovery
                .client
                .fetch_log(org, Some(recovery.log.clone()), None)
                .unwrap();
            recovery
                .client
                .start_epoch(&mut recovery.log, store, Some(&recovery.ring))
                .unwrap();
        });
        let tablet = recovery.waiting(|_, _| ()).await;
        let fingerprint = tablet.record.fingerprint();
        let handover = sync(|| session.approve(tablet.record.id, &fingerprint)).unwrap();
        assert!(handover.wrapped.is_empty() && handover.excluded);
        assert!(
            matches!(
                handover.missed.as_slice(),
                [(missed, Error::Unavailable(Unavailable::NoWrapping))] if *missed == store
            ),
            "{:?}",
            handover.missed
        );
        let log = recovery.alice.log(org).await;
        assert!(log.state().active_device(tablet.record.id).is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn it_needs_no_server_information_to_change_devices() {
        let failing = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&failing);
        let recovery = Recovery::start(Options {
            wrap: Some(Arc::new(move |router: axum::Router| {
                let flag = Arc::clone(&flag);
                router.layer(axum::middleware::from_fn(
                    move |request: axum::extract::Request, next: axum::middleware::Next| {
                        let failing =
                            flag.load(Ordering::SeqCst) && request.uri().path() == "/v1/server";
                        async move {
                            if failing {
                                StatusCode::SERVICE_UNAVAILABLE.into_response()
                            } else {
                                next.run(request).await
                            }
                        }
                    },
                ))
            })),
            ..Options::default()
        })
        .await;
        let phone = recovery.waiting(|_, _| ()).await;
        failing.store(true, Ordering::SeqCst);
        let mut session = open(&recovery.harness, &recovery.key).unwrap();
        sync(|| session.revoke(recovery.alice.record.id)).unwrap();
        // Without the operator's policy no key may be wrapped, which leaves
        // the approval standing.
        let fingerprint = phone.record.fingerprint();
        let handover = sync(|| session.approve(phone.record.id, &fingerprint)).unwrap();
        assert!(handover.wrapped.is_empty() && !handover.excluded);
        assert_eq!(handover.missed.len(), 1);
        let log = phone.log(recovery.org()).await;
        assert!(
            log.state()
                .active_device(recovery.alice.record.id)
                .is_none()
        );
        assert!(log.state().active_device(phone.record.id).is_some());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_exclusion_agrees_with_the_server_in_either_layer() {
        let cases = [
            (None, None),
            (Some(("key_protection", Scope::Client, "any")), None),
            (
                Some(("key_protection", Scope::Client, "verified")),
                Some("key_protection"),
            ),
            (
                Some(("key_protection", Scope::Client, "hardware")),
                Some("key_protection"),
            ),
            (Some(("attestation_required", Scope::Server, "none")), None),
            (
                Some(("attestation_required", Scope::Server, "hardware")),
                Some("attestation_required"),
            ),
            (
                Some(("attestation_required", Scope::Server, "verified_boot")),
                Some("attestation_required"),
            ),
        ];
        let authority = Authority::new();
        for (setting, expected) in cases {
            for by_operator in [false, true] {
                let operator = setting
                    .filter(|_| by_operator)
                    .map(|(key, _, value)| format!("[policy]\n{key} = \"{value}\"\n"));
                let harness = Harness::start_with(Options {
                    attestation: Some(authority.anchors()),
                    extra: operator.unwrap_or_default(),
                    ..Options::default()
                })
                .await;
                let mut alice = harness.member("alice").await;
                alice.record.protection = Some(Protection::Hardware);
                alice.record.attestation = Some(attest(
                    &authority,
                    &harness,
                    &alice,
                    &Description::verified(),
                ));
                let org = harness.org(&alice, Settings::default()).await;
                if let Some((key, scope, value)) = setting.filter(|_| !by_operator) {
                    alice
                        .append(org, policy(key, scope, json!(value)))
                        .await
                        .ok::<Appended>();
                }
                let log = alice.log(org).await;
                let (_, record) = PaperKey::generate(&harness.url, &log, alice.user(), "paper");
                let client = client_of(&harness, &alice);
                let excluded = sync(|| client.paper_exclusion(&log, &record)).unwrap();
                let context = format!("{setting:?} by the operator: {by_operator}");
                assert_eq!(excluded, expected, "{context}");
                let reply = alice.append(org, Body::DeviceAdd { device: record }).await;
                if let Some(key) = expected {
                    reply.expect(StatusCode::FORBIDDEN, "policy");
                    let body: ErrorBody = reply.json();
                    assert_eq!(body.policy.as_deref(), Some(key), "{context}");
                } else {
                    reply.ok::<Appended>();
                }
            }
        }
    }
}
