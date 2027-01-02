// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The apps' Rust core, `pasejo-mobile`, against the real server: sign-in
//! through the system browser, enrollment, unlocking, reads, autofill,
//! writes, the plan refusals and the checks that refuse what a dishonest
//! server returns.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use age::secrecy::ExposeSecret as _;
use base64::Engine as _;
use common::faults::{Fault, Faults};
use common::passkeys::{Algorithm, Authenticator};
use common::phones::{
    Laptop, Phone, REDIRECT, approve, classic_phone, laptop, phone, sign_in, split_identity,
    stranger, sync,
};
use common::{Harness, NewStore};
use pasejo_client::store::{Changes, Kind};
use pasejo_mobile::{
    AdminRefusal, AppRequest, AuditFailure, AuditRefusal, ChangeOutcome, Device, DeviceSigner,
    DeviceTier, DomainVerifier, EmergencyRefusal, Enrollment, FileStores, FillRequest, Founding,
    FoundingRefusal, FoundingRequestState, InvalidReason, KeyAgreement, MobileError, OrgChange,
    OrgRole, OrgStatus, PasskeyClient, PasskeyRefusal, PasskeySignUp, PendingPasskeySignUp,
    PlanRefusal, PolicyDenial, PolicyEntry, PolicyReason, PolicySource, PolicyValue,
    RecoveryRefusal, RoleChoice, SaveOutcome, ServerStatus, SettingsChange, SettingsNotice,
    StoreRef, TransferEntry, TransferMode, TransferOutcome, TransferRefusal, TransferRequest,
    VerifiedOrg, WriteRefusal, autofill_secret, generate_mlkem_seed, generate_secret,
    software_agreement, xwing_attestation_challenge,
};
use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::attestation::testing::{Authority, Description, LeafKey};
use pasejo_protocol::device::org_fingerprint;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::log::{Body, OrgLog, Principal, RoleChange, Settings, StoreRoleChange};
use pasejo_protocol::passkey::ML_DSA_87;
use pasejo_protocol::policy::Policy;
use pasejo_protocol::store::{ObjectPlain, OtpParams};
use pasejo_server_core::auth::SessionKind;
use pasejo_server_core::plans::{PlanRecord, READ_ONLY_FOR, Status};
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::storage::{AccountStorage, Directory, MemberStorage};
use reqwest::StatusCode;

const CERT: &str = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5";

fn totp() -> OtpParams {
    OtpParams {
        secret: "JBSWY3DPEHPK3PXP".into(),
        otp_type: "totp".into(),
        algorithm: "sha1".into(),
        digits: 6,
        period: 30,
        counter: 0,
        skew: 1,
    }
}

/// Alice's laptop founds an organization with one store, and her phone
/// signs in, enrolls, is approved and receives the store's keys.
struct World {
    harness: Harness,
    alice: Laptop,
    log: OrgLog,
    org: Id,
    store: Id,
    phone: Phone,
}

async fn world() -> World {
    world_with(common::Options::default()).await
}

async fn world_with(options: common::Options) -> World {
    let harness = Harness::start_with(options).await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "Work")).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert(
        "example".into(),
        Some("hunter2\nurl: https://example.com\nuser: alice".into()),
    );
    changes.secrets.insert(
        "login".into(),
        Some("pw2\nurl: https://login.example.com\nuser: alice2".into()),
    );
    changes.secrets.insert(
        "mail".into(),
        Some(format!(
            "mailpw\nurl: androidapp://com.example.mail\nandroid-cert: {CERT}\nuser: bob"
        )),
    );
    changes.secrets.insert(
        "webmail".into(),
        Some("webpw\nurl: androidapp://com.example.webmail\nurl: https://login.webmail.net\nuser: carol".into()),
    );
    changes.secrets.insert(
        "hidden".into(),
        Some("nope\nurl: https://example.com\npasejo-fill: never".into()),
    );
    changes.otp.insert("example".into(), Some(totp()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();

    let phone = phone(&harness);
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(&harness, &phone, "alice").await;
    let genesis = log.genesis_hash().to_string();
    let enrollment = sync(|| phone.device.join(org.to_string(), genesis)).unwrap();
    assert!(enrollment.pending && !enrollment.active);
    approve(&alice, &mut log, &phone);
    World {
        store: ring.store,
        harness,
        alice,
        log,
        org,
        phone,
    }
}

fn web(domain: &str) -> FillRequest {
    FillRequest {
        domains: vec![domain.into()],
        web_scheme: Some("https".into()),
        app: None,
    }
}

fn app(package: &str, certificate: &str) -> FillRequest {
    FillRequest {
        domains: vec![],
        web_scheme: None,
        app: Some(AppRequest {
            package: package.into(),
            certificates: vec![certificate.into()],
        }),
    }
}

fn audited(world: &World, action: &str) -> usize {
    let device = world.phone.device.device_id();
    sync(|| world.alice.client.audit_events(world.org, 0))
        .unwrap()
        .iter()
        .filter(|event| {
            event.action == action
                && event.actor_device.map(|id| id.to_string()) == Some(device.clone())
        })
        .count()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_signs_in_enrolls_and_reads_its_stores() {
    let w = world().await;
    let phone = &w.phone.device;
    assert!(phone.signed_in());
    let info = sync(|| phone.refresh()).unwrap();
    assert_eq!(info.name, "Acme");
    assert!(info.active);
    assert!(!info.offline_reads);
    assert_eq!(
        sync(|| phone.enrollment()).unwrap(),
        pasejo_mobile::Enrollment {
            pending: false,
            active: true
        }
    );

    let stores = sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].id, w.store.to_string());
    assert_eq!(stores[0].label, "Work");
    assert_eq!(
        stores[0].secrets,
        ["example", "hidden", "login", "mail", "webmail"]
    );
    assert_eq!(stores[0].otp, ["example"]);
    assert!(phone.unlocked());
    assert_eq!(phone.stores(), stores);

    let text = sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    assert_eq!(text, b"hunter2\nurl: https://example.com\nuser: alice");
    let code = sync(|| phone.totp(w.store.to_string(), "example".into())).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!((1..=30).contains(&code.remaining_seconds));
    assert_eq!(audited(&w, "object.read"), 2);

    assert_eq!(
        sync(|| phone.reveal(w.store.to_string(), "missing".into())).err(),
        Some(MobileError::NotFound)
    );
    assert_eq!(
        sync(|| phone.reveal(Id::random().to_string(), "example".into())).err(),
        Some(MobileError::NotFound)
    );

    phone.lock();
    assert!(!phone.unlocked());
    assert!(sync(|| phone.reveal(w.store.to_string(), "example".into())).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn autofill_queries_without_reading_values_and_fills_one_match() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let reads = audited(&w, "object.read");

    let result = sync(|| phone.query(web("example.com"), None)).unwrap();
    let names: Vec<&str> = result.matches.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["example", "login"]);
    assert!(result.matches[0].exact && !result.matches[1].exact);
    assert_eq!(result.matches[0].username, "alice");
    assert_eq!(result.matches[0].store_label, "Work");
    assert!(result.lookalikes.is_empty());
    assert_eq!(audited(&w, "object.read"), reads, "a query reads no value");
    assert!(audited(&w, "lookup.read") >= 1);

    let credential =
        sync(|| phone.fill(web("example.com"), w.store.to_string(), "example".into())).unwrap();
    assert_eq!(
        (credential.username.as_str(), credential.password.as_slice()),
        ("alice", b"hunter2".as_slice())
    );
    assert_eq!(credential.totp.as_deref().map(<[u8]>::len), Some(6));

    // A registrable-domain match fills without the TOTP code.
    let login =
        sync(|| phone.fill(web("example.com"), w.store.to_string(), "login".into())).unwrap();
    assert_eq!(login.password, b"pw2");
    assert_eq!(login.totp, None);

    // A secret that does not match the request is never released, and
    // neither is one that hides from autofill.
    for (domain, name) in [
        ("attacker.com", "example"),
        ("example.com", "hidden"),
        ("example.com", "mail"),
    ] {
        assert_eq!(
            sync(|| phone.fill(web(domain), w.store.to_string(), name.into())).err(),
            Some(MobileError::NotFound),
            "{domain} {name}"
        );
    }

    let lookalike = sync(|| phone.query(web("examp1e.com"), None)).unwrap();
    assert!(lookalike.matches.is_empty());
    assert_eq!(lookalike.lookalikes, ["example.com"]);

    // A page reached over plain text receives none of the credentials
    // stored for https, neither listed nor filled.
    let plain = FillRequest {
        web_scheme: Some("http".into()),
        ..web("example.com")
    };
    let refused = sync(|| phone.query(plain.clone(), None)).unwrap();
    assert!(refused.matches.is_empty(), "{:?}", refused.matches);
    for name in ["example", "login"] {
        assert_eq!(
            sync(|| phone.fill(plain.clone(), w.store.to_string(), name.into())).err(),
            Some(MobileError::NotFound),
            "{name}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn apps_fill_only_with_their_pinned_certificate() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let result = sync(|| phone.query(app("com.example.mail", CERT), None)).unwrap();
    let names: Vec<&str> = result.matches.iter().map(|m| m.name.as_str()).collect();
    assert_eq!(names, ["mail"]);
    let credential = sync(|| {
        phone.fill(
            app("com.example.mail", &CERT.replace(':', "").to_lowercase()),
            w.store.to_string(),
            "mail".into(),
        )
    })
    .unwrap();
    assert_eq!(
        (credential.username.as_str(), credential.password.as_slice()),
        ("bob", b"mailpw".as_slice())
    );

    let forged = "AB".repeat(32);
    assert!(
        sync(|| phone.query(app("com.example.mail", &forged), None))
            .unwrap()
            .matches
            .is_empty()
    );
    assert_eq!(
        sync(|| phone.fill(
            app("com.example.mail", &forged),
            w.store.to_string(),
            "mail".into()
        ))
        .err(),
        Some(MobileError::NotFound)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_state_restores_the_signed_in_device() {
    let w = world().await;
    let state = w.phone.device.state();
    assert!(!state.contains("hunter2"));
    let restored = Device::restore(state, Arc::clone(&w.phone.signer), vec![]).unwrap();
    assert!(restored.signed_in());
    assert_eq!(restored.organization(), Some(w.org.to_string()));
    assert!(sync(|| restored.refresh()).unwrap().active);
    sync(|| restored.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(
        sync(|| restored.reveal(w.store.to_string(), "example".into())).unwrap(),
        b"hunter2\nurl: https://example.com\nuser: alice"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_ends_the_session_on_the_server() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let state = phone.state();
    sync(|| phone.sign_out()).unwrap();
    assert!(!phone.signed_in());
    assert!(!phone.unlocked());
    assert_eq!(
        sync(|| phone.refresh()).err(),
        Some(MobileError::NotSignedIn)
    );
    // The token in a copy of the old state no longer works either.
    let copy = Device::restore(state, Arc::clone(&w.phone.signer), vec![]).unwrap();
    assert_eq!(
        sync(|| copy.refresh()).err(),
        Some(MobileError::NotSignedIn)
    );
}

/// A hardware-backed identity accepts agreements only for a short window
/// after the person authenticated, so unlocking opens every store's keys
/// before it fetches any index: in the server's audit trail, each keys read
/// of the phone comes before its first index read.
#[tokio::test(flavor = "multi_thread")]
async fn unlocking_opens_every_stores_keys_before_fetching_indexes() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    for label in ["Work", "Home", "Club"] {
        sync(|| alice.client.new_store(&mut log, label)).unwrap();
    }
    let phone = phone(&harness);
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(&harness, &phone, "alice").await;
    let genesis = log.genesis_hash().to_string();
    sync(|| phone.device.join(org.to_string(), genesis)).unwrap();
    approve(&alice, &mut log, &phone);

    let stores = sync(|| phone.device.unlock(Arc::clone(&phone.identity))).unwrap();
    assert_eq!(stores.len(), 3);
    let device = phone.device.device_id();
    let reads: Vec<String> = sync(|| alice.client.audit_events(org, 0))
        .unwrap()
        .into_iter()
        .filter(|event| event.actor_device.map(|id| id.to_string()) == Some(device.clone()))
        .map(|event| event.action)
        .filter(|action| action == "keys.read" || action == "index.read")
        .collect();
    let first_index = reads
        .iter()
        .position(|action| action == "index.read")
        .unwrap();
    assert_eq!(
        reads.iter().filter(|action| *action == "keys.read").count(),
        3,
        "{reads:?}"
    );
    assert!(
        reads[first_index..]
            .iter()
            .all(|action| action == "index.read"),
        "{reads:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn another_identity_cannot_unlock() {
    let w = world().await;
    let stranger = stranger();
    let error = sync(|| w.phone.device.unlock(stranger)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    assert!(!w.phone.device.unlocked());
}

struct Refusing(Vec<u8>);

impl KeyAgreement for Refusing {
    fn public_key(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn agree(&self, _share: Vec<u8>) -> Result<Vec<u8>, MobileError> {
        Err(MobileError::Key {
            reason: "authentication required".into(),
        })
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_that_refuses_reports_why() {
    let w = world().await;
    let refusing = split_identity(
        Arc::new(Refusing(w.phone.agreement.public_key())),
        w.phone.mlkem_seed.clone(),
    );
    let error = sync(|| w.phone.device.unlock(refusing)).unwrap_err();
    assert_eq!(
        error,
        MobileError::Key {
            reason: "authentication required".into()
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_device_cannot_unlock() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let phone = phone(&harness);
    sign_in(&harness, &phone, "alice").await;
    sync(|| {
        phone
            .device
            .join(org.to_string(), log.genesis_hash().to_string())
    })
    .unwrap();
    // Joining again keeps the pending enrollment.
    let again = sync(|| {
        phone
            .device
            .join(org.to_string(), log.genesis_hash().to_string())
    })
    .unwrap();
    assert!(again.pending);
    assert!(!sync(|| phone.device.refresh()).unwrap().active);
    assert!(matches!(
        sync(|| phone.device.unlock(Arc::clone(&phone.identity))),
        Err(MobileError::Invalid {
            reason: InvalidReason::NotApproved
        })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn another_organizations_genesis_is_refused() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let phone = phone(&harness);
    sign_in(&harness, &phone, "alice").await;
    assert_eq!(
        sync(|| phone.device.join(org.to_string(), b64(&[7; 32]))),
        mismatch()
    );
    assert_eq!(phone.device.organization(), None);
    let genesis = log.genesis_hash().to_string();
    sync(|| phone.device.join(org.to_string(), genesis.clone())).unwrap();
    // The device stays pinned to what it joined.
    assert_eq!(
        sync(|| phone.device.join(Id::random().to_string(), genesis)),
        Err(invalid(InvalidReason::OtherOrganization))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_checkpoint_key_is_refused() {
    let harness = Harness::start().await;
    let phone = phone(&harness);
    let error = sync(|| phone.device.connect(Some(b64(&[1; 32])))).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    let info = sync(|| phone.device.connect(None)).unwrap();
    // Once pinned, a different managed key does not replace the pin.
    assert!(sync(|| phone.device.connect(Some(b64(&[1; 32])))).is_err());
    assert_eq!(sync(|| phone.device.connect(None)).unwrap(), info);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sign_in_survives_the_app_being_ended_while_the_browser_is_open() {
    let harness = Harness::start().await;
    let phone = phone(&harness);
    let url = phone.device.start_sign_in(REDIRECT.into());
    let state = phone.device.state();
    drop(phone.device);
    let restored = Device::restore(state, Arc::clone(&phone.signer), vec![]).unwrap();
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let redirect = harness.follow_to_callback(&url).await.location().unwrap();
    sync(|| restored.finish_sign_in(redirect)).unwrap();
    assert!(restored.signed_in());
    assert!(!restored.state().contains("verifier"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_foreign_redirect_leaves_the_sign_in_pending() {
    let harness = Harness::start().await;
    let phone = phone(&harness);
    let url = phone.device.start_sign_in(REDIRECT.into());
    let foreign = format!("{REDIRECT}?code=forged&state=forged");
    let error = sync(|| phone.device.finish_sign_in(foreign)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let redirect = harness.follow_to_callback(&url).await.location().unwrap();
    sync(|| phone.device.finish_sign_in(redirect)).unwrap();
    assert!(phone.device.signed_in());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_of_another_sign_in_is_refused() {
    let harness = Harness::start().await;
    let phone = phone(&harness);
    let first = phone.device.start_sign_in(REDIRECT.into());
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let redirect = harness.follow_to_callback(&first).await.location().unwrap();
    let _second = phone.device.start_sign_in(REDIRECT.into());
    let error = sync(|| phone.device.finish_sign_in(redirect)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    assert!(!phone.device.signed_in());
}

/// Alice founds an organization from a laptop on a server that signs in
/// with passkeys only, then signs her phone in through the app flow with
/// the same passkey, enrolls it and opens the store.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_signs_in_with_a_passkey_on_a_passkey_only_server() {
    let harness = Harness::start_with(common::passkeys::options()).await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let alice = passkey_laptop(&harness, &mut authenticator).await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "Work")).unwrap();
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("example".into(), Some("hunter2\nuser: alice".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();

    let phone = phone(&harness);
    let info = sync(|| phone.device.connect(None)).unwrap();
    assert!(info.passkeys && !info.oidc, "{info:?}");
    let url = phone.device.start_sign_in(REDIRECT.into());
    let flow = harness.passkey_flow(&url).await;
    let finished: serde_json::Value = harness
        .passkey_sign_in(&mut authenticator, Some(&flow))
        .await
        .ok();
    let redirect = finished["next"]["redirect"]["location"]
        .as_str()
        .unwrap_or_else(|| panic!("no redirect in {finished}"))
        .to_owned();
    assert!(redirect.starts_with(REDIRECT), "{redirect}");
    sync(|| phone.device.finish_sign_in(redirect)).unwrap();
    assert!(phone.device.signed_in());

    let genesis = log.genesis_hash().to_string();
    let enrollment = sync(|| phone.device.join(org.to_string(), genesis)).unwrap();
    assert!(enrollment.pending && !enrollment.active);
    approve(&alice, &mut log, &phone);
    sync(|| phone.device.unlock(Arc::clone(&phone.identity))).unwrap();
    let store = phone.device.stores()[0].id.clone();
    let value = sync(|| phone.device.reveal(store, "example".into())).unwrap();
    assert!(value.starts_with(b"hunter2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_provider_server_reports_no_passkeys() {
    let harness = Harness::start().await;
    let info = sync(|| phone(&harness).device.connect(None)).unwrap();
    assert!(info.oidc && !info.passkeys, "{info:?}");
}

/// A laptop signed in through the device grant, signing up with a new
/// passkey of `authenticator`.
async fn passkey_laptop(harness: &Harness, authenticator: &mut Authenticator) -> Laptop {
    let identity = age::x25519::Identity::generate();
    let key = pasejo_protocol::composite::CompositeKey::generate();
    let mut client = pasejo_client::Client::new(
        &harness.url,
        pasejo_client::DeviceIdentity {
            id: Id::random(),
            signer: Arc::new(key.clone()),
            kind: pasejo_protocol::device::DeviceKind::Age,
            recipient: identity.to_public().to_string(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        },
        common::phones::clock(harness),
        std::time::Duration::from_secs(20),
    );
    let authorization = sync(|| client.start_login()).unwrap();
    let approval = harness
        .passkey_approval(
            authenticator,
            &authorization.verification_uri_complete,
            "Alice",
        )
        .await;
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        reqwest::StatusCode::OK
    );
    assert!(matches!(
        sync(|| client.poll_login(&authorization)).unwrap(),
        pasejo_client::session::Poll::Done(_)
    ));
    Laptop {
        client,
        identity,
        key,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_index_is_refused_after_unlocking() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let sql = w
        .harness
        .state
        .db
        .sql("UPDATE stores SET version = 1 WHERE id = $1");
    sqlx::query(sql)
        .bind(w.store.to_string())
        .execute(w.harness.state.db.pool())
        .await
        .unwrap();
    let error = sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    // The pin survives in the state, so a restored device refuses it too.
    let restored = Device::restore(phone.state(), Arc::clone(&w.phone.signer), vec![]).unwrap();
    let error = sync(|| restored.unlock(Arc::clone(&w.phone.identity))).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_lookup_object_is_refused() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let sql = w
        .harness
        .state
        .db
        .sql("UPDATE stores SET lookup = $1 WHERE id = $2");
    sqlx::query(sql)
        .bind(vec![0_u8; 64])
        .bind(w.store.to_string())
        .execute(w.harness.state.db.pool())
        .await
        .unwrap();
    let error = sync(|| phone.query(web("example.com"), None)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_swapped_object_is_refused() {
    let w = world().await;
    let phone = &w.phone.device;
    let stores = sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(stores.len(), 1);
    let ids: Vec<(String,)> = sqlx::query_as(
        w.harness
            .state
            .db
            .sql("SELECT id FROM objects WHERE store = $1 ORDER BY id"),
    )
    .bind(w.store.to_string())
    .fetch_all(w.harness.state.db.pool())
    .await
    .unwrap();
    // Every object holds every other's ciphertext; whichever one "example"
    // is, it now carries another's.
    let rows: Vec<(Vec<u8>,)> = sqlx::query_as(
        w.harness
            .state
            .db
            .sql("SELECT ciphertext FROM objects WHERE store = $1 ORDER BY id"),
    )
    .bind(w.store.to_string())
    .fetch_all(w.harness.state.db.pool())
    .await
    .unwrap();
    let sql = w
        .harness
        .state
        .db
        .sql("UPDATE objects SET ciphertext = $1 WHERE store = $2 AND id = $3");
    for (index, (id,)) in ids.iter().enumerate() {
        let (other,) = &rows[(index + 1) % rows.len()];
        sqlx::query(sql)
            .bind(other.clone())
            .bind(w.store.to_string())
            .bind(id.clone())
            .execute(w.harness.state.db.pool())
            .await
            .unwrap();
    }
    let error = sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    let error =
        sync(|| phone.fill(web("example.com"), w.store.to_string(), "example".into())).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_loses_its_stores() {
    let mut w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let id: Id = phone.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    // The server ends the sessions of a revoked device.
    assert_eq!(
        sync(|| phone.refresh()).err(),
        Some(MobileError::NotSignedIn)
    );
    assert!(!phone.signed_in());
    assert!(!phone.unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn organizations_that_allow_offline_reads_say_so() {
    let mut w = world().await;
    let mut settings = w.log.state().settings;
    settings.offline_reads = true;
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::OrgSettings { settings })
    })
    .unwrap();
    assert!(sync(|| w.phone.device.refresh()).unwrap().offline_reads);
}

/// Opens the emergency window for ten minutes and returns its end.
async fn open_window(harness: &Harness) -> u64 {
    let until = harness.now() + 600_000;
    harness.state.db.set_emergency_until(until).await.unwrap();
    until
}

/// Closes the emergency window as the break-glass account does.
async fn close_window(harness: &Harness) {
    let db = &harness.state.db;
    db.set_emergency_until(0).await.unwrap();
    db.revoke_sessions_of_kind(SessionKind::Emergency)
        .await
        .unwrap();
}

const fn emergency(refusal: EmergencyRefusal) -> MobileError {
    MobileError::Emergency { refusal }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_signs_in_through_the_emergency_window_without_the_identity_provider() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();

    // A refusal keeps the session the phone has.
    assert_eq!(
        sync(|| phone.emergency_sign_in(true)),
        Err(emergency(EmergencyRefusal::WindowClosed))
    );
    assert!(phone.signed_in() && phone.unlocked());

    sync(|| phone.sign_out()).unwrap();
    assert_eq!(sync(|| phone.connect(None)).unwrap().emergency_until, None);
    assert_eq!(
        sync(|| phone.emergency_sign_in(true)),
        Err(emergency(EmergencyRefusal::WindowClosed))
    );
    assert!(!phone.signed_in());

    let until = open_window(&w.harness).await;
    assert_eq!(
        sync(|| phone.connect(None)).unwrap().emergency_until,
        Some(until)
    );
    // An unverified person is refused before the phone reaches for the
    // server, which this copy could not reach.
    let offline = without_network(phone, &w.phone.signer);
    assert_eq!(
        sync(|| offline.emergency_sign_in(false)),
        Err(emergency(EmergencyRefusal::VerificationRequired))
    );
    assert!(matches!(
        sync(|| offline.emergency_sign_in(true)),
        Err(MobileError::Network { .. })
    ));

    let expires = sync(|| phone.emergency_sign_in(true)).unwrap();
    assert!(expires > w.harness.now() && expires <= until, "{expires}");
    assert!(phone.signed_in());
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(
        sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap(),
        b"hunter2\nurl: https://example.com\nuser: alice"
    );

    close_window(&w.harness).await;
    assert_eq!(
        sync(|| phone.refresh()).err(),
        Some(MobileError::NotSignedIn)
    );
    assert!(!phone.signed_in());
    assert!(!phone.unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_emergency_window_admits_only_active_devices() {
    let mut w = world().await;
    open_window(&w.harness).await;
    let refused = Err(emergency(EmergencyRefusal::NotAdmitted));

    let pending = phone(&w.harness);
    sync(|| pending.device.connect(None)).unwrap();
    sign_in(&w.harness, &pending, "alice").await;
    assert_eq!(
        sync(|| pending.device.emergency_sign_in(true)),
        Err(MobileError::Invalid {
            reason: InvalidReason::NotJoined
        })
    );
    assert!(join(&w, &pending).unwrap().pending);
    assert_eq!(sync(|| pending.device.emergency_sign_in(true)), refused);
    assert!(pending.device.signed_in(), "a refusal keeps the session");

    let revoked = &w.phone.device;
    sync(|| revoked.emergency_sign_in(true)).unwrap();
    let id: Id = revoked.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    assert_eq!(sync(|| revoked.emergency_sign_in(true)), refused);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_sign_in_checks_the_pinned_checkpoint_key() {
    let w = world().await;
    open_window(&w.harness).await;

    let unpinned = phone(&w.harness);
    sign_in(&w.harness, &unpinned, "alice").await;
    join(&w, &unpinned).unwrap();
    let error = sync(|| unpinned.device.emergency_sign_in(true)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");

    let other = Harness::start_with(common::Options {
        master_key: Some([9; 32]),
        ..common::Options::default()
    })
    .await;
    open_window(&other).await;
    let moved = with_server(&w.phone.device, &w.phone.signer, &other.url);
    let error = sync(|| moved.emergency_sign_in(true)).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    let events = common::events_outside_orgs(&other).await;
    assert!(
        events
            .iter()
            .all(|event| { event.action != "auth.emergency" && event.action != "request.refused" }),
        "the claim reached the other server"
    );
}

fn set_offline_reads(w: &mut World, offline_reads: bool) {
    let mut settings = w.log.state().settings;
    settings.offline_reads = offline_reads;
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::OrgSettings { settings })
    })
    .unwrap();
}

/// A copy of `device` whose server URL points at a closed port, as a phone
/// without network sees its server.
fn without_network(device: &Device, signer: &Arc<DeviceSigner>) -> Arc<Device> {
    with_server(device, signer, "http://127.0.0.1:9")
}

fn with_server(device: &Device, signer: &Arc<DeviceSigner>, server: &str) -> Arc<Device> {
    with_state(device, signer, |state| state["server"] = server.into())
}

/// A device restored from `device`'s state after `change` edited it.
fn with_state(
    device: &Device,
    signer: &Arc<DeviceSigner>,
    change: impl FnOnce(&mut serde_json::Value),
) -> Arc<Device> {
    let mut state: serde_json::Value = serde_json::from_str(&device.state()).unwrap();
    change(&mut state);
    Device::restore(state.to_string(), Arc::clone(signer), vec![]).unwrap()
}

fn journal_len(device: &Device) -> usize {
    let state: serde_json::Value = serde_json::from_str(&device.state()).unwrap();
    state["journal"].as_object().map_or(0, |stores| {
        stores
            .values()
            .map(|reads| reads.as_array().unwrap().len())
            .sum()
    })
}

fn records(device: &Device) -> usize {
    let state: serde_json::Value = serde_json::from_str(&device.state()).unwrap();
    state["offline"].as_array().map_or(0, Vec::len)
}

#[tokio::test(flavor = "multi_thread")]
async fn values_read_while_offline_reads_are_allowed_open_without_network_and_are_reported() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = &w.phone.device;
    let store = w.store.to_string();
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(store.clone(), "example".into())).unwrap();
    sync(|| phone.totp(store.clone(), "example".into())).unwrap();
    sync(|| phone.reveal(store.clone(), "login".into())).unwrap();
    assert_eq!(records(phone), 3);
    assert!(!phone.state().contains("hunter2"));

    let away = without_network(phone, &w.phone.signer);
    let stores = sync(|| away.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert!(away.offline());
    assert_eq!(stores.len(), 1);
    assert_eq!(stores[0].label, "Work");
    assert_eq!(stores[0].secrets, ["example", "login"]);
    assert_eq!(stores[0].otp, ["example"]);
    assert_eq!(
        sync(|| away.reveal(store.clone(), "example".into())).unwrap(),
        b"hunter2\nurl: https://example.com\nuser: alice"
    );
    assert_eq!(
        sync(|| away.reveal(store.clone(), "mail".into())).err(),
        Some(MobileError::NotFound)
    );
    let found = sync(|| away.query(web("example.com"), None)).unwrap();
    assert_eq!(found.matches[0].name, "example");
    let credential =
        sync(|| away.fill(web("example.com"), store.clone(), "example".into())).unwrap();
    assert_eq!(credential.password, b"hunter2");
    assert_eq!(credential.totp.unwrap().len(), 6);
    assert_eq!(journal_len(&away), 3);
    assert_eq!(audited(&w, "object.read"), 3);
    assert_eq!(audited(&w, "object.read.offline"), 0);

    let back = with_server(&away, &w.phone.signer, &w.harness.url);
    sync(|| back.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert!(!back.offline());
    assert_eq!(journal_len(&back), 0);
    assert_eq!(audited(&w, "object.read.offline"), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_is_kept_while_offline_reads_are_not_allowed() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    assert_eq!(records(phone), 0);
    let away = without_network(phone, &w.phone.signer);
    assert!(matches!(
        sync(|| away.unlock(Arc::clone(&w.phone.identity))),
        Err(MobileError::Network { .. })
    ));
    assert!(!away.unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_copy_is_deleted_once_the_log_disallows_offline_reads() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = Arc::clone(&w.phone.device);
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    assert_eq!(records(&phone), 1);
    set_offline_reads(&mut w, false);
    sync(|| phone.refresh()).unwrap();
    assert_eq!(records(&phone), 0);
    let away = without_network(&phone, &w.phone.signer);
    assert!(sync(|| away.unlock(Arc::clone(&w.phone.identity))).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_identity_cannot_open_the_copy() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    let away = without_network(phone, &w.phone.signer);
    let stranger = stranger();
    assert!(sync(|| away.unlock(stranger)).is_err());
    assert!(!away.unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_copy_stays_closed_under_another_genesis() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    let away = without_network(phone, &w.phone.signer);
    let mistyped = with_state(&away, &w.phone.signer, |state| {
        state["genesis"] = b64(&[7; 32]).into();
    });
    assert_eq!(records(&mistyped), 1);
    let error = sync(|| mistyped.unlock(Arc::clone(&w.phone.identity))).unwrap_err();
    assert!(matches!(error, MobileError::Network { .. }), "{error}");
    assert!(!mistyped.unlocked());
    // The same copy opens under the genesis the phone pinned.
    sync(|| away.unlock(Arc::clone(&w.phone.identity))).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn signing_out_reports_and_deletes_the_copy() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    let away = without_network(phone, &w.phone.signer);
    sync(|| away.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| away.reveal(w.store.to_string(), "example".into())).unwrap();
    let back = with_server(&away, &w.phone.signer, &w.harness.url);
    sync(|| back.sign_out()).unwrap();
    assert_eq!(records(&back), 0);
    assert_eq!(journal_len(&back), 0);
    assert_eq!(audited(&w, "object.read.offline"), 1);
}

/// `status()` of `device`, which has to leave its state as it was.
fn status(device: &Device) -> ServerStatus {
    let before = device.state();
    let status = device.status();
    assert_eq!(device.state(), before);
    status
}

/// The verified part of `device`'s status.
fn verified(device: &Device) -> Option<VerifiedOrg> {
    status(device).organization.unwrap().verified
}

/// The organization of `w` as a verified status names it.
fn acme(w: &World, active: bool) -> VerifiedOrg {
    VerifiedOrg {
        name: "Acme".into(),
        fingerprint: org_fingerprint(&w.log.genesis_hash()),
        active,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_of_a_new_device_names_no_session_and_no_organization() {
    let harness = Harness::start().await;
    let device = phone(&harness).device;
    assert_eq!(
        status(&device),
        ServerStatus {
            server: device.server_url(),
            device: device.device_id(),
            fingerprint: device.fingerprint(),
            session_ends: None,
            organization: None,
        }
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_a_joined_organization_at_once() {
    let mut w = world().await;
    let phone = newcomer(&w.harness, "alice").await;
    join(&w, &phone).unwrap();
    assert_eq!(
        status(&phone.device).organization,
        Some(OrgStatus {
            org: w.org.to_string(),
            verified: Some(acme(&w, false)),
        })
    );
    sync(|| phone.device.refresh()).unwrap();
    assert_eq!(verified(&phone.device), Some(acme(&w, false)));
    approve(&w.alice, &mut w.log, &phone);
    sync(|| phone.device.refresh()).unwrap();
    assert_eq!(verified(&phone.device), Some(acme(&w, true)));
}

/// A state can pin an organization without holding its log.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_a_pinned_organization_once_its_log_was_read() {
    let w = world().await;
    let restored = with_state(&w.phone.device, &w.phone.signer, |state| {
        state["log"] = serde_json::json!([]);
    });
    assert_eq!(
        status(&restored).organization,
        Some(OrgStatus {
            org: w.org.to_string(),
            verified: None,
        })
    );
    sync(|| restored.refresh()).unwrap();
    assert_eq!(verified(&restored), Some(acme(&w, true)));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_a_founded_organization_at_once() {
    let harness = Harness::start().await;
    let phone = newcomer(&harness, "alice").await;
    phone.device.begin_founding("Acme".into()).unwrap();
    assert_eq!(status(&phone.device).organization, None);
    sync(|| phone.device.finish_founding()).unwrap();
    let organization = status(&phone.device).organization.unwrap();
    assert_eq!(Some(organization.org), phone.device.organization());
    let verified = organization.verified.unwrap();
    assert_eq!(verified.name, "Acme");
    assert!(verified.active);
    let state: serde_json::Value = serde_json::from_str(&phone.device.state()).unwrap();
    let genesis = serde_json::from_value(state["genesis"].clone()).unwrap();
    assert_eq!(verified.fingerprint, org_fingerprint(&genesis));
}

/// The held log replays in every case here, so only the comparison with the
/// pins keeps its name and fingerprint back.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_no_log_of_another_genesis() {
    let w = world().await;
    sync(|| w.phone.device.refresh()).unwrap();
    let restored = with_state(&w.phone.device, &w.phone.signer, |state| {
        state["genesis"] = b64(&[7; 32]).into();
    });
    assert_eq!(
        status(&restored).organization,
        Some(OrgStatus {
            org: w.org.to_string(),
            verified: None,
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_no_log_of_another_organization() {
    let w = world().await;
    sync(|| w.phone.device.refresh()).unwrap();
    let other = Id::random().to_string();
    let restored = with_state(&w.phone.device, &w.phone.signer, |state| {
        state["org"] = other.clone().into();
    });
    assert_eq!(
        status(&restored).organization,
        Some(OrgStatus {
            org: other,
            verified: None,
        })
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_verifies_no_log_that_does_not_replay() {
    let w = world().await;
    sync(|| w.phone.device.refresh()).unwrap();
    let headless = with_state(&w.phone.device, &w.phone.signer, |state| {
        state["log"].as_array_mut().unwrap().remove(0);
    });
    assert_eq!(verified(&headless), None);
    let unsigned = with_state(&w.phone.device, &w.phone.signer, |state| {
        let last = state["log"].as_array_mut().unwrap().last_mut().unwrap();
        assert!(!last["signatures"].as_array().unwrap().is_empty());
        last["signatures"] = serde_json::json!([]);
    });
    assert_eq!(verified(&unsigned), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_survives_a_restore_and_a_refresh_without_network() {
    let w = world().await;
    sync(|| w.phone.device.refresh()).unwrap();
    let before = status(&w.phone.device);
    assert_eq!(
        before.organization.as_ref().unwrap().verified,
        Some(acme(&w, true))
    );
    let restored = with_state(&w.phone.device, &w.phone.signer, |_| {});
    assert_eq!(status(&restored), before);

    let away = without_network(&w.phone.device, &w.phone.signer);
    let error = sync(|| away.refresh()).unwrap_err();
    assert!(matches!(error, MobileError::Network { .. }), "{error}");
    assert_eq!(
        status(&away),
        ServerStatus {
            server: away.server_url(),
            ..before
        }
    );
}

/// The phone learns of its revocation only from a log it can fetch, which
/// takes a new sign-in.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_of_a_revoked_device_follows_the_log_it_holds() {
    let mut w = world().await;
    let phone = Arc::clone(&w.phone.device);
    sync(|| phone.refresh()).unwrap();
    let id: Id = phone.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    assert_eq!(verified(&phone), Some(acme(&w, true)));
    assert!(status(&phone).session_ends.is_some());

    assert_eq!(
        sync(|| phone.refresh()).err(),
        Some(MobileError::NotSignedIn)
    );
    assert_eq!(verified(&phone), Some(acme(&w, true)));
    assert_eq!(status(&phone).session_ends, None);

    sign_in(&w.harness, &w.phone, "alice").await;
    sync(|| phone.refresh()).unwrap();
    assert_eq!(verified(&phone), Some(acme(&w, false)));
}

/// The server hands a removed person no log, so the phone keeps the last
/// one it read.
#[tokio::test(flavor = "multi_thread")]
async fn the_status_of_a_removed_members_device_stays_as_last_read() {
    let mut w = world().await;
    let (bob, user) = members_phone(&mut w, phone).await;
    sync(|| bob.device.refresh()).unwrap();
    sync(|| {
        w.alice.client.append_fresh(
            &mut w.log,
            Body::MemberRole {
                user,
                role: RoleChange::None,
            },
        )
    })
    .unwrap();
    assert!(sync(|| bob.device.refresh()).is_err());
    sign_in(&w.harness, &bob, "bob").await;
    assert!(sync(|| bob.device.refresh()).is_err());
    assert_eq!(verified(&bob.device), Some(acme(&w, true)));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_status_reports_the_stored_end_of_the_session() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.refresh()).unwrap();
    let state: serde_json::Value = serde_json::from_str(&phone.state()).unwrap();
    let running = status(phone);
    assert_eq!(running.session_ends, state["session"]["expires"].as_u64());
    assert!(running.session_ends.is_some());
    let token = state["session"]["token"].as_str().unwrap();
    assert!(!token.is_empty() && !format!("{running:?}").contains(token));

    let ended = with_state(phone, &w.phone.signer, |state| {
        state["session"]["expires"] = 1.into();
    });
    assert_eq!(status(&ended).session_ends, Some(1));
    assert!(!ended.signed_in());

    sync(|| phone.sign_out()).unwrap();
    assert_eq!(status(phone).session_ends, None);
    assert_eq!(verified(phone), Some(acme(&w, true)));
}

struct Statements(Vec<&'static str>);

impl DomainVerifier for Statements {
    fn verified(&self, domain: String) -> bool {
        self.0.contains(&domain.as_str())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_matches_hosts_whose_statement_file_names_it() {
    let w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let request = app("com.example.webmail", &"00".repeat(32));

    let unverified = sync(|| phone.query(request.clone(), None)).unwrap();
    assert!(unverified.matches.is_empty());
    let refused =
        sync(|| phone.query(request.clone(), Some(Arc::new(Statements(vec![]))))).unwrap();
    assert!(refused.matches.is_empty());

    let verified = sync(|| {
        phone.query(
            request.clone(),
            Some(Arc::new(Statements(vec!["login.webmail.net"]))),
        )
    })
    .unwrap();
    assert_eq!(verified.matches.len(), 1);
    assert_eq!(verified.matches[0].name, "webmail");
    assert_eq!(verified.request.domains, ["login.webmail.net"]);
    let credential = sync(|| {
        phone.fill(
            verified.request.clone(),
            w.store.to_string(),
            "webmail".into(),
        )
    })
    .unwrap();
    assert_eq!(credential.password, b"webpw");
    assert_eq!(credential.username, "carol");
    assert_eq!(
        sync(|| phone.fill(request, w.store.to_string(), "webmail".into())).err(),
        Some(MobileError::NotFound)
    );

    let other = sync(|| {
        phone.query(
            app("com.example.other", &"00".repeat(32)),
            Some(Arc::new(Statements(vec!["login.webmail.net"]))),
        )
    })
    .unwrap();
    assert!(other.matches.is_empty());
}

/// The app joins again only while `organization()` is `None`, so a join
/// that fails, such as without network, leaves the device unjoined and a
/// later join enrolls it.
#[tokio::test(flavor = "multi_thread")]
async fn a_join_that_fails_leaves_the_device_unjoined() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let phone = phone(&harness);
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(&harness, &phone, "alice").await;
    let offline = without_network(&phone.device, &phone.signer);
    let genesis = log.genesis_hash().to_string();
    let error = sync(|| offline.join(org.to_string(), genesis.clone())).unwrap_err();
    assert!(matches!(error, MobileError::Network { .. }), "{error}");
    let online = with_server(&offline, &phone.signer, &harness.url);
    let enrollment = sync(|| online.enrollment());
    assert_eq!(
        None,
        online.organization(),
        "the failed join left the device joined but never enrolled; its enrollment reads {enrollment:?}"
    );
    let enrollment = sync(|| online.join(org.to_string(), genesis.clone())).unwrap();
    assert!(enrollment.pending, "{enrollment:?}");
    assert_eq!(Some(org.to_string()), online.organization());
}

fn set_policy(w: &mut World, key: &str, value: serde_json::Value) {
    sync(|| {
        w.alice.client.append_fresh(
            &mut w.log,
            Body::OrgPolicy {
                set: std::collections::BTreeMap::from([(
                    key.to_owned(),
                    pasejo_protocol::log::PolicySetting {
                        scope: pasejo_protocol::policy::Scope::Client,
                        value,
                    },
                )]),
                unset: Vec::new(),
            },
        )
    })
    .unwrap();
}

fn denied(result: Result<impl std::fmt::Debug, MobileError>) -> PolicyDenial {
    match result {
        Err(MobileError::Policy { denial }) => denial,
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_phone_enforces_the_organization_and_device_layers() {
    let mut w = world().await;
    set_policy(&mut w, "clipboard_allowed", serde_json::json!(false));
    set_policy(&mut w, "clipboard_clear_seconds", serde_json::json!(20));
    let phone = Arc::clone(&w.phone.device);
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let view = phone.policy();
    assert!(!view.clipboard_allowed);
    assert_eq!(view.clipboard_clear_seconds, Some(20));
    assert!(!view.outdated);
    assert_eq!(
        denied(phone.allow_copy()),
        PolicyDenial {
            key: "clipboard_allowed".into(),
            reason: PolicyReason::Forbidden,
            source: Some(PolicySource::Organization),
        }
    );
    assert_eq!(phone.clipboard_seconds(45), 20);
    assert_eq!(phone.clipboard_seconds(10), 10);
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();

    phone.set_device_policy(vec![
        PolicyEntry {
            key: "export_allowed".into(),
            value: PolicyValue::Flag { value: false },
        },
        PolicyEntry {
            key: "clipboard_allowed".into(),
            value: PolicyValue::Flag { value: true },
        },
        PolicyEntry {
            key: "offline_reads".into(),
            value: PolicyValue::Text {
                value: "yes".into(),
            },
        },
    ]);
    let view = phone.policy();
    assert!(!view.export_allowed, "the device layer tightens");
    assert!(!view.clipboard_allowed, "and never loosens");

    // The phone declared no tier, so its keys count as a plain file.
    set_policy(&mut w, "key_protection", serde_json::json!("verified"));
    sync(|| phone.refresh()).unwrap();
    let short = denied(sync(|| phone.reveal(w.store.to_string(), "example".into())));
    assert_eq!(
        (short.key.as_str(), short.reason),
        (
            "key_protection",
            PolicyReason::Protection {
                required: "verified".into()
            }
        )
    );
    assert!(matches!(
        sync(|| phone.fill(web("example.com"), w.store.to_string(), "example".into())),
        Err(MobileError::Policy { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_stores_lock_once_the_unlock_period_ends() {
    let mut w = world().await;
    set_policy(&mut w, "unlock_max_seconds", serde_json::json!(60));
    let phone = Arc::clone(&w.phone.device);
    let now = Arc::new(std::sync::atomic::AtomicU64::new(1_000_000));
    let ticks = Arc::clone(&now);
    phone.use_clock(Arc::new(move || {
        ticks.load(std::sync::atomic::Ordering::SeqCst)
    }));
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(phone.policy().unlock_max_seconds, Some(60));
    now.fetch_add(59_000, std::sync::atomic::Ordering::SeqCst);
    assert!(phone.unlocked());
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    now.fetch_add(2_000, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        sync(|| phone.reveal(w.store.to_string(), "example".into())).err(),
        Some(MobileError::Locked)
    );
    assert!(!phone.unlocked());
    assert_eq!(phone.stores().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_layer_without_offline_reads_keeps_no_copy() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = Arc::clone(&w.phone.device);
    phone.set_device_policy(vec![PolicyEntry {
        key: "offline_reads".into(),
        value: PolicyValue::Flag { value: false },
    }]);
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    assert_eq!(records(&phone), 0);
    assert!(!sync(|| phone.refresh()).unwrap().offline_reads);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_outdated_phone_is_told_which_release_the_organization_requires() {
    let mut w = world().await;
    let phone = Arc::clone(&w.phone.device);
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    set_policy(&mut w, "min_client_version", serde_json::json!("9999.1.1"));
    sync(|| phone.refresh()).unwrap();
    assert!(phone.policy().outdated);
    let denial = denied(sync(|| phone.reveal(w.store.to_string(), "example".into())));
    assert_eq!(
        (denial.key.as_str(), denial.reason),
        (
            "min_client_version",
            PolicyReason::Outdated {
                minimum: "9999.1.1".into()
            }
        )
    );
    phone.lock();
    let refused = denied(sync(|| phone.unlock(Arc::clone(&w.phone.identity))));
    assert_eq!(refused.key, "min_client_version");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_phone_declares_its_tier_when_it_enrolls() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    sync(|| {
        alice.client.append_fresh(
            &mut log,
            Body::OrgPolicy {
                set: std::collections::BTreeMap::from([(
                    "key_protection".to_owned(),
                    pasejo_protocol::log::PolicySetting {
                        scope: pasejo_protocol::policy::Scope::Client,
                        value: serde_json::json!("hardware"),
                    },
                )]),
                unset: Vec::new(),
            },
        )
    })
    .unwrap();
    let genesis = log.genesis_hash().to_string();

    let sealed = phone(&harness);
    sync(|| sealed.device.connect(None)).unwrap();
    sign_in(&harness, &sealed, "bob").await;
    sealed.device.declare_tier(DeviceTier::Sealed);
    let refused = denied(sync(|| {
        sealed.device.join(org.to_string(), genesis.clone())
    }));
    assert_eq!(
        (refused.key.as_str(), refused.reason),
        ("key_protection", PolicyReason::Server)
    );
    assert_eq!(sealed.device.organization(), None);

    let hardware = phone(&harness);
    sync(|| hardware.device.connect(None)).unwrap();
    sign_in(&harness, &hardware, "carol").await;
    hardware.device.declare_tier(DeviceTier::Hardware);
    sync(|| hardware.device.join(org.to_string(), genesis)).unwrap();
    let id: Id = hardware.device.device_id().parse().unwrap();
    let enrollment = sync(|| alice.client.enrollments(org))
        .unwrap()
        .into_iter()
        .find(|enrollment| enrollment.device.id == id)
        .unwrap();
    assert_eq!(
        enrollment.device.protection,
        Some(pasejo_protocol::policy::Protection::Hardware)
    );
    let restored = Device::restore(
        hardware.device.state(),
        Arc::clone(&hardware.signer),
        vec![],
    )
    .unwrap();
    assert_eq!(restored.fingerprint(), hardware.device.fingerprint());
}

/// A phone's key store under a test authority the harness trusts.
struct KeyStore {
    authority: Authority,
    now: u64,
}

impl KeyStore {
    /// The chain, leaf first and DER, of `key` generated with `challenge`.
    fn chain(&self, key: LeafKey, challenge: &[u8]) -> Vec<Vec<u8>> {
        let description = Description {
            challenge: challenge.to_vec(),
            ..Description::verified()
        };
        self.authority
            .chain(key, &description, self.now - 60, self.now + 86_400)
            .iter()
            .map(|text| {
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .unwrap()
            })
            .collect()
    }

    /// The chain of the X25519 key `agreement`.
    fn agreement(&self, agreement: &dyn KeyAgreement, challenge: &[u8]) -> Vec<Vec<u8>> {
        let key = agreement.public_key().try_into().unwrap();
        self.chain(LeafKey::X25519(key), challenge)
    }

    /// Attaches the chains of the phone's keys, its X25519 key generated
    /// with `challenge`.
    fn attest(&self, phone: &Phone, challenge: &[u8]) {
        // The key store attests the P-384 half, the last 97 bytes of the
        // composite key.
        let signing = phone.signer.public_key()[2592..].try_into().unwrap();
        phone.device.attest(
            self.chain(LeafKey::P384(signing), b"pasejo"),
            self.agreement(&*phone.agreement, challenge),
        );
    }
}

/// [`world`] on a server trusting the returned key store, with
/// `attestation_required` set to `hardware` once its devices are in.
async fn attesting_world() -> (World, KeyStore) {
    let authority = Authority::new();
    let mut w = world_with(common::Options {
        attestation: Some(authority.anchors()),
        ..common::Options::default()
    })
    .await;
    sync(|| {
        w.alice.client.append_fresh(
            &mut w.log,
            Body::OrgPolicy {
                set: std::collections::BTreeMap::from([(
                    "attestation_required".to_owned(),
                    pasejo_protocol::log::PolicySetting {
                        scope: pasejo_protocol::policy::Scope::Server,
                        value: serde_json::json!("hardware"),
                    },
                )]),
                unset: Vec::new(),
            },
        )
    })
    .unwrap();
    let now = w.harness.now() / 1000;
    (w, KeyStore { authority, now })
}

/// Asks the organization of `w` to admit `phone`.
fn join(w: &World, phone: &Phone) -> Result<pasejo_mobile::Enrollment, MobileError> {
    let genesis = w.log.genesis_hash().to_string();
    sync(|| phone.device.join(w.org.to_string(), genesis))
}

/// The record of `phone` in the membership log as the server holds it.
fn recorded(w: &World, phone: &Phone) -> pasejo_protocol::device::DeviceRecord {
    let id: Id = phone.device.device_id().parse().unwrap();
    let log = sync(|| w.alice.client.fetch_log(w.org, None, None)).unwrap();
    log.state().devices[&id].record.clone()
}

fn needs_attestation(result: Result<impl std::fmt::Debug, MobileError>) {
    let denial = denied(result);
    assert_eq!(
        (denial.key.as_str(), denial.reason),
        ("attestation_required", PolicyReason::Server)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_attests_its_keys_to_an_organization_that_requires_it() {
    let (mut w, key_store) = attesting_world().await;
    let attested = classic_phone(&w.harness);
    sync(|| attested.device.connect(None)).unwrap();
    sign_in(&w.harness, &attested, "alice").await;
    needs_attestation(join(&w, &attested));

    key_store.attest(&attested, b"pasejo");
    join(&w, &attested).unwrap();
    approve(&w.alice, &mut w.log, &attested);
    assert!(recorded(&w, &attested).attestation.is_some());
    let restored = Device::restore(
        attested.device.state(),
        Arc::clone(&attested.signer),
        vec![],
    )
    .unwrap();
    assert_eq!(restored.state(), attested.device.state());
}

/// A split X-Wing phone joins an organization that requires both an
/// attestation and post-quantum wrappings once its X25519 key was generated
/// with the challenge binding the ML-KEM half, and opens a store there.
#[tokio::test(flavor = "multi_thread")]
async fn an_x_wing_phone_attests_the_binding_of_its_ml_kem_half() {
    let (mut w, key_store) = attesting_world().await;
    sync(|| {
        w.alice.client.append_fresh(
            &mut w.log,
            Body::OrgSettings {
                settings: Settings {
                    pq_wrappings: true,
                    ..Settings::default()
                },
            },
        )
    })
    .unwrap();
    let second = phone(&w.harness);
    sync(|| second.device.connect(None)).unwrap();
    sign_in(&w.harness, &second, "alice").await;

    key_store.attest(&second, b"pasejo device keys");
    needs_attestation(join(&w, &second));
    let foreign = xwing_attestation_challenge(generate_mlkem_seed()).unwrap();
    key_store.attest(&second, &foreign);
    needs_attestation(join(&w, &second));

    let challenge = xwing_attestation_challenge(second.mlkem_seed.clone()).unwrap();
    key_store.attest(&second, &challenge);
    join(&w, &second).unwrap();
    let id: Id = second.device.device_id().parse().unwrap();
    sync(|| {
        let enrollment = w
            .alice
            .client
            .enrollments(w.org)
            .unwrap()
            .into_iter()
            .find(|enrollment| enrollment.device.id == id)
            .unwrap();
        w.alice.client.append_fresh(
            &mut w.log,
            Body::DeviceAdd {
                device: enrollment.device,
            },
        )
    })
    .unwrap();
    // The laptop's key is classic, so the first phone hands on the keys.
    let first = &w.phone.device;
    sync(|| first.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| first.run_store_actions(None, None)).unwrap();
    let stores = sync(|| second.device.unlock(Arc::clone(&second.identity))).unwrap();
    assert_eq!(stores.len(), 1);
    assert!(
        sync(|| second.device.reveal(w.store.to_string(), "example".into()))
            .unwrap()
            .starts_with(b"hunter2\n")
    );
}

/// `device.keys` is held to the attestation `device.add` needs: an attested
/// phone cannot swap in unattested keys, and moves to an X-Wing identity by
/// attesting it.
#[tokio::test(flavor = "multi_thread")]
async fn an_attested_phone_changes_its_keys_only_with_an_attestation() {
    let (mut w, key_store) = attesting_world().await;
    let attested = classic_phone(&w.harness);
    sync(|| attested.device.connect(None)).unwrap();
    sign_in(&w.harness, &attested, "alice").await;
    key_store.attest(&attested, b"pasejo");
    join(&w, &attested).unwrap();
    approve(&w.alice, &mut w.log, &attested);
    let before = recorded(&w, &attested);

    needs_attestation(sync(|| attested.device.change_keys(stranger())));
    assert_eq!(recorded(&w, &attested), before);

    let seed = generate_mlkem_seed();
    let agreement = software_agreement(generate_secret()).unwrap();
    let moved = split_identity(Arc::clone(&agreement), seed.clone());
    let unbound = key_store.agreement(&*agreement, b"pasejo");
    needs_attestation(sync(|| {
        attested
            .device
            .change_keys_attested(Arc::clone(&moved), unbound)
    }));
    assert_eq!(recorded(&w, &attested), before);

    let challenge = xwing_attestation_challenge(seed).unwrap();
    let bound = key_store.agreement(&*agreement, &challenge);
    sync(|| {
        attested
            .device
            .change_keys_attested(Arc::clone(&moved), bound.clone())
    })
    .unwrap();
    let after = recorded(&w, &attested);
    assert_eq!(after.recipient, moved.recipient());
    let (old, new) = (before.attestation.unwrap(), after.attestation.unwrap());
    assert_eq!(new.signing, old.signing);
    assert_ne!(new.agreement, old.agreement);

    // A phone that never attested its signing key has nothing to pair the
    // new chain with.
    assert!(matches!(
        sync(|| w.phone.device.change_keys_attested(moved, bound)),
        Err(MobileError::Key { .. })
    ));
}

/// Without `attestation_required` a phone may drop its attestation with its
/// old keys, and its state then carries none either.
#[tokio::test(flavor = "multi_thread")]
async fn unattested_keys_replace_the_attestation_in_the_state() {
    let w = world().await;
    let key_store = KeyStore {
        authority: Authority::new(),
        now: w.harness.now() / 1000,
    };
    key_store.attest(&w.phone, b"pasejo");
    assert!(w.phone.device.state().contains("\"attestation\""));
    sync(|| w.phone.device.change_keys(stranger())).unwrap();
    assert_eq!(recorded(&w, &w.phone).attestation, None);
    let state: serde_json::Value = serde_json::from_str(&w.phone.device.state()).unwrap();
    assert_eq!(state.get("attestation"), None);
}

/// The phone's keys set up as a new installation, as after forgetting the
/// server, signed in as Alice again.
async fn set_up_again(w: &World) -> Phone {
    let device = Device::create(
        w.harness.url.clone(),
        "phone".into(),
        Arc::clone(&w.phone.signer),
        Arc::clone(&w.phone.identity),
        vec![],
    )
    .unwrap();
    let phone = Phone {
        device,
        signer: Arc::clone(&w.phone.signer),
        agreement: Arc::clone(&w.phone.agreement),
        mlkem_seed: w.phone.mlkem_seed.clone(),
        identity: Arc::clone(&w.phone.identity),
    };
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(&w.harness, &phone, "alice").await;
    phone
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_set_up_again_with_its_keys_resumes_its_device() {
    let w = world().await;
    let again = set_up_again(&w).await;
    assert_ne!(again.device.device_id(), w.phone.device.device_id());
    let genesis = w.log.genesis_hash().to_string();
    let enrollment = sync(|| again.device.join(w.org.to_string(), genesis)).unwrap();
    assert!(enrollment.active && !enrollment.pending);
    assert_eq!(again.device.device_id(), w.phone.device.device_id());
    sync(|| again.device.unlock(Arc::clone(&again.identity))).unwrap();
    let secret = sync(|| again.device.reveal(w.store.to_string(), "example".into())).unwrap();
    assert!(
        secret.starts_with(b"hunter2"),
        "{}",
        String::from_utf8_lossy(&secret)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_key_of_a_revoked_device_cannot_enroll_again() {
    let mut w = world().await;
    let id: Id = w.phone.device.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    let again = set_up_again(&w).await;
    let genesis = w.log.genesis_hash().to_string();
    let error = sync(|| again.device.join(w.org.to_string(), genesis)).unwrap_err();
    assert!(
        matches!(&error, MobileError::Refused { reason } if reason.contains("revoked device")),
        "{error}"
    );
}

/// The secrets of the store as Alice's laptop, another device, reads them.
fn read_back(w: &World) -> std::collections::BTreeMap<String, String> {
    sync(|| {
        let log = w
            .alice
            .client
            .fetch_log(w.org, None, Some(w.log.genesis_hash()))
            .unwrap();
        let ring = w
            .alice
            .client
            .keys(&log, w.store, &w.alice.identities())
            .unwrap();
        let snapshot = w.alice.client.index(&log, &ring, None).unwrap();
        let names: Vec<(Kind, String)> = snapshot
            .plain
            .secrets
            .keys()
            .map(|name| (Kind::Secret, name.clone()))
            .collect();
        w.alice
            .client
            .objects(&log, &ring, &snapshot, &names)
            .unwrap()
            .into_iter()
            .map(|((_, name), object)| match &object {
                ObjectPlain::Secret { secret } => (name, secret.clone()),
                ObjectPlain::Otp { .. } | ObjectPlain::Passkey { .. } => {
                    panic!("{name} is not a secret")
                }
            })
            .collect()
    })
}

/// Alice's laptop commits `changes` on the store's current index.
fn alice_commits(w: &World, changes: &Changes) {
    sync(|| {
        let ring = w
            .alice
            .client
            .keys(&w.log, w.store, &w.alice.identities())
            .unwrap();
        let snapshot = w.alice.client.index(&w.log, &ring, None).unwrap();
        w.alice
            .client
            .commit(&w.log, &ring, &snapshot, changes)
            .unwrap();
    });
}

fn secret_changes(name: &str, value: &str) -> Changes {
    let mut changes = Changes::default();
    changes.secrets.insert(name.into(), Some(value.into()));
    changes
}

const fn refused(refusal: WriteRefusal) -> MobileError {
    MobileError::Write { refusal }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_writes_renames_and_removes_secrets_another_device_reads() {
    let w = world().await;
    let phone = &w.phone.device;
    let store = w.store.to_string();
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let before = sync(|| {
        let ring = w
            .alice
            .client
            .keys(&w.log, w.store, &w.alice.identities())
            .unwrap();
        w.alice.client.index(&w.log, &ring, None).unwrap()
    });

    sync(|| phone.set_secret(store.clone(), "bank".into(), "s3cret\nuser: alice".into())).unwrap();
    sync(|| {
        phone.set_secret(
            store.clone(),
            "example".into(),
            "hunter3\nurl: https://example.com\nuser: alice".into(),
        )
    })
    .unwrap();
    sync(|| phone.rename_secret(store.clone(), "login".into(), "login/example".into())).unwrap();
    sync(|| phone.remove_secret(store.clone(), "hidden".into())).unwrap();

    let secrets = read_back(&w);
    assert_eq!(
        secrets.keys().map(String::as_str).collect::<Vec<_>>(),
        ["bank", "example", "login/example", "mail", "webmail"]
    );
    assert_eq!(secrets["bank"], "s3cret\nuser: alice");
    assert!(secrets["example"].starts_with("hunter3\n"));
    assert!(secrets["login/example"].starts_with("pw2\n"));
    let after = sync(|| {
        let ring = w
            .alice
            .client
            .keys(&w.log, w.store, &w.alice.identities())
            .unwrap();
        w.alice.client.index(&w.log, &ring, None).unwrap()
    });
    assert_eq!(
        after.plain.secrets["login/example"], before.plain.secrets["login"],
        "a rename keeps the identifier and version"
    );
    assert_eq!(
        after.plain.secrets["example"].id,
        before.plain.secrets["example"].id
    );
    assert!(after.plain.secrets["example"].version > before.plain.secrets["example"].version);

    // The phone reads its own writes and lists the new names.
    assert_eq!(
        sync(|| phone.reveal(store.clone(), "bank".into())).unwrap(),
        b"s3cret\nuser: alice"
    );
    assert_eq!(
        phone.stores()[0].secrets,
        ["bank", "example", "login/example", "mail", "webmail"]
    );
    let found = sync(|| phone.query(web("login.example.com"), None)).unwrap();
    assert_eq!(found.matches[0].name, "login/example");

    for (result, expected) in [
        (
            sync(|| phone.set_secret(store.clone(), " ".into(), "x".into())),
            Some(refused(WriteRefusal::NameMissing)),
        ),
        (
            sync(|| phone.rename_secret(store.clone(), "bank".into(), "mail".into())),
            Some(refused(WriteRefusal::NameTaken)),
        ),
        (
            sync(|| phone.rename_secret(store.clone(), "missing".into(), "x".into())),
            Some(MobileError::NotFound),
        ),
        (
            sync(|| phone.remove_secret(store.clone(), "missing".into())),
            Some(MobileError::NotFound),
        ),
        (
            sync(|| phone.set_secret(Id::random().to_string(), "x".into(), "x".into())),
            Some(MobileError::NotFound),
        ),
    ] {
        assert_eq!(result.err(), expected);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_refused_when_another_device_changed_its_entry_and_retried_otherwise() {
    let w = world().await;
    let phone = &w.phone.device;
    let store = w.store.to_string();
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();

    // Alice changes "example" after the phone fetched the index, so the
    // phone's edit of it would overwrite hers.
    alice_commits(&w, &secret_changes("example", "alice's\nuser: alice"));
    assert_eq!(
        sync(|| phone.set_secret(store.clone(), "example".into(), "phone's".into())).err(),
        Some(refused(WriteRefusal::ConcurrentChange {
            name: "example".into()
        }))
    );
    // Creating a name another device created meanwhile, or renaming onto
    // it, is refused the same way.
    alice_commits(&w, &secret_changes("new", "alice's"));
    assert_eq!(
        sync(|| phone.set_secret(store.clone(), "new".into(), "phone's".into())).err(),
        Some(refused(WriteRefusal::ConcurrentChange {
            name: "new".into()
        }))
    );
    assert_eq!(
        sync(|| phone.rename_secret(store.clone(), "mail".into(), "new".into())).err(),
        Some(refused(WriteRefusal::ConcurrentChange {
            name: "new".into()
        }))
    );
    let secrets = read_back(&w);
    assert_eq!(secrets["example"], "alice's\nuser: alice");
    assert_eq!(secrets["new"], "alice's");
    assert!(secrets.contains_key("mail"));

    // A change to another entry is merged: the write is reapplied on the
    // new index.
    alice_commits(&w, &secret_changes("login", "alice's login"));
    sync(|| phone.set_secret(store.clone(), "webmail".into(), "phone's".into())).unwrap();
    let secrets = read_back(&w);
    assert_eq!(secrets["login"], "alice's login");
    assert_eq!(secrets["webmail"], "phone's");
    assert_eq!(secrets["example"], "alice's\nuser: alice");

    // Once the phone has read the new version, its edit goes through.
    sync(|| phone.reveal(store.clone(), "example".into())).unwrap();
    sync(|| phone.set_secret(store.clone(), "example".into(), "phone's".into())).unwrap();
    assert_eq!(read_back(&w)["example"], "phone's");
}

/// Bob's phone, enrolled and given `role` on the store.
async fn bobs_phone(w: &mut World, role: StoreRoleChange) -> Phone {
    let bob = phone(&w.harness);
    sync(|| bob.device.connect(None)).unwrap();
    sign_in(&w.harness, &bob, "bob").await;
    let genesis = w.log.genesis_hash().to_string();
    sync(|| bob.device.join(w.org.to_string(), genesis)).unwrap();
    let id: Id = bob.device.device_id().parse().unwrap();
    sync(|| {
        let enrollment = w
            .alice
            .client
            .enrollments(w.org)
            .unwrap()
            .into_iter()
            .find(|enrollment| enrollment.device.id == id)
            .unwrap();
        let user = enrollment.device.user;
        w.alice
            .client
            .append_fresh(
                &mut w.log,
                Body::MemberRole {
                    user,
                    role: RoleChange::Member,
                },
            )
            .unwrap();
        w.alice
            .client
            .append_fresh(
                &mut w.log,
                Body::DeviceAdd {
                    device: enrollment.device,
                },
            )
            .unwrap();
        w.alice
            .client
            .grant(&mut w.log, w.store, Principal::User(user), role, None)
            .unwrap();
        w.alice
            .client
            .run_actions(
                &mut w.log,
                &w.alice.identities(),
                &common::unpinned_server_key(),
                &Policy::default(),
                &common::FACTS,
            )
            .unwrap();
    });
    bob
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reader_cannot_write_and_a_writer_can() {
    let mut w = world().await;
    let reader = bobs_phone(&mut w, StoreRoleChange::Reader).await;
    let store = w.store.to_string();
    sync(|| reader.device.unlock(Arc::clone(&reader.identity))).unwrap();
    assert!(
        sync(|| reader.device.reveal(store.clone(), "example".into()))
            .unwrap()
            .starts_with(b"hunter2")
    );
    assert_eq!(
        sync(|| reader
            .device
            .set_secret(store.clone(), "example".into(), "bob's".into()))
        .err(),
        Some(refused(WriteRefusal::ReadOnly))
    );
    assert_eq!(
        sync(|| reader.device.remove_secret(store.clone(), "example".into())).err(),
        Some(refused(WriteRefusal::ReadOnly))
    );
    assert_eq!(
        sync(|| reader
            .device
            .rename_secret(store.clone(), "example".into(), "x".into()))
        .err(),
        Some(refused(WriteRefusal::ReadOnly))
    );
    assert!(read_back(&w)["example"].starts_with("hunter2"));

    // Promoted to writer, the same device writes once it has fetched the
    // log that says so.
    let user = sync(|| {
        let state = w.log.state();
        state
            .active_device(reader.device.device_id().parse().unwrap())
            .unwrap()
            .user
    });
    sync(|| {
        w.alice.client.grant(
            &mut w.log,
            w.store,
            Principal::User(user),
            StoreRoleChange::Writer,
            None,
        )
    })
    .unwrap();
    sync(|| reader.device.refresh()).unwrap();
    sync(|| {
        reader
            .device
            .set_secret(store.clone(), "example".into(), "bob's".into())
    })
    .unwrap();
    assert_eq!(read_back(&w)["example"], "bob's");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_cannot_write() {
    let mut w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let id: Id = phone.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    assert_eq!(
        sync(|| phone.set_secret(w.store.to_string(), "example".into(), "x".into())).err(),
        Some(MobileError::NotSignedIn)
    );
    assert!(!phone.signed_in());
    assert!(!phone.unlocked());
    assert!(read_back(&w)["example"].starts_with("hunter2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_saved_from_autofill_is_found_again_by_query() {
    let w = world().await;
    let phone = &w.phone.device;
    let store = w.store.to_string();
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let chat = app("com.example.chat", CERT);
    assert!(
        sync(|| phone.query(chat.clone(), None))
            .unwrap()
            .matches
            .is_empty()
    );
    let text = autofill_secret(chat.clone(), "dave".into(), "chatpw".into()).unwrap();
    sync(|| phone.set_secret(store.clone(), "chat".into(), text)).unwrap();
    let found = sync(|| phone.query(chat.clone(), None)).unwrap();
    assert_eq!(
        found
            .matches
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        ["chat"]
    );
    assert_eq!(found.matches[0].username, "dave");
    let credential = sync(|| phone.fill(found.request, store.clone(), "chat".into())).unwrap();
    assert_eq!(credential.password, b"chatpw");
    assert!(
        sync(|| phone.query(app("com.example.chat", &"AB".repeat(32)), None))
            .unwrap()
            .matches
            .is_empty()
    );

    let shop = web("shop.example.net");
    let text = autofill_secret(shop.clone(), "erin".into(), "shoppw".into()).unwrap();
    sync(|| phone.set_secret(store.clone(), "shop".into(), text)).unwrap();
    let found = sync(|| phone.query(shop.clone(), None)).unwrap();
    assert_eq!(found.matches[0].name, "shop");
    assert!(found.matches[0].exact);
    let credential = sync(|| phone.fill(shop, store.clone(), "shop".into())).unwrap();
    assert_eq!(
        (credential.username.as_str(), credential.password.as_slice()),
        ("erin", b"shoppw".as_slice())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_keep_the_offline_copy_current_and_need_the_server() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = &w.phone.device;
    let store = w.store.to_string();
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    sync(|| phone.reveal(store.clone(), "example".into())).unwrap();
    sync(|| phone.reveal(store.clone(), "login".into())).unwrap();
    sync(|| phone.reveal(store.clone(), "mail".into())).unwrap();
    assert_eq!(records(phone), 3);

    // A replaced value replaces its record, a new one gets one, and a
    // renamed or removed secret loses its record.
    sync(|| {
        phone.set_secret(
            store.clone(),
            "example".into(),
            "hunter3\nurl: https://example.com\nuser: alice".into(),
        )
    })
    .unwrap();
    sync(|| phone.set_secret(store.clone(), "bank".into(), "s3cret".into())).unwrap();
    sync(|| phone.rename_secret(store.clone(), "login".into(), "login/example".into())).unwrap();
    sync(|| phone.remove_secret(store.clone(), "mail".into())).unwrap();
    assert_eq!(records(phone), 2);
    assert!(!phone.state().contains("hunter3"));

    let away = without_network(phone, &w.phone.signer);
    let stores = sync(|| away.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(stores[0].secrets, ["bank", "example"]);
    assert!(
        sync(|| away.reveal(store.clone(), "example".into()))
            .unwrap()
            .starts_with(b"hunter3\n")
    );
    let credential =
        sync(|| away.fill(web("example.com"), store.clone(), "example".into())).unwrap();
    assert_eq!(credential.password, b"hunter3");
    assert_eq!(
        sync(|| away.set_secret(store.clone(), "bank".into(), "x".into())).err(),
        Some(refused(WriteRefusal::Offline))
    );

    // The reads of written values are reported like any other.
    let back = with_server(&away, &w.phone.signer, &w.harness.url);
    sync(|| back.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert_eq!(journal_len(&back), 0);
    assert_eq!(audited(&w, "object.read.offline"), 2);
}

/// Asserts that every store `device` shows agrees with a write to it: a
/// store shown as writable takes a new secret named `probe`, and any other
/// is refused. Returns the flags by store label.
fn writable_agrees(device: &Device, probe: &str) -> Vec<(String, bool)> {
    device
        .stores()
        .into_iter()
        .map(|view| {
            let written = sync(|| device.set_secret(view.id.clone(), probe.into(), "x".into()));
            assert_eq!(
                written.is_ok(),
                view.writable,
                "{}: writable is {} but the write answered {written:?}",
                view.label,
                view.writable
            );
            (view.label, view.writable)
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn stores_say_whether_a_write_is_accepted() {
    let mut w = world().await;
    set_offline_reads(&mut w, true);
    let phone = Arc::clone(&w.phone.device);
    let views = sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert!(views[0].writable);
    assert_eq!(writable_agrees(&phone, "writer"), [("Work".into(), true)]);

    let reader = bobs_phone(&mut w, StoreRoleChange::Reader).await;
    let views = sync(|| reader.device.unlock(Arc::clone(&reader.identity))).unwrap();
    assert!(!views[0].writable);
    assert_eq!(
        writable_agrees(&reader.device, "reader"),
        [("Work".into(), false)]
    );
    assert_eq!(
        sync(|| reader
            .device
            .set_secret(w.store.to_string(), "reader".into(), "x".into()))
        .err(),
        Some(refused(WriteRefusal::ReadOnly))
    );

    // Promoted to writer, the flag follows once the device fetched the log
    // that says so.
    let user = w
        .log
        .state()
        .active_device(reader.device.device_id().parse().unwrap())
        .unwrap()
        .user;
    sync(|| {
        w.alice.client.grant(
            &mut w.log,
            w.store,
            Principal::User(user),
            StoreRoleChange::Writer,
            None,
        )
    })
    .unwrap();
    assert!(!reader.device.stores()[0].writable);
    sync(|| reader.device.refresh()).unwrap();
    assert!(reader.device.stores()[0].writable);
    assert_eq!(
        writable_agrees(&reader.device, "promoted"),
        [("Work".into(), true)]
    );

    // The offline copy takes no writes.
    sync(|| phone.reveal(w.store.to_string(), "example".into())).unwrap();
    let away = without_network(&phone, &w.phone.signer);
    let views = sync(|| away.unlock(Arc::clone(&w.phone.identity))).unwrap();
    assert!(away.offline());
    assert!(!views[0].writable);
    assert_eq!(writable_agrees(&away, "offline"), [("Work".into(), false)]);

    // Neither does a release older than the organization requires.
    set_policy(&mut w, "min_client_version", serde_json::json!("9999.1.1"));
    sync(|| phone.refresh()).unwrap();
    assert!(!phone.stores()[0].writable);
    assert_eq!(
        writable_agrees(&phone, "outdated"),
        [("Work".into(), false)]
    );

    // Locked stores show nothing, so nothing is shown as writable.
    phone.lock();
    assert!(phone.stores().is_empty());
}

/// A world whose server knows the plans `tiny` (one byte of storage) and
/// `big` (unlimited), and lets a lapsed organization update one existing
/// entry a day; its organization has no plan yet.
async fn plan_world() -> World {
    let w = world_with(common::Options {
        extra: "[plans]\nlapsed_replacements_per_day = 1\n[plans.catalog.tiny]\nstorage_bytes = 1\n[plans.catalog.big]\n".into(),
        ..common::Options::default()
    })
    .await;
    sync(|| w.phone.device.unlock(Arc::clone(&w.phone.identity))).unwrap();
    w
}

async fn set_plan(w: &World, plan: &str, status: Status) {
    pasejo_server::plans::set_plan(&w.harness.state, w.org, Some(plan), Some(status))
        .await
        .unwrap();
}

const fn plan_refused(refusal: PlanRefusal) -> MobileError {
    MobileError::Plan { refusal }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_past_the_plans_storage_is_a_plan_limit() {
    let w = plan_world().await;
    set_plan(&w, "tiny", Status::Active).await;
    let store = w.store.to_string();
    assert_eq!(
        sync(|| w
            .phone
            .device
            .set_secret(store, "bank".into(), "s3cret".into())),
        Err(plan_refused(PlanRefusal::Limit))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lapsed_organization_refuses_a_new_secret_and_updates_one_a_day() {
    let w = plan_world().await;
    set_plan(&w, "big", Status::Lapsed).await;
    let phone = &w.phone.device;
    let store = w.store.to_string();
    assert_eq!(
        sync(|| phone.set_secret(store.clone(), "bank".into(), "s3cret".into())),
        Err(plan_refused(PlanRefusal::Lapsed))
    );
    sync(|| phone.set_secret(store.clone(), "example".into(), "hunter3".into())).unwrap();
    assert_eq!(
        sync(|| phone.set_secret(store.clone(), "example".into(), "hunter4".into())),
        Err(plan_refused(PlanRefusal::LapsedLimit))
    );
    assert_eq!(read_back(&w)["example"], "hunter3");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_organization_refuses_to_unlock() {
    let w = plan_world().await;
    let lapsed_at = w.harness.state.now() - READ_ONLY_FOR;
    w.harness
        .state
        .db
        .put_plan(
            w.org,
            &PlanRecord {
                plan: "big".into(),
                status: Status::Lapsed,
                lapsed_at: Some(lapsed_at),
                updated: lapsed_at,
                seats: None,
            },
        )
        .await
        .unwrap();
    w.phone.device.lock();
    assert_eq!(
        sync(|| w.phone.device.unlock(Arc::clone(&w.phone.identity))).map(|_| ()),
        Err(plan_refused(PlanRefusal::Disabled))
    );
}

/// The Android app's origin: `android:apk-key-hash:` and the base64url
/// SHA-256 of a signing certificate.
fn app_origin(certificate: &[u8]) -> String {
    format!(
        "android:apk-key-hash:{}",
        b64(&pasejo_protocol::encoding::sha256(certificate))
    )
}

/// A passkey-only server open to sign-ups that accepts the app origins of
/// `certificates`.
async fn app_server(certificates: &[&[u8]]) -> Harness {
    let origins: Vec<String> = certificates
        .iter()
        .map(|certificate| format!("\"{}\"", app_origin(certificate)))
        .collect();
    let mut options = common::passkeys::options();
    options.extra = format!("{}app_origins = [{}]\n", options.extra, origins.join(", "));
    Harness::start_with(options).await
}

fn app_client(certificate: &[u8]) -> PasskeyClient {
    PasskeyClient {
        origin: app_origin(certificate),
        redirect_uri: REDIRECT.into(),
        user_verified: true,
    }
}

/// A phone's local `passkeys` store, created empty.
fn passkeys_store(phone: &Phone) -> (Arc<FileStores>, Vec<u8>) {
    let files = FileStores::new();
    let bytes = files
        .create(
            "passkeys".into(),
            "passkeys".into(),
            "phone".into(),
            Arc::clone(&phone.identity),
        )
        .unwrap();
    (files, bytes)
}

/// Saves the edits of the `passkeys` store, whose file holds `current`, and
/// answers what the file holds afterwards.
fn save_passkeys(files: &FileStores, current: Vec<u8>) -> Vec<u8> {
    match files.save("passkeys".into(), current, None).unwrap() {
        SaveOutcome::Write { bytes } => {
            files.committed("passkeys".into(), bytes.clone()).unwrap();
            bytes
        }
        other => panic!("expected bytes to write, got {other:?}"),
    }
}

/// Begins a sign-up named `name` into the passkey `account` of the
/// `passkeys` store, whose file holds `current`, and answers the pending
/// sign-up and the bytes the app writes.
fn begin(
    phone: &Phone,
    client: PasskeyClient,
    name: &str,
    files: &Arc<FileStores>,
    current: Vec<u8>,
) -> Result<(PendingPasskeySignUp, Vec<u8>), MobileError> {
    let start = sync(|| {
        phone.device.begin_passkey_sign_up(
            client,
            name.into(),
            Arc::clone(files),
            "passkeys".into(),
            "account".into(),
            current,
            None,
        )
    })?;
    let SaveOutcome::Write { bytes } = start.save else {
        panic!("expected bytes to write, got {:?}", start.save);
    };
    Ok((start.pending.expect("a pending sign-up"), bytes))
}

fn finish(phone: &Phone, files: &Arc<FileStores>) -> Result<PasskeySignUp, MobileError> {
    sync(|| phone.device.finish_passkey_sign_up(Arc::clone(files)))
}

/// The whole sign-up as the app runs it: begin, write the save, report it
/// written, finish. Answers the account and what the file holds.
fn sign_up(
    phone: &Phone,
    client: PasskeyClient,
    name: &str,
    files: &Arc<FileStores>,
    current: Vec<u8>,
) -> Result<(PasskeySignUp, Vec<u8>), MobileError> {
    let (_, bytes) = begin(phone, client, name, files, current)?;
    files.committed("passkeys".into(), bytes.clone()).unwrap();
    Ok((finish(phone, files)?, bytes))
}

/// The phone after the system ended the app: the device restored from the
/// state the app saved, and the `passkeys` store opened from what its file
/// holds.
fn restart(phone: &Phone, state: String, file: Vec<u8>) -> (Phone, Arc<FileStores>) {
    let device = Device::restore(state, Arc::clone(&phone.signer), vec![]).unwrap();
    let files = FileStores::new();
    files
        .open(
            "passkeys".into(),
            "passkeys".into(),
            file,
            Arc::clone(&phone.identity),
        )
        .unwrap();
    (
        Phone {
            device,
            signer: Arc::clone(&phone.signer),
            agreement: Arc::clone(&phone.agreement),
            mlkem_seed: phone.mlkem_seed.clone(),
            identity: Arc::clone(&phone.identity),
        },
        files,
    )
}

/// How many passkeys the server holds, one per account created with one.
async fn registered_passkeys(harness: &Harness) -> i64 {
    sqlx::query_as::<_, (i64,)>("SELECT COUNT(*) FROM passkeys")
        .fetch_one(harness.state.db.pool())
        .await
        .unwrap()
        .0
}

fn refusal(refusal: PasskeyRefusal) -> MobileError {
    MobileError::Passkey { refusal }
}

const SIGNING_CERTIFICATE: &[u8] = b"the app's signing certificate";

/// The app-first sign-up: the phone creates the account passkey into its
/// local `passkeys` store and writes it, creates the account, founds the
/// organization as its first device, and after signing out signs in again
/// with the stored passkey, read back from the written file.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_signs_up_with_a_passkey_it_keeps_founds_and_signs_in_again() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let phone = phone(&harness);
    assert!(sync(|| phone.device.connect(None)).unwrap().passkeys);
    let (files, created) = passkeys_store(&phone);

    let (pending, bytes) = begin(
        &phone,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        created,
    )
    .unwrap();
    assert_eq!(pending.store, "passkeys");
    assert_eq!(pending.name, "account");
    assert_eq!(phone.device.pending_passkey_sign_up(), Some(pending));
    // No account exists before the finish.
    assert_eq!(registered_passkeys(&harness).await, 0);
    assert!(!phone.device.signed_in());
    // The state carries the sign-up without the passkey's private key.
    let state: serde_json::Value = serde_json::from_str(&phone.device.state()).unwrap();
    let mut fields: Vec<&str> = state["sign_up"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(
        fields,
        [
            "credential",
            "credential_id",
            "expires",
            "name",
            "state",
            "store",
            "token",
            "verifier"
        ]
    );
    let credential: serde_json::Value =
        serde_json::from_str(state["sign_up"]["credential"].as_str().unwrap()).unwrap();
    assert_eq!(credential["type"], "public-key");

    files.committed("passkeys".into(), bytes.clone()).unwrap();
    let signed_up = finish(&phone, &files).unwrap();
    assert!(phone.device.signed_in());
    assert_eq!(phone.device.pending_passkey_sign_up(), None);
    assert_eq!(signed_up.recovery_codes.len(), 10);
    assert_eq!(registered_passkeys(&harness).await, 1);
    let passkeys = files.passkeys("passkeys".into()).unwrap();
    assert_eq!(passkeys.len(), 1);
    assert_eq!(passkeys[0].name, "account");
    assert_eq!(passkeys[0].rp_id, "127.0.0.1");
    assert_eq!(passkeys[0].user_name, "Alice");
    assert_eq!(passkeys[0].algorithm, ML_DSA_87);
    assert!(passkeys[0].post_quantum);

    assert_eq!(phone.device.begin_founding("Acme".into()).unwrap(), "Acme");
    let founded = sync(|| phone.device.finish_founding()).unwrap();
    assert_eq!(founded.name, "Acme");
    assert!(founded.active);
    assert!(phone.device.organization().is_some());
    assert!(signed_up.account.parse::<Id>().is_ok());
    // The log the server hands out names the phone as an active device.
    assert!(sync(|| phone.device.refresh()).unwrap().active);

    sync(|| phone.device.sign_out()).unwrap();
    assert!(!phone.device.signed_in());

    // The app starts again: the store opens from the file it wrote.
    let (_, reopened) = restart(&phone, phone.device.state(), bytes);
    sync(|| {
        phone.device.sign_in_with_passkey(
            app_client(SIGNING_CERTIFICATE),
            Arc::clone(&reopened),
            "passkeys".into(),
            "account".into(),
        )
    })
    .unwrap();
    assert!(phone.device.signed_in());
    let info = sync(|| phone.device.refresh()).unwrap();
    assert!(info.active);
}

/// The system ends the app after the sign-up began and the app saved its
/// state, before the store's save was written: the restarted app finds the
/// sign-up, but the file holds no passkey, so no account is created and the
/// sign-up is over.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_ended_before_its_save_leaves_no_account_and_no_passkey() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let phone = phone(&harness);
    let (files, created) = passkeys_store(&phone);
    begin(
        &phone,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        created.clone(),
    )
    .unwrap();
    let state = phone.device.state();
    drop(files);

    let (restarted, files) = restart(&phone, state, created.clone());
    assert!(restarted.device.pending_passkey_sign_up().is_some());
    assert!(files.passkeys("passkeys".into()).unwrap().is_empty());
    assert_eq!(
        finish(&restarted, &files).unwrap_err(),
        refusal(PasskeyRefusal::NotSaved)
    );
    assert_eq!(restarted.device.pending_passkey_sign_up(), None);
    assert!(!restarted.device.signed_in());
    assert_eq!(registered_passkeys(&harness).await, 0);
    assert_eq!(
        finish(&restarted, &files).unwrap_err(),
        refusal(PasskeyRefusal::NoSignUp)
    );

    // The app begins again from a clean slate.
    let (signed_up, _) = sign_up(
        &restarted,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        created,
    )
    .unwrap();
    assert_eq!(signed_up.recovery_codes.len(), 10);
    assert_eq!(registered_passkeys(&harness).await, 1);
}

/// The system ends the app after the save was written and before the
/// finish: the restarted app finishes the sign-up from the saved state and
/// the written file, once. A second finish finds nothing to finish and
/// creates no second account.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_ended_after_its_save_finishes_once_after_a_restart() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let phone = phone(&harness);
    let (files, created) = passkeys_store(&phone);
    let (_, bytes) = begin(
        &phone,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        created,
    )
    .unwrap();
    let state = phone.device.state();
    files.committed("passkeys".into(), bytes.clone()).unwrap();
    drop(files);
    assert_eq!(registered_passkeys(&harness).await, 0);

    let (restarted, files) = restart(&phone, state, bytes);
    assert_eq!(files.passkeys("passkeys".into()).unwrap().len(), 1);
    let signed_up = finish(&restarted, &files).unwrap();
    assert_eq!(signed_up.recovery_codes.len(), 10);
    assert!(restarted.device.signed_in());
    assert_eq!(registered_passkeys(&harness).await, 1);
    assert_eq!(
        finish(&restarted, &files).unwrap_err(),
        refusal(PasskeyRefusal::NoSignUp)
    );
    assert_eq!(registered_passkeys(&harness).await, 1);
    assert!(restarted.device.signed_in());

    sync(|| restarted.device.sign_out()).unwrap();
    sync(|| {
        restarted.device.sign_in_with_passkey(
            app_client(SIGNING_CERTIFICATE),
            Arc::clone(&files),
            "passkeys".into(),
            "account".into(),
        )
    })
    .unwrap();
    assert!(restarted.device.signed_in());
}

/// A finish after the server's five-minute ceremony window is refused. In
/// the process that began the sign-up the refusal is certain; after a
/// restart an earlier attempt may have reached the server, so the core
/// reports it unconfirmed and a sign-in with the passkey tells. Either way
/// the app removes the saved passkey and begins again, which creates one
/// account.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_past_its_window_is_refused_and_begins_again_after_removing_the_passkey() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let phone = phone(&harness);
    let (files, created) = passkeys_store(&phone);

    let (_, bytes) = begin(
        &phone,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        created,
    )
    .unwrap();
    files.committed("passkeys".into(), bytes.clone()).unwrap();
    harness.advance(300_001);
    assert_eq!(
        finish(&phone, &files).unwrap_err(),
        refusal(PasskeyRefusal::NotAccepted)
    );
    assert_eq!(phone.device.pending_passkey_sign_up(), None);
    assert!(!phone.device.signed_in());
    // The phone signs its requests with the system clock, so the server's
    // clock goes back to it once the window has passed.
    harness.advance(-300_001);
    files
        .remove_passkey("passkeys".into(), "account".into())
        .unwrap();
    let bytes = save_passkeys(&files, bytes);

    let (_, saved) = begin(
        &phone,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        bytes,
    )
    .unwrap();
    files.committed("passkeys".into(), saved.clone()).unwrap();
    let state = phone.device.state();
    harness.advance(300_001);
    let (restarted, files) = restart(&phone, state, saved.clone());
    assert_eq!(
        finish(&restarted, &files).unwrap_err(),
        refusal(PasskeyRefusal::Unconfirmed)
    );
    assert_eq!(restarted.device.pending_passkey_sign_up(), None);
    assert!(!restarted.device.signed_in());
    harness.advance(-300_001);
    // No account holds the passkey, so it does not sign in.
    let checked = sync(|| {
        restarted.device.sign_in_with_passkey(
            app_client(SIGNING_CERTIFICATE),
            Arc::clone(&files),
            "passkeys".into(),
            "account".into(),
        )
    });
    assert_eq!(checked.unwrap_err(), refusal(PasskeyRefusal::NotAccepted));
    files
        .remove_passkey("passkeys".into(), "account".into())
        .unwrap();
    let bytes = save_passkeys(&files, saved);
    assert_eq!(registered_passkeys(&harness).await, 0);

    let (signed_up, _) = sign_up(
        &restarted,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &files,
        bytes,
    )
    .unwrap();
    assert_eq!(signed_up.recovery_codes.len(), 10);
    assert!(restarted.device.signed_in());
    assert_eq!(registered_passkeys(&harness).await, 1);
}

/// An origin the server does not list is refused at the finish: nobody is
/// signed in, no account exists, and the app removes the saved passkey. An
/// origin of no known platform never reaches the server.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_up_from_an_unlisted_or_foreign_origin_is_refused() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let phone = phone(&harness);
    let (files, created) = passkeys_store(&phone);

    let (_, bytes) = begin(
        &phone,
        app_client(b"a repackaged app's certificate"),
        "Mallory",
        &files,
        created.clone(),
    )
    .unwrap();
    files.committed("passkeys".into(), bytes.clone()).unwrap();
    assert_eq!(
        finish(&phone, &files).unwrap_err(),
        refusal(PasskeyRefusal::NotAccepted)
    );
    assert!(!phone.device.signed_in());
    assert_eq!(phone.device.pending_passkey_sign_up(), None);
    assert_eq!(registered_passkeys(&harness).await, 0);
    files
        .remove_passkey("passkeys".into(), "account".into())
        .unwrap();
    save_passkeys(&files, bytes);
    assert!(files.passkeys("passkeys".into()).unwrap().is_empty());

    let mut web = app_client(SIGNING_CERTIFICATE);
    web.origin = harness.url.clone();
    let (other, other_created) = passkeys_store(&phone);
    assert_eq!(
        begin(&phone, web, "Mallory", &other, other_created.clone()).unwrap_err(),
        refusal(PasskeyRefusal::AppOrigin)
    );
    // Nothing stays in the store's edits.
    assert_eq!(
        other.save("passkeys".into(), other_created, None).unwrap(),
        SaveOutcome::Unchanged
    );

    // A server that lists no app origins takes the app's sign-up from the
    // browser only.
    let browser_only = Harness::start_with(common::passkeys::options()).await;
    let elsewhere = common::phones::phone(&browser_only);
    let (other_files, other_created) = passkeys_store(&elsewhere);
    let error = sign_up(
        &elsewhere,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &other_files,
        other_created,
    )
    .unwrap_err();
    assert_eq!(error, refusal(PasskeyRefusal::NotAccepted));
    assert!(!elsewhere.device.signed_in());
    assert_eq!(registered_passkeys(&browser_only).await, 0);
}

/// A passkey from another store, registered at another server with the
/// same relying party, is unknown here and signs nobody in.
#[tokio::test(flavor = "multi_thread")]
async fn an_assertion_with_another_stores_passkey_is_refused() {
    let harness = app_server(&[SIGNING_CERTIFICATE]).await;
    let alice = phone(&harness);
    let (alice_files, created) = passkeys_store(&alice);
    sign_up(
        &alice,
        app_client(SIGNING_CERTIFICATE),
        "Alice",
        &alice_files,
        created,
    )
    .unwrap();

    let other = app_server(&[SIGNING_CERTIFICATE]).await;
    let mallory = phone(&other);
    let (mallory_files, created) = passkeys_store(&mallory);
    sign_up(
        &mallory,
        app_client(SIGNING_CERTIFICATE),
        "Mallory",
        &mallory_files,
        created,
    )
    .unwrap();
    assert_eq!(
        mallory_files.passkeys("passkeys".into()).unwrap()[0].rp_id,
        alice_files.passkeys("passkeys".into()).unwrap()[0].rp_id
    );

    let phone = phone(&harness);
    let error = sync(|| {
        phone.device.sign_in_with_passkey(
            app_client(SIGNING_CERTIFICATE),
            Arc::clone(&mallory_files),
            "passkeys".into(),
            "account".into(),
        )
    })
    .unwrap_err();
    assert_eq!(error, refusal(PasskeyRefusal::NotAccepted));
    assert!(!phone.device.signed_in());

    // Alice's own passkey, from a phone whose origin the server does not
    // list, is refused as well.
    let error = sync(|| {
        phone.device.sign_in_with_passkey(
            app_client(b"a repackaged app's certificate"),
            Arc::clone(&alice_files),
            "passkeys".into(),
            "account".into(),
        )
    })
    .unwrap_err();
    assert_eq!(error, refusal(PasskeyRefusal::NotAccepted));
    sync(|| {
        phone.device.sign_in_with_passkey(
            app_client(SIGNING_CERTIFICATE),
            Arc::clone(&alice_files),
            "passkeys".into(),
            "account".into(),
        )
    })
    .unwrap();
    assert!(phone.device.signed_in());
}

fn server_store(id: &str) -> StoreRef {
    StoreRef::Server { id: id.into() }
}

fn file_store(id: &str) -> StoreRef {
    StoreRef::File { id: id.into() }
}

fn move_or_copy(
    from: StoreRef,
    name: &str,
    to: StoreRef,
    entry: TransferEntry,
    mode: TransferMode,
) -> TransferRequest {
    TransferRequest {
        from,
        name: name.into(),
        to,
        new_name: name.into(),
        entry,
        mode,
        overwrite: false,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_copies_and_moves_entries_between_server_stores_and_store_files() {
    let mut w = world().await;
    let (ops_ring, _) = sync(|| w.alice.client.new_store(&mut w.log, "Ops")).unwrap();
    let phone = Arc::clone(&w.phone.device);
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let work = w.store.to_string();
    let ops = ops_ring.store.to_string();
    let files = FileStores::new();
    let file_bytes = files
        .create(
            "f".into(),
            "personal".into(),
            "phone".into(),
            Arc::clone(&w.phone.identity),
        )
        .unwrap();

    // The confirmation screen: a store file is read by other keys than a
    // server store, two server stores of the same people are not.
    let readers =
        sync(|| phone.transfer_readers(Arc::clone(&files), server_store(&work), file_store("f")))
            .unwrap();
    assert!(readers.differ);
    assert_eq!(readers.target.len(), 1);
    assert_eq!(readers.target[0].name, "phone");
    let readers = sync(|| {
        phone.transfer_readers(Arc::clone(&files), server_store(&work), server_store(&ops))
    })
    .unwrap();
    assert!(!readers.differ);
    assert_eq!(readers.target[0].name, "alice@example.com");

    // Between two server stores a move is done once both commits are.
    let outcome = sync(|| {
        phone.transfer(
            Arc::clone(&files),
            move_or_copy(
                server_store(&work),
                "login",
                server_store(&ops),
                TransferEntry::Secret,
                TransferMode::Move,
            ),
        )
    })
    .unwrap();
    assert_eq!(outcome, TransferOutcome::Done { save: vec![] });
    assert!(!read_back(&w).contains_key("login"));
    assert!(
        sync(|| phone.reveal(ops.clone(), "login".into()))
            .unwrap()
            .starts_with(b"pw2\n")
    );

    // A one-time password copies into the store file with its parameters.
    let outcome = sync(|| {
        phone.transfer(
            Arc::clone(&files),
            move_or_copy(
                server_store(&work),
                "example",
                file_store("f"),
                TransferEntry::OneTimePassword,
                TransferMode::Copy,
            ),
        )
    })
    .unwrap();
    assert_eq!(
        outcome,
        TransferOutcome::Done {
            save: vec!["f".into()]
        }
    );
    // Each code has its own reading of the clock. The server's is taken
    // between the file's two, so it belongs to the step of one of them even
    // when a step ends meanwhile.
    let file_code = || files.totp("f".into(), "example".into()).unwrap().code;
    let before = file_code();
    let original = sync(|| phone.totp(work.clone(), "example".into()))
        .unwrap()
        .code;
    let after = file_code();
    assert!(
        original == before || original == after,
        "the server's code {original:?} is neither {before:?} nor {after:?}"
    );

    // A move into the store file keeps the server's copy until the file
    // holding the entry is written.
    let TransferOutcome::SaveTarget { target, pending } = sync(|| {
        phone.transfer(
            Arc::clone(&files),
            move_or_copy(
                server_store(&work),
                "mail",
                file_store("f"),
                TransferEntry::Secret,
                TransferMode::Move,
            ),
        )
    })
    .unwrap() else {
        panic!("a move into a store file waits for its save");
    };
    assert_eq!(target, "f");
    assert_eq!(
        sync(|| phone.finish_move(Arc::clone(&files), pending.clone())),
        Err(MobileError::Transfer {
            refusal: TransferRefusal::TargetNotSaved
        })
    );
    assert!(read_back(&w).contains_key("mail"));
    let SaveOutcome::Write { bytes } = files.save("f".into(), file_bytes, None).unwrap() else {
        panic!("expected bytes to write");
    };
    files.committed("f".into(), bytes).unwrap();
    assert_eq!(
        sync(|| phone.finish_move(Arc::clone(&files), pending)).unwrap(),
        TransferOutcome::Done { save: vec![] }
    );
    assert!(!read_back(&w).contains_key("mail"));
    assert!(
        files
            .reveal("f".into(), "mail".into())
            .unwrap()
            .starts_with(b"mailpw\n")
    );

    // Out of the store file into a server store the move is immediate,
    // and the app saves the file without the entry.
    let outcome = sync(|| {
        phone.transfer(
            Arc::clone(&files),
            move_or_copy(
                file_store("f"),
                "mail",
                server_store(&ops),
                TransferEntry::Secret,
                TransferMode::Move,
            ),
        )
    })
    .unwrap();
    assert_eq!(
        outcome,
        TransferOutcome::Done {
            save: vec!["f".into()]
        }
    );
    assert_eq!(
        files.reveal("f".into(), "mail".into()),
        Err(MobileError::NotFound)
    );
    assert!(
        sync(|| phone.reveal(ops.clone(), "mail".into()))
            .unwrap()
            .starts_with(b"mailpw\n")
    );

    // A taken name stays unless the request overwrites it.
    let taken = move_or_copy(
        server_store(&work),
        "example",
        server_store(&ops),
        TransferEntry::Secret,
        TransferMode::Copy,
    );
    sync(|| phone.set_secret(ops.clone(), "example".into(), "ops".into())).unwrap();
    assert_eq!(
        sync(|| phone.transfer(Arc::clone(&files), taken.clone())),
        Err(MobileError::Transfer {
            refusal: TransferRefusal::TargetTaken
        })
    );
    assert_eq!(
        sync(|| phone.reveal(ops.clone(), "example".into())).unwrap(),
        b"ops"
    );
    sync(|| {
        phone.transfer(
            Arc::clone(&files),
            TransferRequest {
                overwrite: true,
                ..taken
            },
        )
    })
    .unwrap();
    assert!(
        sync(|| phone.reveal(ops.clone(), "example".into()))
            .unwrap()
            .starts_with(b"hunter2\n")
    );

    // Leaving the organization's stores for a store file is an export.
    set_policy(&mut w, "export_allowed", serde_json::json!(false));
    sync(|| phone.refresh()).unwrap();
    let denial = denied(sync(|| {
        phone.transfer(
            Arc::clone(&files),
            move_or_copy(
                server_store(&work),
                "example",
                file_store("f"),
                TransferEntry::Secret,
                TransferMode::Copy,
            ),
        )
    }));
    assert_eq!(denial.key, "export_allowed");
    sync(|| {
        phone.transfer(
            Arc::clone(&files),
            TransferRequest {
                new_name: "example-copy".into(),
                ..move_or_copy(
                    server_store(&work),
                    "example",
                    server_store(&ops),
                    TransferEntry::Secret,
                    TransferMode::Copy,
                )
            },
        )
    })
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_classic_phone_moves_its_keys_and_opens_its_stores_throughout() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    for label in ["Work", "Home"] {
        sync(|| alice.client.new_store(&mut log, label)).unwrap();
    }
    let phone = classic_phone(&harness);
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(&harness, &phone, "alice").await;
    let genesis = log.genesis_hash().to_string();
    sync(|| phone.device.join(org.to_string(), genesis)).unwrap();
    approve(&alice, &mut log, &phone);
    assert!(phone.device.keys_moved());

    let moved = stranger();
    sync(|| phone.device.change_keys(Arc::clone(&moved))).unwrap();
    assert!(!phone.device.keys_moved());
    // Until the stores rotate, their keys are wrapped to the old recipient.
    let alone = sync(|| phone.device.unlock(Arc::clone(&moved)));
    assert!(alone.as_ref().map_or(true, Vec::is_empty), "{alone:?}");
    let stores = sync(|| {
        phone
            .device
            .unlock_moving(Arc::clone(&moved), Arc::clone(&phone.identity))
    })
    .unwrap();
    assert_eq!(stores.len(), 2);

    sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    sync(|| phone.device.refresh()).unwrap();
    assert!(phone.device.keys_moved());
    let stores = sync(|| phone.device.unlock(Arc::clone(&moved))).unwrap();
    assert_eq!(stores.len(), 2);
    let stores = sync(|| {
        phone
            .device
            .unlock_moving(Arc::clone(&moved), Arc::clone(&phone.identity))
    })
    .unwrap();
    assert_eq!(stores.len(), 2);
}

fn nobody_founds() -> common::Options {
    common::Options {
        extra: "[orgs]\ncreation = \"nobody\"\n".into(),
        ..common::Options::default()
    }
}

/// A self-hosted server says whether the account may found an organization
/// and takes no founding requests: its configuration alone decides.
#[tokio::test(flavor = "multi_thread")]
async fn a_self_hosted_server_says_whether_the_account_may_found_and_takes_no_requests() {
    let harness = Harness::start_with(nobody_founds()).await;
    let phone = phone(&harness);
    assert_eq!(
        sync(|| phone.device.founding()),
        Err(MobileError::NotSignedIn)
    );
    sign_in(&harness, &phone, "bob").await;
    assert_eq!(
        sync(|| phone.device.founding()).unwrap(),
        Founding {
            may_found: Some(false),
            request: None,
            invite_only: false,
            may_request: false,
        }
    );
    assert_eq!(
        sync(|| phone.device.request_founding(None)),
        Err(MobileError::Founding {
            refusal: FoundingRefusal::NoRequests
        })
    );

    let open = Harness::start().await;
    let phone = common::phones::phone(&open);
    sign_in(&open, &phone, "carol").await;
    let founding = sync(|| phone.device.founding()).unwrap();
    assert_eq!(founding.may_found, Some(true));
    assert_eq!(founding.request, None);
    assert!(!founding.may_request);
}

/// Against the hosted service's founding by invitation, a refused account
/// asks for early access with an optional note, sees its request wait, be
/// declined, asked again and granted, and asking twice answers the state.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_account_requests_early_access_and_follows_its_request() {
    let front = Arc::new(common::hosted::Front::default());
    let harness = Harness::start_with(common::Options {
        wrap: Some(front.wrap()),
        ..nobody_founds()
    })
    .await;
    let phone = phone(&harness);
    sign_in(&harness, &phone, "bob").await;
    let founding = sync(|| phone.device.founding()).unwrap();
    assert_eq!(
        founding,
        Founding {
            may_found: Some(false),
            request: Some(FoundingRequestState::None),
            invite_only: true,
            may_request: true,
        }
    );

    // Notes the server would refuse never leave the phone.
    let long = "é".repeat(pasejo_mobile::max_founding_note() as usize + 1);
    assert_eq!(
        sync(|| phone.device.request_founding(Some(long))),
        Err(MobileError::Founding {
            refusal: FoundingRefusal::NoteTooLong
        })
    );
    assert_eq!(
        sync(|| phone.device.request_founding(Some("line\nbreak".into()))),
        Err(MobileError::Founding {
            refusal: FoundingRefusal::NoteControlCharacter
        })
    );
    assert_eq!(front.notes(), Vec::<Option<String>>::new());

    let longest = "é".repeat(pasejo_mobile::max_founding_note() as usize);
    assert_eq!(
        sync(|| phone
            .device
            .request_founding(Some(format!("  {longest}  ")))),
        Ok(FoundingRequestState::Pending)
    );
    assert_eq!(front.notes(), [Some(longest.clone())]);
    let founding = sync(|| phone.device.founding()).unwrap();
    assert_eq!(founding.request, Some(FoundingRequestState::Pending));
    assert!(!founding.may_request);
    // Asking again while the request waits answers its state and stores
    // nothing.
    assert_eq!(
        sync(|| phone.device.request_founding(None)),
        Ok(FoundingRequestState::Pending)
    );
    assert_eq!(front.notes().len(), 1);

    front.decide(false);
    let founding = sync(|| phone.device.founding()).unwrap();
    assert_eq!(founding.request, Some(FoundingRequestState::Declined));
    assert_eq!(founding.may_found, Some(false));
    assert!(founding.may_request);
    assert_eq!(
        sync(|| phone.device.request_founding(Some("   ".into()))),
        Ok(FoundingRequestState::Pending)
    );
    assert_eq!(front.notes(), [Some(longest), None]);

    front.decide(true);
    let founding = sync(|| phone.device.founding()).unwrap();
    assert_eq!(founding.request, Some(FoundingRequestState::Granted));
    assert_eq!(founding.may_found, Some(true));
    assert!(!founding.may_request);
    assert_eq!(
        sync(|| phone.device.request_founding(None)),
        Ok(FoundingRequestState::Granted)
    );
    assert_eq!(front.notes().len(), 2);
}

/// A member's phone sees that person's other pending devices, approves one
/// by the link it scanned and refuses one nobody recognizes.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_approves_and_refuses_the_persons_other_devices() {
    let w = world().await;
    let alice = &w.phone.device;
    assert_eq!(sync(|| alice.own_pending_devices()).unwrap(), Vec::new());
    let genesis = w.log.genesis_hash().to_string();
    let join = async |name: &str| {
        let new = newcomer(&w.harness, name).await;
        sync(|| new.device.join(w.org.to_string(), genesis.clone())).unwrap();
        new
    };
    let tablet = join("alice").await;
    let stranger = join("alice").await;
    let bob = join("bob").await;

    let pending = sync(|| alice.own_pending_devices()).unwrap();
    let ids: Vec<_> = pending.iter().map(|device| device.device.clone()).collect();
    assert_eq!(ids.len(), 2);
    assert!(!ids.contains(&bob.device.device_id()));
    let own = pending
        .iter()
        .find(|device| device.device == tablet.device.device_id())
        .unwrap();
    assert_eq!(own.fingerprint, tablet.device.fingerprint());
    assert_eq!(own.approval_code.len(), 19);
    assert!(!own.automatic);

    let link = format!(
        "pasejo-approve:1:{}:{}:{}",
        w.org,
        own.device,
        own.fingerprint.replace(' ', "")
    );
    let scanned = pasejo_mobile::parse_approval_link(link.clone()).unwrap();
    assert_eq!(scanned.device, own.device);
    let approve = |device: String| {
        sync(|| {
            alice.administer_org(OrgChange::ApproveDevice {
                device,
                fingerprint: link.clone(),
            })
        })
    };
    assert_eq!(
        approve(stranger.device.device_id()),
        Err(MobileError::Admin {
            refusal: AdminRefusal::FingerprintMismatch
        })
    );
    assert_eq!(approve(own.device.clone()), Ok(ChangeOutcome::Recorded));

    let refuse = || sync(|| alice.refuse_device(stranger.device.device_id()));
    assert_eq!(refuse(), Ok(()));
    assert_eq!(
        refuse(),
        Err(MobileError::Admin {
            refusal: AdminRefusal::NotPending {
                device: stranger.device.device_id()
            }
        })
    );
    assert_eq!(sync(|| alice.own_pending_devices()).unwrap(), Vec::new());
}

/// Alice's phone, an admin's device, approves Bob's phone after comparing
/// its fingerprint, manages a team and turns two-admin on, which Bob's
/// phone co-signs once Bob is an admin.
#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_manages_the_organization() {
    let w = world().await;
    let alice = &w.phone.device;
    let view = sync(|| alice.admin_view()).unwrap();
    assert_eq!(view.name, "Acme");
    assert_eq!(view.members.len(), 1);
    assert_eq!(view.members[0].role, OrgRole::Admin);
    assert_eq!(view.members[0].email, "alice@example.com");
    assert_eq!(view.devices.len(), 2);
    assert_eq!(view.pending, Vec::new());

    let bob = phone(&w.harness);
    sync(|| bob.device.connect(None)).unwrap();
    sign_in(&w.harness, &bob, "bob").await;
    let genesis = w.log.genesis_hash().to_string();
    sync(|| bob.device.join(w.org.to_string(), genesis)).unwrap();
    let pending = sync(|| alice.admin_view()).unwrap().pending;
    assert_eq!(pending.len(), 1);
    let pending = &pending[0];
    assert_eq!(pending.device, bob.device.device_id());
    assert_eq!(pending.email, "bob@example.com");
    assert!(!pending.member);
    assert_eq!(pending.fingerprint, bob.device.fingerprint());

    let approve = |fingerprint: String| OrgChange::ApproveDevice {
        device: pending.device.clone(),
        fingerprint,
    };
    // Not a member yet, so the approval is refused before signing.
    assert!(matches!(
        sync(|| alice.administer_org(approve(pending.fingerprint.clone()))),
        Err(MobileError::Admin {
            refusal: AdminRefusal::NotMember { .. }
        })
    ));
    let member = OrgChange::SetRole {
        user: pending.user.clone(),
        role: RoleChoice::Member,
    };
    assert_eq!(
        sync(|| alice.administer_org(member)).unwrap(),
        ChangeOutcome::Recorded
    );
    assert_eq!(
        sync(|| alice.administer_org(approve("00".into()))),
        Err(MobileError::Admin {
            refusal: AdminRefusal::FingerprintMismatch
        })
    );
    assert_eq!(
        sync(|| alice.administer_org(approve(pending.fingerprint.clone()))).unwrap(),
        ChangeOutcome::Recorded
    );
    assert!(sync(|| bob.device.enrollment()).unwrap().active);

    // A member's phone changes nothing.
    let refused = sync(|| {
        bob.device
            .administer_org(OrgChange::CreateTeam { name: "ops".into() })
    });
    assert!(
        matches!(refused, Err(MobileError::Refused { .. })),
        "{refused:?}"
    );

    sync(|| alice.administer_org(OrgChange::CreateTeam { name: "ops".into() })).unwrap();
    let exists = sync(|| alice.administer_org(OrgChange::CreateTeam { name: "OPS".into() }));
    assert_eq!(
        exists,
        Err(MobileError::Admin {
            refusal: AdminRefusal::TeamExists { name: "OPS".into() }
        })
    );
    let team = sync(|| alice.admin_view()).unwrap().teams[0].team.clone();
    sync(|| {
        alice.administer_org(OrgChange::SetTeamMember {
            team: team.clone(),
            user: pending.user.clone(),
            member: true,
        })
    })
    .unwrap();
    let view = sync(|| alice.admin_view()).unwrap();
    let bob_view = view
        .members
        .iter()
        .find(|member| member.user == pending.user)
        .unwrap();
    assert_eq!(bob_view.teams, vec!["ops".to_owned()]);
    sync(|| alice.administer_org(OrgChange::DeleteTeam { team: team.clone() })).unwrap();
    assert_eq!(sync(|| alice.admin_view()).unwrap().teams, Vec::new());

    let unchanged = sync(|| {
        alice.administer_org(OrgChange::ChangeSettings {
            change: SettingsChange::default(),
        })
    });
    assert_eq!(
        unchanged,
        Err(MobileError::Admin {
            refusal: AdminRefusal::Unchanged
        })
    );
    let notices = sync(|| {
        alice.settings_notices(SettingsChange {
            offline_reads: Some(true),
            ..SettingsChange::default()
        })
    })
    .unwrap();
    assert_eq!(notices, vec![SettingsNotice::OfflineReads]);

    sync(|| {
        alice.administer_org(OrgChange::SetRole {
            user: pending.user.clone(),
            role: RoleChoice::Admin,
        })
    })
    .unwrap();
    let two_admin = OrgChange::ChangeSettings {
        change: SettingsChange {
            two_admin: Some(true),
            ..SettingsChange::default()
        },
    };
    let ChangeOutcome::Proposed { proposal } = sync(|| alice.administer_org(two_admin)).unwrap()
    else {
        panic!("turning two-admin on was not proposed");
    };
    let proposals = sync(|| bob.device.proposals()).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].proposal, proposal);
    assert_eq!(proposals[0].kind, "org.settings");
    let unknown = Id::random().to_string();
    assert_eq!(
        sync(|| bob.device.cosign(unknown.clone())),
        Err(MobileError::Admin {
            refusal: AdminRefusal::UnknownProposal { proposal: unknown }
        })
    );
    sync(|| bob.device.cosign(proposal)).unwrap();
    assert!(sync(|| alice.admin_view()).unwrap().settings.two_admin);
}

/// Bob's phone, built by `make`, joins, becomes a member and is approved,
/// with no store grant. Returns it with Bob's user.
async fn members_phone(w: &mut World, make: fn(&Harness) -> Phone) -> (Phone, Id) {
    let bob = make(&w.harness);
    sync(|| bob.device.connect(None)).unwrap();
    sign_in(&w.harness, &bob, "bob").await;
    let genesis = w.log.genesis_hash().to_string();
    sync(|| bob.device.join(w.org.to_string(), genesis)).unwrap();
    let id: Id = bob.device.device_id().parse().unwrap();
    let user = sync(|| {
        let enrollment = w
            .alice
            .client
            .enrollments(w.org)
            .unwrap()
            .into_iter()
            .find(|enrollment| enrollment.device.id == id)
            .unwrap();
        let user = enrollment.device.user;
        w.alice
            .client
            .append_fresh(
                &mut w.log,
                Body::MemberRole {
                    user,
                    role: RoleChange::Member,
                },
            )
            .unwrap();
        w.alice
            .client
            .append_fresh(
                &mut w.log,
                Body::DeviceAdd {
                    device: enrollment.device,
                },
            )
            .unwrap();
        user
    });
    (bob, user)
}

fn grant(store: &str, user: Id, role: pasejo_mobile::StoreRoleChoice) -> OrgChange {
    OrgChange::GrantStore {
        store: store.to_owned(),
        holder: pasejo_mobile::GrantHolder::User {
            user: user.to_string(),
        },
        role,
        expires: None,
    }
}

/// Whether `outcomes` hold a finished action that `matches` picks.
fn done(
    outcomes: &[pasejo_mobile::ActionOutcome],
    matches: impl Fn(&pasejo_mobile::PendingAction) -> bool,
) -> bool {
    outcomes.iter().any(|outcome| {
        outcome.result == pasejo_mobile::ActionResult::Done && matches(&outcome.action)
    })
}

/// Alice's phone creates a store, grants Bob a reader role, settles the
/// keys so Bob's phone opens it, removes the grant and settles the new
/// epoch, keeps writing under it and finally deletes the store.
#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_administers_a_store() {
    use pasejo_mobile::{PendingAction, StoreRoleChoice};
    let mut w = world().await;
    let (bob, bob_user) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();

    assert_eq!(
        sync(|| alice.create_store("  ".into())),
        Err(MobileError::Admin {
            refusal: AdminRefusal::EmptyLabel
        })
    );
    let view = sync(|| alice.create_store("Team".into())).unwrap();
    assert_eq!(view.label, "Team");
    assert!(view.writable);
    assert!(alice.stores().iter().any(|store| store.id == view.id));
    let store = view.id;
    let id: Id = store.parse().unwrap();
    let label = sync(|| {
        w.log = w
            .alice
            .client
            .fetch_log(w.org, Some(w.log.clone()), None)
            .unwrap();
        let ring = w
            .alice
            .client
            .keys(&w.log, id, &w.alice.identities())
            .unwrap();
        w.alice
            .client
            .index(&w.log, &ring, None)
            .unwrap()
            .plain
            .label
    });
    assert_eq!(label, "Team");
    sync(|| alice.set_secret(store.clone(), "db".into(), "s3cret".into())).unwrap();

    let mut reader = grant(&store, bob_user, StoreRoleChoice::Reader);
    if let OrgChange::GrantStore { expires, .. } = &mut reader {
        *expires = Some(4_102_444_800_000);
    }
    assert_eq!(
        sync(|| alice.administer_org(reader)),
        Ok(ChangeOutcome::Recorded)
    );
    let outcomes = sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();
    assert!(
        done(&outcomes, |action| matches!(
            action,
            PendingAction::WrapKeys { store: target, .. } if *target == store
        )),
        "{outcomes:?}"
    );
    sync(|| bob.device.unlock(Arc::clone(&bob.identity))).unwrap();
    assert_eq!(
        sync(|| bob.device.reveal(store.clone(), "db".into())).unwrap(),
        b"s3cret"
    );

    assert_eq!(
        sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Remove))),
        Ok(ChangeOutcome::Recorded)
    );
    let outcomes = sync(|| alice.run_store_actions(None, None)).unwrap();
    assert!(
        done(&outcomes, |action| matches!(
            action,
            PendingAction::RotateEpoch { store: target, .. } if *target == store
        )),
        "{outcomes:?}"
    );
    // The held keys moved to the new epoch, so the write is not refused
    // as rekeyed.
    sync(|| alice.set_secret(store.clone(), "db2".into(), "fresh".into())).unwrap();
    sync(|| bob.device.unlock(Arc::clone(&bob.identity))).unwrap();
    assert!(sync(|| bob.device.reveal(store.clone(), "db2".into())).is_err());

    assert_eq!(
        sync(|| alice.administer_org(OrgChange::DeleteStore {
            store: store.clone()
        })),
        Ok(ChangeOutcome::Recorded)
    );
    assert!(!alice.stores().iter().any(|view| view.id == store));
    let view = sync(|| alice.admin_view()).unwrap();
    assert!(!view.stores.iter().any(|grants| grants.store == store));
}

/// Store administration is refused to a member who is no store admin, to
/// a reader, to a locked phone and to a release the policy calls outdated.
#[tokio::test(flavor = "multi_thread")]
async fn store_administration_is_refused_where_it_must_be() {
    use pasejo_mobile::StoreRoleChoice;
    let mut w = world().await;
    let (bob, bob_user) = members_phone(&mut w, phone).await;
    let alice = Arc::clone(&w.phone.device);
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let store = sync(|| alice.create_store("Team".into())).unwrap().id;
    sync(|| alice.set_secret(store.clone(), "db".into(), "s3cret".into())).unwrap();
    sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Reader))).unwrap();
    sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();

    let alice_user = sync(|| alice.admin_view()).unwrap().members[0].user.clone();
    let alice_user: Id = alice_user.parse().unwrap();
    assert!(matches!(
        sync(|| bob
            .device
            .administer_org(grant(&store, bob_user, StoreRoleChoice::Writer))),
        Err(MobileError::Refused { .. })
    ));
    sync(|| bob.device.unlock(Arc::clone(&bob.identity))).unwrap();
    assert_eq!(
        sync(|| bob.device.rekey_store(store.clone())),
        Err(MobileError::Write {
            refusal: WriteRefusal::ReadOnly
        })
    );
    assert!(matches!(
        sync(|| bob.device.rotation(store.clone(), alice_user.to_string())),
        Err(MobileError::Refused { .. })
    ));

    alice.lock();
    assert_eq!(
        sync(|| alice.create_store("Locked".into())),
        Err(MobileError::Locked)
    );
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    // The world's laptop holds a classic key, which would refuse the purge
    // before the server sees it, so it goes first.
    let laptop = w.alice.client.device.id.to_string();
    sync(|| alice.administer_org(OrgChange::RevokeDevice { device: laptop })).unwrap();
    assert!(matches!(
        sync(|| bob.device.purge_store(store.clone(), None)),
        Err(MobileError::Refused { .. })
    ));
    sync(|| {
        alice.administer_org(OrgChange::SetPolicy {
            entries: vec![pasejo_mobile::PolicyAssignment {
                key: "min_client_version".into(),
                value_json: "\"9999.1.1\"".into(),
                server: false,
            }],
        })
    })
    .unwrap();
    let refused = denied(sync(|| alice.create_store("Outdated".into())));
    assert_eq!(refused.key, "min_client_version");
    let refused = denied(sync(|| alice.run_store_actions(None, None)));
    assert_eq!(refused.key, "min_client_version");
    let refused = denied(sync(|| alice.purge_store(store.clone(), None)));
    assert_eq!(refused.key, "min_client_version");
}

/// A classic phone entitled to a store keeps its classic wrappings from
/// being purged; once it is revoked, the purge settles the new epoch,
/// rewrites every entry and deletes the classic wrappings.
#[tokio::test(flavor = "multi_thread")]
async fn a_phone_purges_classic_wrappings_once_no_classic_key_is_entitled() {
    use pasejo_mobile::StoreRoleChoice;
    let mut w = world().await;
    let (bob, bob_user) = members_phone(&mut w, classic_phone).await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let store = sync(|| alice.create_store("Team".into())).unwrap().id;
    sync(|| alice.set_secret(store.clone(), "db".into(), "s3cret".into())).unwrap();
    sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Reader))).unwrap();
    sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();

    let Err(MobileError::Admin {
        refusal:
            AdminRefusal::ClassicKeys {
                mut devices,
                recovery,
            },
    }) = sync(|| alice.purge_store(store.clone(), None))
    else {
        panic!("the purge was not refused");
    };
    devices.sort();
    assert_eq!(devices, ["laptop", "phone"]);
    assert!(!recovery);
    // The world's laptop holds a classic key too, so both go.
    for device in [bob.device.device_id(), w.alice.client.device.id.to_string()] {
        sync(|| alice.administer_org(OrgChange::RevokeDevice { device })).unwrap();
    }
    let purged = sync(|| alice.purge_store(store.clone(), None)).unwrap();
    assert!(
        done(&purged.settled, |action| matches!(
            action,
            pasejo_mobile::PendingAction::RotateEpoch { .. }
        )),
        "{purged:?}"
    );
    assert_eq!(purged.rewritten, 1);
    assert!(purged.wrappings >= 1, "{purged:?}");
    sync(|| alice.set_secret(store.clone(), "db2".into(), "fresh".into())).unwrap();
    assert_eq!(
        sync(|| alice.reveal(store.clone(), "db".into())).unwrap(),
        b"s3cret"
    );
}

/// A front that answers requests to paths ending in `path` with a conflict
/// while `failing`.
fn conflicts_at(path: &'static str, failing: &Arc<AtomicBool>) -> common::Options {
    use axum::response::IntoResponse;
    let failing = Arc::clone(failing);
    common::Options {
        wrap: Some(Arc::new(move |router: axum::Router| {
            let failing = Arc::clone(&failing);
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let fails =
                        failing.load(Ordering::SeqCst) && request.uri().path().ends_with(path);
                    async move {
                        if fails {
                            pasejo_server_core::error::ApiError::new(
                                pasejo_protocol::api::ErrorCode::Conflict,
                                "injected",
                            )
                            .into_response()
                        } else {
                            next.run(request).await
                        }
                    }
                },
            ))
        })),
        ..common::Options::default()
    }
}

/// Purges a store whose keys must rotate first while the server answers
/// requests to `path` with a conflict, and returns the purge's error. The
/// phone keeps the rotated keys: without an identity it then writes, reads
/// what the store held, and purges once the server answers again.
async fn purge_failing_at(path: &'static str) -> MobileError {
    use pasejo_mobile::StoreRoleChoice;
    let failing = Arc::new(AtomicBool::new(false));
    let mut w = world_with(conflicts_at(path, &failing)).await;
    let (bob, bob_user) = members_phone(&mut w, classic_phone).await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let store = sync(|| alice.create_store("Team".into())).unwrap().id;
    sync(|| alice.set_secret(store.clone(), "db".into(), "s3cret".into())).unwrap();
    sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Reader))).unwrap();
    sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();
    for device in [bob.device.device_id(), w.alice.client.device.id.to_string()] {
        sync(|| alice.administer_org(OrgChange::RevokeDevice { device })).unwrap();
    }

    failing.store(true, Ordering::SeqCst);
    let error = sync(|| alice.purge_store(store.clone(), None)).unwrap_err();
    failing.store(false, Ordering::SeqCst);

    let pending = sync(|| alice.pending_actions()).unwrap();
    assert!(
        !pending
            .iter()
            .any(|action| matches!(action, pasejo_mobile::PendingAction::RotateEpoch { store: rotated, .. } if *rotated == store)),
        "the purge failed before the rotation: {pending:?}"
    );
    sync(|| alice.set_secret(store.clone(), "db".into(), "changed".into())).unwrap();
    sync(|| alice.set_secret(store.clone(), "db2".into(), "fresh".into())).unwrap();
    assert_eq!(
        sync(|| alice.reveal(store.clone(), "db".into())).unwrap(),
        b"changed"
    );
    let purged = sync(|| alice.purge_store(store.clone(), None)).unwrap();
    assert_eq!(purged.rewritten, 2);
    assert!(purged.wrappings >= 1, "{purged:?}");
    error
}

/// The server's refusal to purge is told apart from other conflicts, and
/// the store stays writable under the keys the purge rotated to.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_purge_keeps_the_rotated_keys() {
    let error = purge_failing_at("/purge").await;
    assert_eq!(
        error,
        MobileError::Admin {
            refusal: AdminRefusal::PurgePending
        }
    );
}

/// A conflict of the rewrite is no refused purge, and the rotated keys
/// survive the index commit that failed right after the rotation.
#[tokio::test(flavor = "multi_thread")]
async fn a_purge_whose_rewrite_conflicts_keeps_the_rotated_keys() {
    let error = purge_failing_at("/commits").await;
    assert!(matches!(error, MobileError::Refused { .. }), "{error:?}");
}

/// The rotation list names what Bob fetched and every passkey once his
/// access ended, and leaves out what was rewritten since.
#[tokio::test(flavor = "multi_thread")]
async fn the_rotation_list_names_what_a_departed_reader_could_know() {
    use pasejo_mobile::{EntryKind, StoreRoleChoice};
    let mut w = world().await;
    let (bob, bob_user) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let store = sync(|| alice.create_store("Team".into())).unwrap().id;
    let id: Id = store.parse().unwrap();
    sync(|| alice.set_secret(store.clone(), "read".into(), "one".into())).unwrap();
    sync(|| alice.set_secret(store.clone(), "unread".into(), "two".into())).unwrap();
    sync(|| {
        w.log = w
            .alice
            .client
            .fetch_log(w.org, Some(w.log.clone()), None)
            .unwrap();
        let ring = w
            .alice
            .client
            .keys(&w.log, id, &w.alice.identities())
            .unwrap();
        let snapshot = w.alice.client.index(&w.log, &ring, None).unwrap();
        let mut passkey = pasejo_protocol::passkey::Passkey::default();
        passkey.rp_id = "example.com".into();
        passkey.credential_id = b64(&[7; 16]);
        passkey.user_handle = "dXNlcg".into();
        passkey.user_name = "alice@example.com".into();
        passkey.algorithm = pasejo_protocol::passkey::ES256;
        passkey.key = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHtZHwfZyc_wnMxw1UHgh9e3ULAL0iInliuHgktijRGChRANCAAS2h4u_1v7swZhU-l9WdaUXYawsSrRgdfev1rgEm4NcvI4AsSUZ-DIb2Ja2SO51H-30CO60HnJrqMksd1tubc1p".into();
        let mut changes = Changes::default();
        changes.passkeys.insert("login".into(), Some(passkey));
        w.alice
            .client
            .commit(&w.log, &ring, &snapshot, &changes)
            .unwrap();
    });
    sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Reader))).unwrap();
    sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();
    sync(|| bob.device.unlock(Arc::clone(&bob.identity))).unwrap();
    sync(|| bob.device.reveal(store.clone(), "read".into())).unwrap();

    let lasting = sync(|| alice.rotation(store.clone(), bob_user.to_string())).unwrap();
    assert_eq!(lasting.ended, None);
    assert!(lasting.entries.is_empty());

    sync(|| alice.administer_org(grant(&store, bob_user, StoreRoleChoice::Remove))).unwrap();
    sync(|| alice.run_store_actions(Some(store.clone()), None)).unwrap();
    let ended = sync(|| alice.rotation(store.clone(), bob_user.to_string())).unwrap();
    assert!(ended.ended.is_some());
    let mut listed: Vec<(Option<EntryKind>, Option<String>, Option<String>)> = ended
        .entries
        .into_iter()
        .map(|entry| (entry.kind, entry.name, entry.rp_id))
        .collect();
    listed.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(
        listed,
        vec![
            (
                Some(EntryKind::Passkey),
                Some("login".into()),
                Some("example.com".into())
            ),
            (Some(EntryKind::Secret), Some("read".into()), None),
        ]
    );

    assert_eq!(sync(|| alice.rekey_store(store.clone())), Ok(3));
    let rewritten = sync(|| alice.rotation(store.clone(), bob_user.to_string())).unwrap();
    assert!(rewritten.entries.is_empty(), "{rewritten:?}");
}

/// Skips and failures reach the app as codes: a device under manual
/// approval waits for a person, and a locked phone given no identity
/// cannot open the keys of a store it does not hold.
#[tokio::test(flavor = "multi_thread")]
async fn action_outcomes_cross_as_codes() {
    use pasejo_mobile::{ActionFailure, ActionResult, ActionSkip, PendingAction};
    let mut w = world().await;
    let bob = phone(&w.harness);
    sync(|| bob.device.connect(None)).unwrap();
    sign_in(&w.harness, &bob, "bob").await;
    let genesis = w.log.genesis_hash().to_string();
    sync(|| bob.device.join(w.org.to_string(), genesis)).unwrap();
    let alice = &w.phone.device;
    let outcomes = sync(|| alice.run_org_actions()).unwrap();
    assert!(
        outcomes.iter().any(|outcome| matches!(
            &outcome.result,
            ActionResult::Skipped {
                skip: ActionSkip::CompareFingerprint { fingerprint },
                ..
            } if *fingerprint == bob.device.fingerprint()
        )),
        "{outcomes:?}"
    );

    // Bob gets a grant on the world's store, whose keys the locked phone
    // no longer holds, so wrapping them for his phone needs an identity.
    let (bob_phone, bob_user) = members_phone(&mut w, phone).await;
    drop(bob_phone);
    sync(|| {
        w.alice
            .client
            .grant(
                &mut w.log,
                w.store,
                Principal::User(bob_user),
                StoreRoleChange::Reader,
                None,
            )
            .unwrap();
    });
    let alice = &w.phone.device;
    alice.lock();
    let outcomes = sync(|| alice.run_store_actions(None, None)).unwrap();
    let store = w.store.to_string();
    assert!(
        outcomes.iter().any(|outcome| matches!(
            (&outcome.action, &outcome.result),
            (
                PendingAction::WrapKeys { store: target, .. },
                ActionResult::Failed {
                    failure: ActionFailure::Keys,
                    ..
                }
            ) if *target == store
        )),
        "{outcomes:?}"
    );
}

fn is_refused(result: Result<impl std::fmt::Debug, MobileError>) -> bool {
    matches!(result, Err(MobileError::Refused { .. }))
}

/// A phone of `subject` that connected and signed in, and joined nothing.
async fn newcomer(harness: &Harness, subject: &str) -> Phone {
    let phone = phone(harness);
    sync(|| phone.device.connect(None)).unwrap();
    sign_in(harness, &phone, subject).await;
    phone
}

const fn unusable() -> MobileError {
    MobileError::Invalid {
        reason: InvalidReason::InvitationUnusable,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_joins_with_an_invitation_an_admins_phone_created() {
    use pasejo_mobile::{InvitationState, InvitationToken, PendingAction};
    let w = world().await;
    let alice = &w.phone.device;
    assert_eq!(sync(|| alice.invitations()).unwrap(), Vec::new());
    let created = sync(|| alice.create_invitation()).unwrap();
    assert_eq!(created.org, w.org.to_string());
    assert_eq!(created.genesis, w.log.genesis_hash().to_string());
    assert_eq!(
        created.fingerprint,
        pasejo_protocol::device::org_fingerprint(&w.log.genesis_hash())
    );
    let listed = sync(|| alice.invitations()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].invitation, created.invitation);
    assert_eq!(listed[0].expires, created.expires);
    assert_eq!(listed[0].state, InvitationState::Open);
    assert_eq!(listed[0].created_by.name, "Alice");
    assert_eq!(listed[0].created_by.email, "alice@example.com");

    let bob = newcomer(&w.harness, "bob").await;
    let redeem = |phone: &Phone, invitation: &InvitationToken| {
        sync(|| {
            phone.device.join_with_invitation(
                w.org.to_string(),
                w.log.genesis_hash().to_string(),
                String::from_utf8(invitation.token.clone()).unwrap(),
            )
        })
    };
    let enrollment = redeem(&bob, &created).unwrap();
    assert!(enrollment.pending && !enrollment.active);
    assert_eq!(bob.device.organization(), Some(w.org.to_string()));
    // The server repeats its answer to the person whose request waits.
    assert!(redeem(&bob, &created).unwrap().pending);

    let used = &sync(|| alice.invitations()).unwrap()[0];
    assert_eq!(used.state, InvitationState::Used);
    assert!(used.used.is_some());
    let bobs_user = used.used_by.clone().unwrap();
    let outcomes = sync(|| alice.run_org_actions()).unwrap();
    assert!(
        done(
            &outcomes,
            |action| matches!(action, PendingAction::JoinMember { user, .. } if *user == bobs_user.user)
        ),
        "{outcomes:?}"
    );
    let named = sync(|| alice.invitations()).unwrap()[0].used_by.clone();
    assert_eq!(named.unwrap().name, "Bob");

    // Bob is a member and no admin.
    sync(|| {
        alice.administer_org(OrgChange::ApproveDevice {
            device: bob.device.device_id(),
            fingerprint: bob.device.fingerprint(),
        })
    })
    .unwrap();
    assert!(is_refused(sync(|| bob.device.create_invitation())));
    assert!(is_refused(sync(|| bob.device.invitations())));

    let carol = newcomer(&w.harness, "carol").await;
    assert_eq!(redeem(&carol, &created), Err(unusable()));
    let revoked = sync(|| alice.create_invitation()).unwrap();
    sync(|| alice.revoke_invitation(revoked.invitation.clone())).unwrap();
    assert_eq!(redeem(&carol, &revoked), Err(unusable()));
    assert_eq!(
        sync(|| alice.revoke_invitation(revoked.invitation.clone())),
        Err(MobileError::NotFound)
    );
    let newest = &sync(|| alice.invitations()).unwrap()[0];
    assert_eq!(newest.invitation, revoked.invitation);
    assert_eq!(newest.state, InvitationState::Revoked);
    assert_eq!(carol.device.organization(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_invitation_of_another_organization_joins_nothing() {
    let w = world().await;
    let other = Id::random();
    let token = sync(|| {
        w.alice
            .client
            .create_org(other, "Other", Settings::default())
            .unwrap();
        w.alice.client.create_invitation(other).unwrap().token
    });
    let bob = newcomer(&w.harness, "bob").await;
    let refused = sync(|| {
        bob.device
            .join_with_invitation(w.org.to_string(), w.log.genesis_hash().to_string(), token)
    });
    assert_eq!(
        refused,
        Err(invalid(InvalidReason::InvitationForOtherOrganization))
    );
    assert_eq!(bob.device.organization(), None);
    // The phone waits where it enrolled, and the token asked elsewhere.
    assert_eq!(w.waiting(), [bob.device.device_id()]);
    assert_eq!(w.join_requests().await, 0);
    let asked = w.harness.state.db.join_requests(other).await.unwrap();
    assert_eq!(asked.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_manages_scim_tokens() {
    let mut w = world().await;
    let (bob, _) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    let created = sync(|| alice.create_scim_token()).unwrap();
    assert!(!created.token.is_empty());
    let listed = sync(|| alice.scim_tokens()).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].token_id, created.token_id);
    assert!(listed[0].created > 0);
    assert!(is_refused(sync(|| bob.device.create_scim_token())));
    assert!(is_refused(sync(|| bob.device.scim_tokens())));
    assert!(is_refused(sync(|| bob
        .device
        .revoke_scim_token(created.token_id.clone()))));
    sync(|| alice.revoke_scim_token(created.token_id)).unwrap();
    assert_eq!(sync(|| alice.scim_tokens()).unwrap(), Vec::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_manages_the_audit_webhook() {
    let mut w = world().await;
    let (bob, _) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    assert_eq!(sync(|| alice.webhook()).unwrap(), None);
    assert_eq!(sync(|| alice.rotate_webhook()), Err(MobileError::NotFound));
    // The server delivers to public hosts over https only.
    assert!(is_refused(sync(
        || alice.set_webhook("https://127.0.0.1/".into())
    )));
    assert_eq!(sync(|| alice.webhook()).unwrap(), None);

    let url = "https://hooks.example.com/audit";
    let first = sync(|| alice.set_webhook(url.into())).unwrap();
    assert_eq!(first.url, url);
    let secret = first.secret.unwrap();
    assert!(!secret.is_empty());
    let moved = "https://hooks.example.com/moved";
    let second = sync(|| alice.set_webhook(moved.into())).unwrap();
    assert_eq!((second.url.as_str(), second.secret), (moved, None));
    let rotated = sync(|| alice.rotate_webhook()).unwrap();
    assert!(!rotated.is_empty());
    assert_ne!(rotated, secret);
    let shown = sync(|| alice.webhook()).unwrap().unwrap();
    assert_eq!(shown.url, moved);
    assert!(shown.created > 0 && shown.rotated >= shown.created);

    assert!(is_refused(sync(|| bob.device.webhook())));
    assert!(is_refused(sync(|| bob.device.set_webhook(url.into()))));
    assert!(is_refused(sync(|| bob.device.remove_webhook())));
    sync(|| alice.remove_webhook()).unwrap();
    assert_eq!(sync(|| alice.webhook()).unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reviewers_phone_revokes_a_grant_an_admins_phone_put_under_review() {
    use pasejo_mobile::{GrantHolder, PendingAction, ReviewDecision, StoreRoleChoice};
    let mut w = world().await;
    let bob = bobs_phone(&mut w, StoreRoleChange::Reader).await;
    let alice = &w.phone.device;
    let store = w.store.to_string();
    sync(|| alice.administer_org(OrgChange::CreateTeam { name: "ops".into() })).unwrap();
    let view = sync(|| alice.admin_view()).unwrap();
    let team = GrantHolder::Team {
        team: view.teams[0].team.clone(),
    };
    let bobs_user = view
        .members
        .iter()
        .find(|member| member.name == "Bob")
        .unwrap()
        .user
        .clone();
    sync(|| {
        alice.administer_org(OrgChange::GrantStore {
            store: store.clone(),
            holder: team.clone(),
            role: StoreRoleChoice::Reader,
            expires: None,
        })
    })
    .unwrap();

    let due = w.harness.state.clock.now() + 86_400_000;
    let open = |device: &Device, due| {
        sync(|| device.open_review(store.clone(), vec![bobs_user.clone()], due))
    };
    assert!(is_refused(open(&bob.device, due)));
    assert!(is_refused(open(alice, 1)));
    let opened = open(alice, due).unwrap();
    assert_eq!((opened.store.as_str(), opened.due), (store.as_str(), due));
    assert_eq!(opened.created_by.name, "Alice");
    assert_eq!(opened.items.len(), 3);
    assert!(!opened.complete);

    let listed = sync(|| bob.device.reviews()).unwrap();
    assert_eq!(listed, vec![opened.clone()]);
    assert_eq!(listed[0].reviewers[0].email, "bob@example.com");
    let mut names: Vec<&str> = listed[0]
        .items
        .iter()
        .map(|item| item.holder_name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["Alice", "Bob", "ops"]);

    let decide = |device: &Device, holder: &GrantHolder, decision| {
        sync(|| device.decide_review(opened.review.clone(), holder.clone(), decision))
    };
    let own = GrantHolder::User {
        user: bobs_user.clone(),
    };
    assert!(is_refused(decide(&bob.device, &own, ReviewDecision::Keep)));
    assert!(is_refused(decide(alice, &team, ReviewDecision::Keep)));
    let decided = decide(&bob.device, &team, ReviewDecision::Revoke).unwrap();
    let item = decided
        .items
        .iter()
        .find(|item| item.holder == team)
        .unwrap();
    assert_eq!(item.decision, Some(ReviewDecision::Revoke));
    assert_eq!(item.decided_by.as_ref().unwrap().name, "Bob");

    let outcomes = sync(|| alice.run_org_actions()).unwrap();
    assert!(
        done(&outcomes, |action| {
            *action
                == PendingAction::RevokeGrant {
                    store: store.clone(),
                    holder: team.clone(),
                    review: opened.review.clone(),
                }
        }),
        "{outcomes:?}"
    );
    let grants = &sync(|| alice.admin_view()).unwrap().stores[0].grants;
    assert_eq!(grants.len(), 2);
    assert!(grants.iter().all(|grant| grant.holder != team));
}

/// Keeps the chunks of an export, and fails once it holds `room` of them.
struct Document {
    chunks: std::sync::Mutex<Vec<Vec<u8>>>,
    room: usize,
}

impl Document {
    fn with_room(room: usize) -> Arc<Self> {
        Arc::new(Self {
            chunks: std::sync::Mutex::default(),
            room,
        })
    }

    fn bytes(&self) -> Vec<u8> {
        self.chunks.lock().unwrap().concat()
    }
}

impl pasejo_mobile::ArchiveSink for Document {
    fn write(&self, chunk: Vec<u8>) -> Result<(), MobileError> {
        let mut chunks = self.chunks.lock().unwrap();
        if chunks.len() == self.room {
            return Err(MobileError::Key {
                reason: "disk full".into(),
            });
        }
        chunks.push(chunk);
        drop(chunks);
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_exports_an_archive_the_import_opens() {
    use pasejo_mobile::ExportRefusal;
    use pasejo_protocol::envelope::PublicKey;
    let mut w = world().await;
    let (bob, _) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    // More than one chunk, so an export can break in the middle.
    alice_commits(&w, &secret_changes("large", &"x".repeat(100_000)));

    let document = Document::with_room(usize::MAX);
    let exported = sync(|| alice.export_org(Arc::clone(&document) as _)).unwrap();
    let bytes = document.bytes();
    assert_eq!(exported.bytes, bytes.len() as u64);
    let pinned = pasejo_protocol::envelope::Signer::public_key(&w.harness.state.keys.checkpoint);
    assert_eq!(exported.source_key, b64(pinned.bytes()));
    let source_key = PublicKey::from_parts(
        pasejo_protocol::composite::ALGORITHM,
        &pasejo_protocol::encoding::unb64(&exported.source_key).unwrap(),
    )
    .unwrap();
    let opened = pasejo_protocol::archive::open(&bytes, &source_key).unwrap();
    assert_eq!(opened.archive.org, w.org);

    let full = Document::with_room(1);
    assert_eq!(
        sync(|| alice.export_org(Arc::clone(&full) as _)),
        Err(MobileError::Export {
            refusal: ExportRefusal::Write {
                reason: "disk full".into()
            }
        })
    );
    assert_eq!(full.chunks.lock().unwrap().len(), 1);

    let nothing = Document::with_room(usize::MAX);
    assert!(is_refused(sync(|| bob
        .device
        .export_org(Arc::clone(&nothing) as _))));
    assert!(nothing.bytes().is_empty());
}

/// Holds every archive export before the server sees it until the test
/// releases it.
#[derive(Clone)]
struct HeldExports {
    arrived: Arc<tokio::sync::Semaphore>,
    released: Arc<tokio::sync::Semaphore>,
}

impl HeldExports {
    fn new() -> Self {
        Self {
            arrived: Arc::new(tokio::sync::Semaphore::new(0)),
            released: Arc::new(tokio::sync::Semaphore::new(0)),
        }
    }

    fn wrap(&self) -> common::Wrap {
        let held = self.clone();
        Arc::new(move |router| {
            let held = held.clone();
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let held = held.clone();
                    async move {
                        if request.uri().path().ends_with("/export") {
                            held.arrived.add_permits(1);
                            held.released.acquire().await.unwrap().forget();
                        }
                        next.run(request).await
                    }
                },
            ))
        })
    }

    async fn arrival(&self) {
        within(async { self.arrived.acquire().await.unwrap().forget() }).await;
    }

    fn release(&self) {
        self.released.add_permits(1);
    }
}

/// Fails instead of hanging. Shorter than the 30 seconds after which the
/// phone gives a request up, so a call that waits for a held one fails.
async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(20), work)
        .await
        .unwrap()
}

/// Runs `work` on a thread of its own, which a failing test leaves behind.
fn on_a_thread<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> impl Future<Output = T> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || drop(sender.send(work())));
    async { receiver.await.unwrap() }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_stays_usable_while_the_server_builds_its_archive() {
    let held = HeldExports::new();
    let w = world_with(common::Options {
        wrap: Some(held.wrap()),
        ..common::Options::default()
    })
    .await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let export = |document: &Arc<Document>| {
        let (phone, document) = (Arc::clone(phone), Arc::clone(document));
        on_a_thread(move || phone.export_org(document))
    };

    let document = Document::with_room(usize::MAX);
    let exported = export(&document);
    held.arrival().await;
    let (reader, store) = (Arc::clone(phone), w.store.to_string());
    let revealed = within(on_a_thread(move || reader.reveal(store, "login".into()))).await;
    assert!(revealed.unwrap().starts_with(b"pw2\n"));
    assert!(document.bytes().is_empty());
    held.release();
    let exported = within(exported).await.unwrap();
    assert_eq!(exported.bytes, document.bytes().len() as u64);

    // An export of an ended session leaves the session that followed it.
    let document = Document::with_room(usize::MAX);
    let exported = export(&document);
    held.arrival().await;
    sync(|| phone.sign_out()).unwrap();
    sign_in(&w.harness, &w.phone, "alice").await;
    held.release();
    assert_eq!(within(exported).await, Err(MobileError::NotSignedIn));
    assert!(phone.signed_in());
    assert!(document.bytes().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_export_of_a_revoked_phone_ends_its_session() {
    let mut w = world().await;
    let phone = &w.phone.device;
    sync(|| phone.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let id: Id = phone.device_id().parse().unwrap();
    sync(|| {
        w.alice
            .client
            .append_fresh(&mut w.log, Body::DeviceRevoke { device: id })
    })
    .unwrap();
    let document = Document::with_room(usize::MAX);
    assert_eq!(
        sync(|| phone.export_org(Arc::clone(&document) as _)),
        Err(MobileError::NotSignedIn)
    );
    assert!(!phone.signed_in());
    assert!(!phone.unlocked());
    assert!(document.bytes().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_sets_and_clears_the_recovery_recipient() {
    let w = world().await;
    let alice = &w.phone.device;
    let recipient = age::pq::Identity::generate().to_public().to_string();
    for wanted in [Some(recipient), None] {
        let change = OrgChange::SetRecovery {
            recipient: wanted.clone(),
        };
        assert_eq!(
            sync(|| alice.administer_org(change)).unwrap(),
            ChangeOutcome::Recorded
        );
        assert_eq!(sync(|| alice.admin_view()).unwrap().recovery, wanted);
    }

    let mut mistyped = age::pq::Identity::generate().to_public().to_string();
    let last = if mistyped.pop() == Some('q') {
        'p'
    } else {
        'q'
    };
    mistyped.push(last);
    let set = |recipient| sync(|| alice.administer_org(OrgChange::SetRecovery { recipient }));
    assert_eq!(
        set(Some(mistyped)),
        Err(MobileError::Invalid {
            reason: InvalidReason::NotARecipientKey
        })
    );
    assert!(matches!(
        set(None),
        Err(MobileError::Admin {
            refusal: AdminRefusal::Unchanged
        })
    ));
    assert_eq!(sync(|| alice.admin_view()).unwrap().recovery, None);
}

/// The recovery exports the organization's trail records, refused ones
/// included.
fn recovery_exports(device: &Device) -> usize {
    sync(|| device.org_audit_page(0, 1000))
        .unwrap()
        .events
        .iter()
        .filter(|event| event.action == "recovery.export")
        .count()
}

const fn unrecovered(refusal: RecoveryRefusal) -> MobileError {
    MobileError::Recovery { refusal }
}

/// An admin's phone in an organization that takes post-quantum wrappings
/// only recovers every store with the recovery identity, and every refused
/// attempt ends before the server exports anything.
#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_recovers_every_store_with_the_recovery_identity() {
    use pasejo_protocol::passkey::{ES256, Passkey};
    let mut w = world().await;
    let passkey = Passkey::generate("example.com", "AQID", "alice", "Alice", ES256, 1_000).unwrap();
    let mut changes = Changes::default();
    changes
        .passkeys
        .insert("example".into(), Some(passkey.clone()));
    changes.settings = Some(pasejo_protocol::store::StoreSettings {
        passkeys: Some(true),
        ..Default::default()
    });
    alice_commits(&w, &changes);
    let (bob, _) = members_phone(&mut w, phone).await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();

    let recovery = age::pq::Identity::generate();
    let recipient = recovery.to_public().to_string();
    let key = recovery.to_string().expose_secret().as_bytes().to_vec();
    assert_eq!(
        sync(|| alice.recover_org(key.clone())),
        Err(unrecovered(RecoveryRefusal::NoRecipient))
    );

    let change = |change: OrgChange| {
        assert_eq!(
            sync(|| alice.administer_org(change)),
            Ok(ChangeOutcome::Recorded)
        );
    };
    change(OrgChange::SetRecovery {
        recipient: Some(recipient.clone()),
    });
    change(OrgChange::RevokeDevice {
        device: w.alice.client.device.id.to_string(),
    });
    change(OrgChange::ChangeSettings {
        change: SettingsChange {
            pq_wrappings: Some(true),
            ..SettingsChange::default()
        },
    });
    let team = sync(|| alice.create_store("Team".into())).unwrap().id;
    sync(|| alice.set_secret(team.clone(), "db".into(), "s3cret".into())).unwrap();
    sync(|| alice.run_store_actions(None, None)).unwrap();

    let other = age::pq::Identity::generate();
    assert_eq!(
        sync(|| alice.recover_org(other.to_string().expose_secret().as_bytes().to_vec())),
        Err(unrecovered(RecoveryRefusal::WrongIdentity))
    );
    assert_eq!(
        sync(|| alice.recover_org(b"-----BEGIN OPENSSH PRIVATE KEY-----".to_vec())),
        Err(unrecovered(RecoveryRefusal::UnsupportedIdentity))
    );
    assert_eq!(
        sync(|| bob.device.recover_org(key.clone())),
        Err(unrecovered(RecoveryRefusal::NotAdmin))
    );
    change(OrgChange::SetPolicy {
        entries: vec![pasejo_mobile::PolicyAssignment {
            key: "export_allowed".into(),
            value_json: "false".into(),
            server: false,
        }],
    });
    assert_eq!(
        denied(sync(|| alice.recover_org(key.clone()))).key,
        "export_allowed"
    );
    change(OrgChange::UnsetPolicy {
        keys: vec!["export_allowed".into()],
    });
    assert_eq!(recovery_exports(alice), 0);

    let recovered = sync(|| alice.recover_org(key)).unwrap();
    assert_eq!(recovery_exports(alice), 1);
    assert_eq!(recovered.len(), 2);
    let open = |id: &str| {
        let store = recovered.iter().find(|store| store.id == id).unwrap();
        let opened =
            pasejo_store::decrypt_store(&store.file, &[Box::new(recovery.clone())]).unwrap();
        assert_eq!(opened.recipients.len(), 1);
        assert_eq!(opened.recipients[0].public_key, recipient);
        (store.label.clone(), store.entries, opened)
    };
    let (label, entries, work) = open(&w.store.to_string());
    assert_eq!((label.as_str(), entries), ("Work", 7));
    assert_eq!(
        work.secrets["example"],
        "hunter2\nurl: https://example.com\nuser: alice"
    );
    assert_eq!(work.secrets.len(), 5);
    assert_eq!(work.otp["example"].to_params(), totp());
    assert_eq!(work.passkeys["example"], passkey);
    assert_eq!(work.settings.passkeys, Some(true));
    let (label, entries, team) = open(&team);
    assert_eq!((label.as_str(), entries), ("Team", 1));
    assert_eq!(team.secrets["db"], "s3cret");
    assert_eq!(team.settings.passkeys, None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_classic_recovery_identity_file_recovers_a_classic_organization() {
    let w = world().await;
    let alice = &w.phone.device;
    sync(|| alice.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let recovery = age::x25519::Identity::generate();
    let recipient = recovery.to_public().to_string();
    sync(|| {
        alice.administer_org(OrgChange::SetRecovery {
            recipient: Some(recipient.clone()),
        })
    })
    .unwrap();
    sync(|| alice.run_store_actions(None, None)).unwrap();
    let file = format!(
        "# public key: {recipient}\n{}\n",
        recovery.to_string().expose_secret()
    );
    let recovered = sync(|| alice.recover_org(file.into_bytes())).unwrap();
    assert_eq!(recovered.len(), 1);
    let opened = pasejo_store::decrypt_store(&recovered[0].file, &[Box::new(recovery)]).unwrap();
    assert_eq!(opened.format(), 1);
    assert_eq!(opened.secrets.len(), 5);
}

/// A server that signs an audit tree head every second.
fn quick_trees() -> common::Options {
    common::Options {
        extra: "[audit]\ncheckpoint_every = 3\ntree_interval_seconds = 1\n".into(),
        ..common::Options::default()
    }
}

/// Signs the next audit tree head. The clock moves too little for a
/// phone's request proofs, which carry the system's time, to go stale.
async fn next_tree(harness: &Harness) {
    harness.advance(1_500);
    assert!(
        pasejo_server::audit::sign_tree_due(&harness.state)
            .await
            .unwrap()
    );
}

/// The trust points the device's state keeps, by chain name.
fn audit_trust(device: &Device) -> serde_json::Value {
    let state: serde_json::Value = serde_json::from_str(&device.state()).unwrap();
    state["audit"].clone()
}

fn audit_failure(
    result: Result<pasejo_mobile::AuditVerification, MobileError>,
) -> (AuditFailure, String) {
    match result {
        Err(MobileError::AuditFailed { failure, reason }) => (failure, reason),
        other => panic!("{other:?} is no failed audit"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admins_phone_reads_and_verifies_the_organizations_trail() {
    let w = world_with(quick_trees()).await;
    let phone = &w.phone.device;
    let chain = w.org.to_string();

    let first = sync(|| phone.org_audit_page(0, 3)).unwrap();
    assert_eq!(
        first.events.iter().map(|e| e.seq).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    assert_eq!(first.next, Some(3));
    let founding = &first.events[0];
    assert_eq!(founding.actor_name.as_deref(), Some("Alice"));
    assert_eq!(
        founding.actor_device,
        Some(w.alice.client.device.id.to_string())
    );
    assert_eq!(founding.outcome, "ok");
    let rest = sync(|| phone.org_audit_page(3, 1000)).unwrap();
    assert_eq!(rest.events[0].seq, 4);
    assert_eq!(rest.next, None);
    assert!(
        rest.events
            .iter()
            .any(|event| event.store == Some(w.store.to_string()))
    );
    assert_eq!(sync(|| phone.org_audit_page(0, 0)).unwrap().events.len(), 1);

    assert!(audit_trust(phone).is_null());
    next_tree(&w.harness).await;
    let verified = sync(|| phone.verify_org_audit()).unwrap();
    assert_eq!(Some(verified.events), verified.last_seq, "{verified:?}");
    assert!(verified.checkpoints >= 2, "{verified:?}");
    assert_eq!(verified.tree, Some(1));
    assert_eq!(verified.anchored_seq, verified.last_seq);
    let trust = audit_trust(phone);
    assert_eq!(trust[&chain]["last"][0].as_u64(), verified.last_seq);
    assert_eq!(trust[&chain]["pin"]["tree"], 1);

    // The restored device goes on from the trust point: the one new event
    // is the read the first verification made.
    let restored = Device::restore(phone.state(), Arc::clone(&w.phone.signer), vec![]).unwrap();
    let again = sync(|| restored.verify_org_audit()).unwrap();
    assert_eq!(again.events, 1, "{again:?}");
    assert_eq!(again.last_seq, verified.last_seq.map(|seq| seq + 1));
    next_tree(&w.harness).await;
    next_tree_after_a_read(&w).await;
    let moved = sync(|| restored.verify_org_audit()).unwrap();
    assert_eq!(moved.tree, Some(3));
    assert!(moved.anchored_seq > verified.anchored_seq, "{moved:?}");

    // The trust point outlives a sign-out.
    let kept = audit_trust(&restored);
    sync(|| restored.sign_out()).unwrap();
    assert_eq!(audit_trust(&restored), kept);
    assert_eq!(
        sync(|| restored.verify_account_audit()).err(),
        Some(MobileError::NotSignedIn)
    );
}

/// Signs a tree head over a chain that moved since the last one.
async fn next_tree_after_a_read(w: &World) {
    sync(|| w.alice.client.audit_page(w.org, 0, 1)).unwrap();
    next_tree(&w.harness).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_reads_and_verifies_its_accounts_trail() {
    let w = world_with(quick_trees()).await;
    let phone = &w.phone.device;
    let user = w.alice.client.session().unwrap().user.unwrap();
    let page = sync(|| phone.account_audit_page(0, 1)).unwrap();
    assert_eq!((page.events.len(), page.next), (1, Some(1)));
    assert_eq!(page.events[0].actor_user, Some(user.to_string()));
    assert_eq!(page.events[0].actor_name.as_deref(), Some("Alice"));
    assert!(page.events[0].action.starts_with("auth."), "{page:?}");

    next_tree(&w.harness).await;
    let verified = sync(|| phone.verify_account_audit()).unwrap();
    assert!(verified.events >= 2, "{verified:?}");
    assert_eq!(verified.tree, Some(1));
    let trust = audit_trust(phone);
    let chain = format!("account:{user}");
    assert_eq!(trust[&chain]["last"][0].as_u64(), verified.last_seq);
    // Each chain keeps its own trust point.
    sync(|| phone.verify_org_audit()).unwrap();
    assert_eq!(audit_trust(phone)[&chain], trust[&chain]);
    assert_eq!(audit_trust(phone).as_object().unwrap().len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn members_need_the_auditor_role_for_the_organizations_trail() {
    let mut w = world().await;
    let (bob, user) = members_phone(&mut w, phone).await;
    let refused = MobileError::Audit {
        refusal: AuditRefusal::NotPermitted,
    };
    assert_eq!(
        sync(|| bob.device.org_audit_page(0, 10)).err(),
        Some(refused.clone())
    );
    assert_eq!(sync(|| bob.device.verify_org_audit()).err(), Some(refused));
    assert!(audit_trust(&bob.device).is_null());
    sync(|| bob.device.verify_account_audit()).unwrap();

    sync(|| {
        w.alice.client.append_fresh(
            &mut w.log,
            Body::MemberRole {
                user,
                role: RoleChange::Auditor,
            },
        )
    })
    .unwrap();
    assert!(
        !sync(|| bob.device.org_audit_page(0, 10))
            .unwrap()
            .events
            .is_empty()
    );
    assert!(sync(|| bob.device.verify_org_audit()).unwrap().events > 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tampered_trail_fails_and_leaves_the_trust_point() {
    let w = world_with(quick_trees()).await;
    let phone = &w.phone.device;
    next_tree(&w.harness).await;
    let fresh = Device::restore(phone.state(), Arc::clone(&w.phone.signer), vec![]).unwrap();
    sync(|| phone.verify_org_audit()).unwrap();
    let trust = audit_trust(phone);
    let db = &w.harness.state.db;

    // Another chain's leaf changed in the stored tree, so the proof no
    // longer leads to the signed root.
    sqlx::query(db.sql("UPDATE audit_tree_leaves SET hash = $1 WHERE chain <> $2"))
        .bind(vec![9_u8; 32])
        .bind(w.org.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    let (failure, reason) = audit_failure(sync(|| phone.verify_org_audit()));
    assert_eq!(failure, AuditFailure::Tree);
    assert!(reason.contains("inclusion proof"), "{reason}");
    assert_eq!(audit_trust(phone), trust);

    // A new tree over the changed heads, then a rewritten event.
    next_tree_after_a_read(&w).await;
    sync(|| phone.verify_org_audit()).unwrap();
    let (text,): (String,) =
        sqlx::query_as(db.sql("SELECT event FROM audit_events WHERE chain = $1 AND seq = 2"))
            .bind(w.org.to_string())
            .fetch_one(db.pool())
            .await
            .unwrap();
    let mut event: serde_json::Value = serde_json::from_str(&text).unwrap();
    event["detail"] = "rewritten".into();
    sqlx::query(db.sql("UPDATE audit_events SET event = $1 WHERE chain = $2 AND seq = 2"))
        .bind(event.to_string())
        .bind(w.org.to_string())
        .execute(db.pool())
        .await
        .unwrap();
    assert_eq!(
        audit_failure(sync(|| fresh.verify_org_audit())),
        (AuditFailure::Chain, "audit event was altered".into())
    );
    assert!(audit_trust(&fresh).is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_read_periods_follow_the_settings() {
    let mut w = world().await;
    let phone = Arc::clone(&w.phone.device);
    assert_eq!(sync(|| phone.offline_read_periods()).unwrap(), []);
    set_offline_reads(&mut w, true);
    let open = sync(|| phone.offline_read_periods()).unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].until, None);
    set_offline_reads(&mut w, false);
    let closed = sync(|| phone.offline_read_periods()).unwrap();
    assert_eq!((closed.len(), closed[0].from), (1, open[0].from));
    assert!(closed[0].until.unwrap() >= closed[0].from);
    set_offline_reads(&mut w, true);
    assert_eq!(sync(|| phone.offline_read_periods()).unwrap().len(), 2);
}

/// A server whose requests to paths ending in `path` first pass `gate`.
fn gated(
    path: &'static str,
    gate: impl Fn() -> std::pin::Pin<Box<dyn Future<Output = Option<axum::response::Response>> + Send>>
    + Clone
    + Send
    + Sync
    + 'static,
) -> common::Options {
    common::Options {
        wrap: Some(Arc::new(move |router: axum::Router| {
            let gate = gate.clone();
            router.layer(axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let gate = request.uri().path().ends_with(path).then(&gate);
                    async move {
                        if let Some(gate) = gate
                            && let Some(answer) = gate.await
                        {
                            return answer;
                        }
                        next.run(request).await
                    }
                },
            ))
        })),
        ..common::Options::default()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_audit_trails_is_no_outage() {
    use axum::response::IntoResponse;
    let w = world_with(gated("/audit", || {
        Box::pin(async {
            Some(
                pasejo_server_core::error::ApiError::new(
                    pasejo_protocol::api::ErrorCode::Unavailable,
                    "not served",
                )
                .into_response(),
            )
        })
    }))
    .await;
    let phone = &w.phone.device;
    let refused = Some(MobileError::Audit {
        refusal: AuditRefusal::NotOffered,
    });
    assert_eq!(sync(|| phone.org_audit_page(0, 10)).err(), refused);
    assert_eq!(sync(|| phone.account_audit_page(0, 10)).err(), refused);
    assert_eq!(sync(|| phone.verify_org_audit()).err(), refused);
    assert_eq!(sync(|| phone.verify_account_audit()).err(), refused);
    let offline = without_network(phone, &w.phone.signer);
    assert!(matches!(
        sync(|| offline.org_audit_page(0, 10)).err(),
        Some(MobileError::Network { .. })
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_verification_in_progress_blocks_no_other_call() {
    let arrived = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let (at_gate, open) = (Arc::clone(&arrived), Arc::clone(&release));
    let w = world_with(gated("/audit/checkpoints", move || {
        let (at_gate, open) = (Arc::clone(&at_gate), Arc::clone(&open));
        Box::pin(async move {
            at_gate.add_permits(1);
            open.acquire().await.unwrap().forget();
            None
        })
    }))
    .await;
    let device = &w.phone.device;
    sync(|| device.unlock(Arc::clone(&w.phone.identity))).unwrap();
    let verifying = {
        let device = Arc::clone(device);
        tokio::task::spawn_blocking(move || device.verify_org_audit())
    };
    arrived.acquire().await.unwrap().forget();

    // The other calls run on their own thread, so a device that is held
    // fails the test instead of hanging it.
    let other = {
        let (device, store) = (Arc::clone(device), w.store.to_string());
        tokio::task::spawn_blocking(move || {
            assert!(!device.state().is_empty());
            device.reveal(store, "mail".into()).unwrap();
            device.lock();
        })
    };
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), other).await;
    assert!(!verifying.is_finished());
    release.add_permits(1);
    outcome.expect("the device is held").unwrap();
    assert!(!device.unlocked());
    assert!(verifying.await.unwrap().unwrap().events > 5);
    assert!(!audit_trust(device).is_null());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_verification_that_finishes_first_keeps_its_trust_point() {
    let arrived = Arc::new(tokio::sync::Semaphore::new(0));
    let release = Arc::new(tokio::sync::Semaphore::new(0));
    let first_only = Arc::new(AtomicBool::new(true));
    let (at_gate, open, waiting) = (
        Arc::clone(&arrived),
        Arc::clone(&release),
        Arc::clone(&first_only),
    );
    // Holds the first verification until the second one is done.
    let w = world_with(gated("/audit/tree", move || {
        let held = waiting.swap(false, Ordering::SeqCst);
        let (at_gate, open) = (Arc::clone(&at_gate), Arc::clone(&open));
        Box::pin(async move {
            if held {
                at_gate.add_permits(1);
                open.acquire().await.unwrap().forget();
            }
            None
        })
    }))
    .await;
    let device = &w.phone.device;
    let slow = {
        let device = Arc::clone(device);
        tokio::task::spawn_blocking(move || device.verify_org_audit())
    };
    arrived.acquire().await.unwrap().forget();
    let first = sync(|| device.verify_org_audit()).unwrap();
    let trust = audit_trust(device);
    release.add_permits(1);
    let second = slow.await.unwrap().unwrap();
    assert!(second.last_seq > first.last_seq, "{first:?} {second:?}");
    assert_eq!(audit_trust(device), trust);
}

/// A server behind a front that can lose and replace answers.
async fn faulty(options: common::Options) -> (Harness, Faults) {
    let faults = Faults::default();
    let harness = Harness::start_with(common::Options {
        wrap: Some(faults.wrap()),
        ..options
    })
    .await;
    (harness, faults)
}

/// The requests among `lines` that found an organization.
fn founding_requests(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("POST /v1/orgs "))
        .collect()
}

const fn founding_refused(refusal: FoundingRefusal) -> MobileError {
    MobileError::Founding { refusal }
}

const fn invalid(reason: InvalidReason) -> MobileError {
    MobileError::Invalid { reason }
}

fn begin_founding(device: &Device, name: &str) -> Result<String, MobileError> {
    device.begin_founding(name.into())
}

#[tokio::test(flavor = "multi_thread")]
async fn a_founding_whose_answer_was_lost_is_taken_over() {
    for restored in [false, true] {
        let (harness, faults) = faulty(common::Options::default()).await;
        let phone = newcomer(&harness, "alice").await;
        assert_eq!(phone.device.pending_founding(), None);
        assert_eq!(
            sync(|| phone.device.finish_founding()),
            Err(founding_refused(FoundingRefusal::NoFounding))
        );
        faults.take();
        assert_eq!(begin_founding(&phone.device, " Acme ").unwrap(), "Acme");
        assert_eq!(faults.take(), Vec::<String>::new());
        let saved = phone.device.state();

        faults.add("POST", "/v1/orgs", Fault::Lost);
        let error = sync(|| phone.device.finish_founding()).unwrap_err();
        assert!(matches!(error, MobileError::Network { .. }), "{error}");
        assert_eq!(founding_requests(&faults.take()), ["201"]);
        assert_eq!(phone.device.pending_founding(), Some("Acme".into()));
        assert_eq!(phone.device.organization(), None);

        let device = if restored {
            Device::restore(saved, Arc::clone(&phone.signer), vec![]).unwrap()
        } else {
            Arc::clone(&phone.device)
        };
        assert_eq!(device.pending_founding(), Some("Acme".into()));
        let founded = sync(|| device.finish_founding()).unwrap();
        assert_eq!((founded.name.as_str(), founded.active), ("Acme", true));
        assert_eq!(founding_requests(&faults.take()), Vec::<&str>::new());
        assert_eq!(device.pending_founding(), None);
        let orgs = harness.state.db.orgs().await.unwrap();
        assert_eq!(orgs.len(), 1);
        assert_eq!(device.organization(), Some(orgs[0].id.to_string()));
        assert!(device.genesis().is_some());
        assert!(sync(|| device.refresh()).unwrap().active);
        assert_eq!(
            begin_founding(&device, "Beta"),
            Err(invalid(InvalidReason::OtherOrganization))
        );
    }
}

/// The server refuses a repeated founding in several ways although it holds
/// the organization.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_repeat_of_a_stored_founding_is_taken_over() {
    for (extra, status) in [
        ("", "409"),
        ("[plans]\norgs_per_account = 1\n", "402"),
        ("[orgs]\ncreation = \"nobody\"\n", "403"),
    ] {
        let (harness, faults) = faulty(common::Options {
            extra: extra.into(),
            ..common::Options::default()
        })
        .await;
        let account = laptop(&harness, "alice").await.client.user().unwrap();
        harness
            .state
            .db
            .grant_founding(account, harness.now())
            .await
            .unwrap();
        let phone = newcomer(&harness, "alice").await;
        begin_founding(&phone.device, "Acme").unwrap();
        faults.take();
        faults.add("POST", "/v1/orgs", Fault::Lost);
        sync(|| phone.device.finish_founding()).unwrap_err();
        assert_eq!(founding_requests(&faults.take()), ["201"]);
        harness.state.db.revoke_founding(account).await.unwrap();

        // The server did not know the organization yet when it was asked.
        faults.add("GET", "/log", Fault::Coded(ErrorCode::UnknownOrg));
        let founded = sync(|| phone.device.finish_founding()).unwrap();
        assert!(founded.active);
        assert_eq!(founding_requests(&faults.take()), [status]);
        assert_eq!(phone.device.pending_founding(), None);
        assert_eq!(harness.state.db.orgs().await.unwrap().len(), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_founding_the_server_refuses_for_good_waits_no_longer() {
    let harness = Harness::start_with(nobody_founds()).await;
    let phone = newcomer(&harness, "alice").await;
    for name in ["Acme", "Beta"] {
        assert_eq!(begin_founding(&phone.device, name).unwrap(), name);
        let error = sync(|| phone.device.finish_founding()).unwrap_err();
        assert!(matches!(error, MobileError::Refused { .. }), "{error}");
        assert_eq!(phone.device.pending_founding(), None);
        assert_eq!(phone.device.organization(), None);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_founding_outlives_answers_that_settle_nothing() {
    let (harness, faults) = faulty(common::Options::default()).await;
    let phone = newcomer(&harness, "alice").await;
    begin_founding(&phone.device, "Acme").unwrap();
    for fault in [
        Fault::Coded(ErrorCode::Unauthorized),
        Fault::Coded(ErrorCode::InvalidProof),
        Fault::Coded(ErrorCode::RateLimited),
        Fault::Coded(ErrorCode::Unavailable),
        Fault::Plain(StatusCode::FORBIDDEN),
    ] {
        faults.add("POST", "/v1/orgs", fault);
        sync(|| phone.device.finish_founding()).unwrap_err();
        assert_eq!(founding_requests(&faults.take()).len(), 1);
        assert_eq!(phone.device.pending_founding(), Some("Acme".into()));
        // It may have been sent, so another name does not replace it.
        if phone.device.signed_in() {
            assert_eq!(begin_founding(&phone.device, "Beta").unwrap(), "Acme");
        } else {
            sign_in(&harness, &phone, "alice").await;
        }
    }

    // A lasting refusal, and no word on whether the server holds it.
    faults.add("GET", "/log", Fault::Passes);
    faults.add("POST", "/v1/orgs", Fault::Coded(ErrorCode::Forbidden));
    faults.add("GET", "/log", Fault::Coded(ErrorCode::Internal));
    let error = sync(|| phone.device.finish_founding()).unwrap_err();
    assert!(matches!(error, MobileError::Refused { .. }), "{error}");
    assert_eq!(phone.device.pending_founding(), Some("Acme".into()));

    // Nothing is sent while the log cannot be read.
    faults.take();
    faults.add("GET", "/log", Fault::Coded(ErrorCode::Internal));
    sync(|| phone.device.finish_founding()).unwrap_err();
    assert_eq!(founding_requests(&faults.take()), Vec::<&str>::new());

    assert_eq!(
        sync(|| phone.device.finish_founding()).unwrap().name,
        "Acme"
    );
    assert_eq!(harness.state.db.orgs().await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn another_user_neither_sends_nor_loses_a_founding() {
    let (harness, faults) = faulty(common::Options::default()).await;
    let phone = newcomer(&harness, "alice").await;
    begin_founding(&phone.device, "Acme").unwrap();
    sync(|| phone.device.sign_out()).unwrap();
    assert_eq!(
        sync(|| phone.device.finish_founding()),
        Err(MobileError::NotSignedIn)
    );
    sign_in(&harness, &phone, "bob").await;
    faults.take();
    let other = founding_refused(FoundingRefusal::OtherAccount);
    assert_eq!(begin_founding(&phone.device, "Beta"), Err(other.clone()));
    assert_eq!(sync(|| phone.device.finish_founding()), Err(other));
    assert_eq!(faults.take(), Vec::<String>::new());
    sync(|| phone.device.sign_out()).unwrap();
    sign_in(&harness, &phone, "alice").await;
    assert_eq!(
        sync(|| phone.device.finish_founding()).unwrap().name,
        "Acme"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_founding_that_was_never_sent_changes_its_name() {
    let harness = Harness::start().await;
    let phone = phone(&harness);
    sync(|| phone.device.connect(None)).unwrap();
    assert_eq!(
        begin_founding(&phone.device, "Acme"),
        Err(MobileError::NotSignedIn)
    );
    sign_in(&harness, &phone, "alice").await;
    let unnamed = Err(invalid(InvalidReason::OrganizationName));
    assert_eq!(begin_founding(&phone.device, " \n"), unnamed);
    assert_eq!(begin_founding(&phone.device, &"x".repeat(201)), unnamed);
    assert_eq!(phone.device.pending_founding(), None);

    let longest = "x".repeat(200);
    assert_eq!(begin_founding(&phone.device, &longest).unwrap(), longest);
    assert_eq!(begin_founding(&phone.device, "Beta").unwrap(), "Beta");
    assert_eq!(begin_founding(&phone.device, ""), unnamed);
    assert_eq!(phone.device.pending_founding(), Some("Beta".into()));

    // The restored device cannot tell whether the founding was sent.
    let restored =
        Device::restore(phone.device.state(), Arc::clone(&phone.signer), vec![]).unwrap();
    assert_eq!(begin_founding(&restored, "Gamma").unwrap(), "Beta");
    assert_eq!(sync(|| restored.finish_founding()).unwrap().name, "Beta");
}

/// The phone restored with its waiting founding dated `ahead` milliseconds
/// after its clock.
fn founding_dated(phone: &Phone, ahead: u64) -> Arc<Device> {
    let mut state: serde_json::Value = serde_json::from_str(&phone.device.state()).unwrap();
    let log =
        OrgLog::genesis(serde_json::from_value(state["founding"]["genesis"].clone()).unwrap())
            .unwrap();
    let id: Id = phone.device.device_id().parse().unwrap();
    let genesis = pasejo_protocol::log::genesis(
        log.state().org,
        &log.state().name,
        log.state().active_device(id).unwrap().clone(),
        Settings::default(),
        log.state().last_time + ahead,
        &*phone.signer,
    )
    .unwrap();
    state["founding"]["genesis"] = serde_json::to_value(genesis).unwrap();
    Device::restore(state.to_string(), Arc::clone(&phone.signer), vec![]).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_founding_dated_in_the_phones_future_is_begun_again() {
    let (harness, faults) = faulty(common::Options::default()).await;
    let phone = newcomer(&harness, "alice").await;
    begin_founding(&phone.device, "Acme").unwrap();
    // A clock that was three minutes ahead does no harm.
    let near = founding_dated(&phone, 3 * 60_000);
    let far = founding_dated(&phone, 10 * 60_000);
    faults.take();
    assert_eq!(
        sync(|| far.finish_founding()),
        Err(founding_refused(FoundingRefusal::ClockSetBack))
    );
    assert_eq!(founding_requests(&faults.take()), Vec::<&str>::new());
    assert_eq!(far.pending_founding(), None);
    assert_eq!(begin_founding(&far, "Beta").unwrap(), "Beta");
    assert!(sync(|| near.finish_founding()).unwrap().active);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_founding_is_not_mistaken_for_another_organization() {
    let harness = Harness::start().await;
    let alice = laptop(&harness, "alice").await;
    let phone = newcomer(&harness, "alice").await;
    begin_founding(&phone.device, "Acme").unwrap();
    let state: serde_json::Value = serde_json::from_str(&phone.device.state()).unwrap();
    let org: Id = state["founding"]["org"].as_str().unwrap().parse().unwrap();
    sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let error = sync(|| phone.device.finish_founding()).unwrap_err();
    assert!(matches!(error, MobileError::Verification { .. }), "{error}");
    assert_eq!(phone.device.pending_founding(), Some("Acme".into()));
    assert_eq!(phone.device.organization(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_phone_that_founds_joins_nothing_meanwhile() {
    let (harness, faults) = faulty(common::Options::default()).await;
    let phone = newcomer(&harness, "alice").await;
    begin_founding(&phone.device, "Acme").unwrap();
    faults.take();
    let (org, genesis) = (Id::random().to_string(), b64(&[7; 32]));
    let waiting = Err(founding_refused(FoundingRefusal::Waiting));
    assert_eq!(
        sync(|| phone.device.join(org.clone(), genesis.clone())),
        waiting
    );
    assert_eq!(
        sync(|| phone
            .device
            .join_with_invitation(org, genesis, "pasejo-invite-x".into())),
        waiting
    );
    assert_eq!(faults.take(), Vec::<String>::new());
}

/// A world behind a front that can lose and replace answers.
async fn faulty_world() -> (World, Faults) {
    let faults = Faults::default();
    let w = world_with(common::Options {
        wrap: Some(faults.wrap()),
        ..common::Options::default()
    })
    .await;
    faults.take();
    (w, faults)
}

impl World {
    fn genesis(&self) -> String {
        self.log.genesis_hash().to_string()
    }

    fn join(&self, phone: &Phone, genesis: &str) -> Result<Enrollment, MobileError> {
        sync(|| phone.device.join(self.org.to_string(), genesis.into()))
    }

    fn join_with(
        &self,
        phone: &Phone,
        genesis: &str,
        token: &str,
    ) -> Result<Enrollment, MobileError> {
        sync(|| {
            phone
                .device
                .join_with_invitation(self.org.to_string(), genesis.into(), token.into())
        })
    }

    /// A token for the organization, and whether it is still open.
    fn invite(&self) -> String {
        sync(|| self.alice.client.create_invitation(self.org))
            .unwrap()
            .token
    }

    /// Whether the invitation created last was redeemed.
    fn redeemed(&self) -> bool {
        sync(|| self.phone.device.invitations()).unwrap()[0]
            .used
            .is_some()
    }

    /// The devices waiting for approval.
    fn waiting(&self) -> Vec<String> {
        sync(|| self.alice.client.enrollments(self.org))
            .unwrap()
            .into_iter()
            .map(|enrollment| enrollment.device.id.to_string())
            .collect()
    }

    /// How many people asked to join.
    async fn join_requests(&self) -> usize {
        self.harness
            .state
            .db
            .join_requests(self.org)
            .await
            .unwrap()
            .len()
    }
}

fn mismatch() -> Result<Enrollment, MobileError> {
    Err(invalid(InvalidReason::FingerprintMismatch))
}

/// What a join that failed on the fingerprint leaves of `phone`, which was
/// `id` before.
fn assert_unjoined(phone: &Phone, id: &str) {
    assert_eq!(phone.device.organization(), None);
    assert_eq!(phone.device.genesis(), None);
    assert_eq!(phone.device.device_id(), id);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mismatch_takes_a_strangers_enrollment_back_and_spends_no_token() {
    let (w, faults) = faulty_world().await;
    let token = w.invite();
    let wrong = b64(&[7; 32]);
    let bob = newcomer(&w.harness, "bob").await;
    let id = bob.device.device_id();
    assert_eq!(w.join(&bob, &wrong), mismatch());
    assert_eq!(w.join_with(&bob, &wrong, &token), mismatch());
    assert_unjoined(&bob, &id);
    assert_eq!(w.waiting(), Vec::<String>::new());
    assert!(!w.redeemed());

    // The mismatch is the reason even when the enrollment stays.
    faults.take();
    faults.add("DELETE", "", Fault::Coded(ErrorCode::Unavailable));
    assert_eq!(w.join_with(&bob, &wrong, &token), mismatch());
    assert!(
        faults
            .take()
            .iter()
            .any(|line| line.starts_with("DELETE") && line.ends_with("503"))
    );
    assert_eq!(w.waiting(), [id.clone()]);

    // Now it waited before the call, so a mismatch leaves it alone.
    assert_eq!(w.join_with(&bob, &wrong, &token), mismatch());
    assert_unjoined(&bob, &id);
    assert_eq!(w.waiting(), [id]);
    assert!(!w.redeemed());
    assert!(w.join_with(&bob, &w.genesis(), &token).unwrap().pending);
    assert!(w.redeemed());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_mismatch_changes_nothing_for_a_members_devices() {
    let (w, faults) = faulty_world().await;
    let token = w.invite();
    let wrong = b64(&[7; 32]);
    let fresh = newcomer(&w.harness, "alice").await;
    let again = set_up_again(&w).await;
    faults.take();
    for phone in [&fresh, &again] {
        let id = phone.device.device_id();
        assert_eq!(w.join(phone, &wrong), mismatch());
        assert_eq!(w.join_with(phone, &wrong, &token), mismatch());
        assert_unjoined(phone, &id);
    }
    // The joined phone compares with what it pinned and asks nobody.
    assert_eq!(
        faults
            .take()
            .iter()
            .filter(|line| !line.starts_with("GET "))
            .count(),
        0
    );
    assert_eq!(w.join(&w.phone, &wrong), mismatch());
    assert_eq!(faults.take(), Vec::<String>::new());
    assert_eq!(w.waiting(), Vec::<String>::new());
    assert!(sync(|| w.phone.device.refresh()).unwrap().active);

    // A member has nothing to redeem.
    assert!(w.join_with(&fresh, &w.genesis(), &token).unwrap().pending);
    assert!(w.join_with(&again, &w.genesis(), &token).unwrap().active);
    assert_eq!(again.device.device_id(), w.phone.device.device_id());
    assert!(!w.redeemed());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_request_to_join_survives_a_mismatch() {
    let w = world().await;
    let token = w.invite();
    let laptop = laptop(&w.harness, "bob").await;
    sync(|| laptop.client.redeem_invitation(&token)).unwrap();
    let bob = newcomer(&w.harness, "bob").await;
    let id = bob.device.device_id();
    assert_eq!(w.join(&bob, &b64(&[7; 32])), mismatch());
    assert_unjoined(&bob, &id);
    assert_eq!(w.waiting(), [id]);
    assert_eq!(w.join_requests().await, 1);
    assert!(w.join(&bob, &w.genesis()).unwrap().pending);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_printed_fingerprint_joins_and_pins_the_whole_hash() {
    let w = world().await;
    let printed = pasejo_protocol::device::org_fingerprint(&w.log.genesis_hash());
    let bob = newcomer(&w.harness, "bob").await;
    assert_eq!(
        w.join(&bob, &format!("fingerprint {printed}")),
        Err(invalid(InvalidReason::NotAFingerprint))
    );
    assert!(w.join(&bob, &printed.to_uppercase()).unwrap().pending);
    assert_eq!(bob.device.genesis(), Some(w.genesis()));
    assert!(w.join(&bob, &w.genesis()).unwrap().pending);
    assert!(w.join(&bob, &printed).unwrap().pending);
    let other = pasejo_protocol::device::org_fingerprint(&pasejo_protocol::Hash([7; 32]));
    assert_eq!(w.join(&bob, &other), mismatch());
    assert_eq!(bob.device.genesis(), Some(w.genesis()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_join_goes_on_after_a_token_that_did_not_work() {
    let w = world_with(common::Options {
        extra: "[plans.catalog.full]\nseats = 1\n[plans.catalog.big]\n".into(),
        ..common::Options::default()
    })
    .await;
    let token = w.invite();
    let bob = newcomer(&w.harness, "bob").await;
    let id = bob.device.device_id();
    assert_eq!(
        w.join_with(&bob, &w.genesis(), "pasejo-invite-wrong"),
        Err(unusable())
    );
    assert_unjoined(&bob, &id);
    assert_eq!(w.waiting(), [id.clone()]);

    set_plan(&w, "full", Status::Active).await;
    assert_eq!(
        w.join_with(&bob, &w.genesis(), &token),
        Err(MobileError::Plan {
            refusal: PlanRefusal::Limit
        })
    );
    assert_unjoined(&bob, &id);
    assert!(!w.redeemed());
    set_plan(&w, "big", Status::Active).await;

    let joined = w.join_with(&bob, &w.genesis(), &format!(" {token}\n"));
    assert!(joined.unwrap().pending);
    assert_eq!(w.waiting(), [id]);
    assert_eq!(w.join_requests().await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_redemption_whose_answer_was_lost_is_repeated() {
    let (w, faults) = faulty_world().await;
    let token = w.invite();
    let bob = newcomer(&w.harness, "bob").await;
    let id = bob.device.device_id();
    faults.add("POST", "/redeem", Fault::Lost);
    let error = w.join_with(&bob, &w.genesis(), &token).unwrap_err();
    assert!(matches!(error, MobileError::Network { .. }), "{error}");
    assert_unjoined(&bob, &id);
    assert!(w.redeemed());
    assert!(w.join_with(&bob, &w.genesis(), &token).unwrap().pending);
    assert_eq!(bob.device.organization(), Some(w.org.to_string()));
    assert_eq!(w.join_requests().await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_pinned_genesis_joins_again_after_the_server_forgot_the_enrollment() {
    let w = world().await;
    let bob = newcomer(&w.harness, "bob").await;
    assert_eq!(bob.device.genesis(), None);
    w.join(&bob, &w.genesis()).unwrap();
    let id: Id = bob.device.device_id().parse().unwrap();
    sync(|| w.alice.client.refuse_enrollment(w.org, id)).unwrap();
    assert_eq!(w.waiting(), Vec::<String>::new());
    let pinned = bob.device.genesis().unwrap();
    assert!(w.join(&bob, &pinned).unwrap().pending);
    assert_eq!(w.waiting(), [id.to_string()]);
}
