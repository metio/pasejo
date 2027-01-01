// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The blocking client against a real server: sign-in, organizations,
//! stores, commits, rotation, pending actions, reviews and audit
//! verification. Client calls run in `block_in_place` so the server keeps
//! serving on the other runtime workers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::faults::{Fault, Faults};
use common::{Harness, NewStore, Options, between};
use pasejo_client::actions::{Outcome, Skip};
use pasejo_client::keys::KeyRing;
use pasejo_client::session::Poll;
use pasejo_client::store::{Changes, Kind};
use pasejo_client::{Client, Clock, DeviceIdentity, Error, Unavailable};
use pasejo_protocol::Id;
use pasejo_protocol::api::{Action, Decision, ErrorCode, OfflineRead};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::log::{
    Approval, Body, MemberWorkload, OrgLog, Principal, RoleChange, Settings, SpiffeTrust,
    StoreRoleChange,
};
use pasejo_protocol::passkey::{ES256, Passkey};
use pasejo_protocol::policy::Policy;
use pasejo_protocol::store::{ObjectPlain, OtpParams, StoreSettings};
use reqwest::StatusCode;

fn sync<T>(work: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(work)
}

struct Device {
    client: Client,
    identity: age::x25519::Identity,
}

impl Device {
    fn identities(&self) -> Vec<Box<dyn age::Identity>> {
        vec![Box::new(self.identity.clone())]
    }

    fn user(&self) -> Id {
        self.client.user().unwrap()
    }
}

fn clock(harness: &Harness) -> Clock {
    let clock = Arc::clone(&harness.state.clock);
    Arc::new(move || clock.now())
}

fn unsigned(harness: &Harness, label: &str) -> Device {
    unsigned_with(harness, label, Arc::new(CompositeKey::generate()))
}

fn unsigned_with(
    harness: &Harness,
    label: &str,
    signer: Arc<dyn pasejo_protocol::envelope::Signer>,
) -> Device {
    let identity = age::x25519::Identity::generate();
    let device = DeviceIdentity {
        id: Id::random(),
        signer,
        kind: DeviceKind::Age,
        recipient: identity.to_public().to_string(),
        label: label.into(),
        protection: None,
        attestation: None,
    };
    Device {
        client: Client::new(
            &harness.url,
            device,
            clock(harness),
            Duration::from_secs(20),
        ),
        identity,
    }
}

async fn approve_in_browser(harness: &Harness, verification: &str, subject: &str) {
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &common::capitalize(subject),
    );
    let page = harness.follow_to_callback(verification).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
}

async fn signed_in(harness: &Harness, subject: &str) -> Device {
    sign_in(harness, subject, unsigned(harness, "laptop")).await
}

async fn sign_in(harness: &Harness, subject: &str, mut device: Device) -> Device {
    let authorization = sync(|| device.client.start_login()).unwrap();
    approve_in_browser(harness, &authorization.verification_uri_complete, subject).await;
    match sync(|| device.client.poll_login(&authorization)).unwrap() {
        Poll::Done(session) => assert!(session.user.is_some()),
        other => panic!("{other:?}"),
    }
    device
}

/// Enrolls `member` and has `admin` add them with `role`.
fn join(admin: &Device, log: &mut OrgLog, member: &Device, role: RoleChange) {
    let org = log.state().org;
    member.client.enroll(org).unwrap();
    let enrollment = admin
        .client
        .enrollments(org)
        .unwrap()
        .into_iter()
        .find(|enrollment| enrollment.device.id == member.client.device.id)
        .unwrap();
    assert_eq!(enrollment.fingerprint, member.client.device.fingerprint());
    admin
        .client
        .append_fresh(
            log,
            Body::MemberRole {
                user: member.user(),
                role,
            },
        )
        .unwrap();
    admin
        .client
        .append_fresh(
            log,
            Body::DeviceAdd {
                device: enrollment.device,
            },
        )
        .unwrap();
}

fn secret(value: &str) -> ObjectPlain {
    ObjectPlain::Secret {
        secret: value.into(),
    }
}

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

#[tokio::test(flavor = "multi_thread")]
async fn signing_in_waits_for_approval_and_ends_on_logout() {
    let harness = Harness::start().await;
    let mut device = unsigned(&harness, "laptop");
    let info = sync(|| device.client.server_info()).unwrap();
    assert!(info.oidc && info.break_glass);
    assert_eq!(
        info.checkpoint_key,
        harness.state.keys.checkpoint.public_key()
    );
    let authorization = sync(|| device.client.start_login()).unwrap();
    assert!(matches!(
        sync(|| device.client.poll_login(&authorization)).unwrap(),
        Poll::Pending
    ));
    assert!(matches!(
        sync(|| device.client.poll_login(&authorization)).unwrap(),
        Poll::SlowDown
    ));
    approve_in_browser(&harness, &authorization.verification_uri_complete, "alice").await;
    harness.advance(6_000);
    assert!(matches!(
        sync(|| device.client.poll_login(&authorization)).unwrap(),
        Poll::Done(_)
    ));
    let me = sync(|| device.client.me()).unwrap();
    assert_eq!(me.email, "alice@example.com");
    sync(|| device.client.logout()).unwrap();
    assert!(matches!(
        sync(|| device.client.me()),
        Err(pasejo_client::Error::NoSession)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn apps_sign_in_through_the_system_browser() {
    let harness = Harness::start().await;
    let mut device = unsigned(&harness, "phone");
    let login = device.client.start_app_login("wtf.metio.pasejo:/auth");
    assert!(
        login
            .url
            .starts_with(&format!("{}/auth/app/start?challenge=", harness.url)),
        "{}",
        login.url
    );
    assert!(
        login
            .url
            .contains("redirect_uri=wtf.metio.pasejo%3A%2Fauth")
    );
    assert!(login.url.ends_with(&format!("&state={}", login.state)));
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let redirect = harness
        .follow_to_callback(&login.url)
        .await
        .location()
        .unwrap();
    // A redirect of another sign-in is refused before reaching the server.
    let other = device.client.start_app_login("wtf.metio.pasejo:/auth");
    let error = sync(|| device.client.finish_app_login(&other, &redirect)).unwrap_err();
    assert!(
        matches!(error, pasejo_client::Error::Verification(_)),
        "{error}"
    );
    let session = sync(|| device.client.finish_app_login(&login, &redirect)).unwrap();
    assert!(session.user.is_some());
    assert_eq!(
        sync(|| device.client.me()).unwrap().email,
        "alice@example.com"
    );
    // The code is spent.
    let mut again = unsigned(&harness, "tablet");
    let error = sync(|| again.client.finish_app_login(&login, &redirect)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Unauthorized), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn machines_sign_in_with_workload_tokens() {
    let harness = Harness::start().await;
    let mut device = unsigned(&harness, "ci");
    let jwt = harness.workload_jwt("system:serviceaccount:ci:deployer", "pasejo-server", 300);
    let session = sync(|| device.client.workload_login(&jwt, None)).unwrap();
    assert!(session.user.is_some());
    assert!(sync(|| device.client.me()).unwrap().machine);
    let foreign = harness.workload_jwt("system:serviceaccount:other:x", "pasejo-server", 300);
    let error = sync(|| {
        unsigned(&harness, "x")
            .client
            .workload_login(&foreign, None)
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn automatic_approval_adds_only_the_listed_devices_of_a_machine() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let settings = Settings {
        device_approval: Approval::Automatic,
        ..Settings::default()
    };
    let mut log = sync(|| alice.client.create_org(org, "Acme", settings)).unwrap();
    let machine = |label| {
        let mut device = unsigned(&harness, label);
        let jwt = harness.workload_jwt("system:serviceaccount:ci:deployer", "pasejo-server", 300);
        sync(|| device.client.workload_login(&jwt, None)).unwrap();
        device
    };
    let (listed, unlisted) = (machine("listed"), machine("unlisted"));
    let user = listed.user();
    assert_eq!(unlisted.user(), user);
    let bob = harness.member("bob").await;
    for body in [
        Body::MemberRole {
            user,
            role: RoleChange::Member,
        },
        Body::SpiffeTrust(SpiffeTrust {
            trust_domain: "example.org".parse().unwrap(),
            trusted: true,
        }),
        Body::MemberWorkload(MemberWorkload {
            user,
            spiffe_id: Some("spiffe://example.org/ci".parse().unwrap()),
            devices: vec![listed.client.device.record(user).digest()],
        }),
        Body::MemberRole {
            user: bob.record.user,
            role: RoleChange::Admin,
        },
        Body::DeviceAdd {
            device: bob.record.clone(),
        },
    ] {
        sync(|| alice.client.append(&mut log, body)).unwrap();
    }
    for device in [&listed, &unlisted] {
        sync(|| device.client.enroll(org)).unwrap();
    }
    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    let digest = unlisted.client.device.record(user).digest();
    assert!(
        outcomes.iter().any(|outcome| matches!(
            outcome,
            Outcome::Skipped(Action::ApproveDevice { enrollment }, Skip::UnlistedDevice { digest: named })
                if *named == digest && enrollment.device.id == unlisted.client.device.id
        )),
        "{outcomes:?}"
    );
    assert!(log.state().active_device(listed.client.device.id).is_some());
    assert!(
        log.state()
            .active_device(unlisted.client.device.id)
            .is_none()
    );

    // The server replays the same rule: bob's test client signs and sends the
    // entry without trying it on a log of its own.
    bob.append(
        org,
        Body::DeviceAdd {
            device: unlisted.client.device.record(user),
        },
    )
    .await
    .expect(StatusCode::BAD_REQUEST, "rejected");
    let fetched = sync(|| alice.client.fetch_log(org, None, None)).unwrap();
    assert_eq!(fetched.head(), log.head());
    assert!(
        fetched
            .state()
            .active_device(unlisted.client.device.id)
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_store_round_trips_between_two_members() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let genesis = log.genesis_hash();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "production")).unwrap();
    assert_eq!(
        (snapshot.version, snapshot.plain.label.as_str()),
        (1, "production")
    );

    let mut changes = Changes::default();
    changes.secrets.insert(
        "db/prod".into(),
        Some("hunter2\nurl: https://db.example.com\nuser: admin".into()),
    );
    changes.secrets.insert("api".into(), Some("token".into()));
    changes.otp.insert("github.com".into(), Some(totp()));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    assert_eq!(snapshot.version, 2);

    // Bob joins, gets read access, and the pending action wraps his keys.
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    let store = ring.store;
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
    let pending = sync(|| alice.client.actions(org)).unwrap();
    assert!(pending.iter().any(|action| matches!(action, Action::WrapKeys { devices, .. } if devices.contains(&bob.client.device.id))));
    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Done(Action::WrapKeys { .. }))),
        "{outcomes:?}"
    );

    let bob_log = sync(|| bob.client.fetch_log(org, None, Some(genesis))).unwrap();
    assert_eq!(bob_log.head(), log.head());
    let bob_ring = sync(|| bob.client.keys(&bob_log, store, &bob.identities())).unwrap();
    assert!(bob_ring.full());
    let bob_view = sync(|| bob.client.index(&bob_log, &bob_ring, None)).unwrap();
    assert_eq!(bob_view.plain, snapshot.plain);
    let lookup = sync(|| bob.client.lookup(&bob_log, &bob_ring, &bob_view)).unwrap();
    assert_eq!(
        lookup.secrets["db/prod"],
        "url: https://db.example.com\nuser: admin"
    );
    assert_eq!(lookup.secrets["api"], "");
    let values = sync(|| {
        bob.client.objects(
            &bob_log,
            &bob_ring,
            &bob_view,
            &[
                (Kind::Secret, "db/prod".into()),
                (Kind::Otp, "github.com".into()),
            ],
        )
    })
    .unwrap();
    assert_eq!(
        values[&(Kind::Secret, "db/prod".into())],
        secret("hunter2\nurl: https://db.example.com\nuser: admin")
    );
    assert_eq!(
        values[&(Kind::Otp, "github.com".into())],
        ObjectPlain::Otp { otp: totp() }
    );

    // A reader cannot commit.
    let mut write = Changes::default();
    write.secrets.insert("x".into(), Some("y".into()));
    let error = sync(|| bob.client.commit(&bob_log, &bob_ring, &bob_view, &write)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    // Unknown names and a pinned future version are refused locally.
    assert!(
        sync(|| bob.client.objects(
            &bob_log,
            &bob_ring,
            &bob_view,
            &[(Kind::Secret, "missing".into())]
        ))
        .is_err()
    );
    let mut future = bob_view.pin().unwrap();
    future.version += 1;
    assert!(sync(|| bob.client.index(&bob_log, &bob_ring, Some(future))).is_err());
    // A log pinned to another genesis is refused.
    assert!(
        sync(|| bob
            .client
            .fetch_log(org, None, Some(pasejo_protocol::Hash([7; 32]))))
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_writers_conflict_and_retry_and_renames_keep_identifiers() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, base) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let mut first = Changes::default();
    first.secrets.insert("a".into(), Some("1".into()));
    let mut second = Changes::default();
    second.secrets.insert("b".into(), Some("2".into()));
    let after_first = sync(|| alice.client.commit(&log, &ring, &base, &first)).unwrap();
    let error = sync(|| alice.client.commit(&log, &ring, &base, &second)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict), "{error}");
    let fresh = sync(|| alice.client.index(&log, &ring, base.pin())).unwrap();
    assert_eq!(fresh, after_first);
    let both = sync(|| alice.client.commit(&log, &ring, &fresh, &second)).unwrap();
    assert_eq!(both.plain.secrets.keys().collect::<Vec<_>>(), ["a", "b"]);

    let id = both.plain.secrets["a"].id;
    let renamed = Changes {
        renames: vec![(Kind::Secret, "a".into(), "c".into())],
        ..Changes::default()
    };
    let after = sync(|| alice.client.commit(&log, &ring, &both, &renamed)).unwrap();
    assert_eq!(after.plain.secrets["c"].id, id);
    assert_eq!(after.plain.secrets["c"].version, 1);
    let onto_taken = Changes {
        renames: vec![(Kind::Secret, "b".into(), "c".into())],
        ..Changes::default()
    };
    assert!(sync(|| alice.client.commit(&log, &ring, &after, &onto_taken)).is_err());
    let mut update = Changes::default();
    update.secrets.insert("c".into(), Some("3".into()));
    update.secrets.insert("b".into(), None);
    let updated = sync(|| alice.client.commit(&log, &ring, &after, &update)).unwrap();
    assert_eq!(updated.plain.secrets["c"].version, 2);
    assert!(!updated.plain.secrets.contains_key("b"));
    let values = sync(|| {
        alice
            .client
            .objects(&log, &ring, &updated, &[(Kind::Secret, "c".into())])
    })
    .unwrap();
    assert_eq!(values[&(Kind::Secret, "c".into())], secret("3"));
    let lookup = sync(|| alice.client.lookup(&log, &ring, &updated)).unwrap();
    assert_eq!(lookup.secrets.keys().collect::<Vec<_>>(), ["c"]);
}

/// A passkey with a P-256 key made for these tests only.
fn passkey(rp_id: &str) -> Passkey {
    let mut passkey = Passkey::default();
    passkey.rp_id = rp_id.to_owned();
    passkey.credential_id = pasejo_protocol::encoding::b64(&[7; 16]);
    passkey.user_handle = String::from("dXNlcg");
    passkey.user_name = String::from("alice@example.com");
    passkey.algorithm = ES256;
    passkey.key = String::from(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgHtZHwfZyc_wnMxw1UHgh9e3ULAL0iInliuHgktijRGChRANCAAS2h4u_1v7swZhU-l9WdaUXYawsSrRgdfev1rgEm4NcvI4AsSUZ-DIb2Ja2SO51H-30CO60HnJrqMksd1tubc1p",
    );
    passkey
}

#[tokio::test(flavor = "multi_thread")]
async fn passkeys_round_trip_and_follow_the_store_setting() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "personal")).unwrap();
    let store = ring.store;

    // A store one person reads accepts a passkey without a setting.
    let mut changes = Changes::default();
    changes
        .passkeys
        .insert("github".into(), Some(passkey("github.com")));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    assert!(snapshot.plain.passkeys.contains_key("github"));
    let lookup = sync(|| alice.client.lookup(&log, &ring, &snapshot)).unwrap();
    assert_eq!(lookup.passkeys["github"], passkey("github.com").lookup());
    let values = sync(|| {
        alice
            .client
            .objects(&log, &ring, &snapshot, &[(Kind::Passkey, "github".into())])
    })
    .unwrap();
    assert_eq!(
        values[&(Kind::Passkey, "github".into())],
        ObjectPlain::Passkey {
            passkey: passkey("github.com")
        }
    );

    // A passkey that does not check is refused before anything is sent.
    let mut invalid = Changes::default();
    invalid
        .passkeys
        .insert("broken".into(), Some(passkey("not a domain")));
    let error = sync(|| alice.client.commit(&log, &ring, &snapshot, &invalid)).unwrap_err();
    assert!(
        matches!(
            error,
            pasejo_client::Error::Unavailable(pasejo_client::Unavailable::InvalidPasskey(..))
        ),
        "{error}"
    );

    // Once Bob reads the store, a new passkey needs the setting.
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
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
    let mut second = Changes::default();
    second
        .passkeys
        .insert("gitlab".into(), Some(passkey("gitlab.com")));
    let error = sync(|| alice.client.commit(&log, &ring, &snapshot, &second)).unwrap_err();
    assert!(
        matches!(
            error,
            pasejo_client::Error::Unavailable(pasejo_client::Unavailable::PasskeysRefused(ref name)) if name == "gitlab"
        ),
        "{error}"
    );
    second.settings = Some(StoreSettings {
        passkeys: Some(true),
        ..snapshot.plain.settings.clone()
    });
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &second)).unwrap();
    assert_eq!(snapshot.plain.settings.passkeys, Some(true));

    // Bob reads both passkeys.
    let bob_log = sync(|| bob.client.fetch_log(org, None, None)).unwrap();
    let bob_ring = sync(|| bob.client.keys(&bob_log, store, &bob.identities())).unwrap();
    let bob_view = sync(|| bob.client.index(&bob_log, &bob_ring, None)).unwrap();
    assert_eq!(bob_view.plain, snapshot.plain);
    let values = sync(|| {
        bob.client.objects(
            &bob_log,
            &bob_ring,
            &bob_view,
            &[(Kind::Passkey, "gitlab".into())],
        )
    })
    .unwrap();
    assert_eq!(
        values[&(Kind::Passkey, "gitlab".into())],
        ObjectPlain::Passkey {
            passkey: passkey("gitlab.com")
        }
    );

    // Refusing new passkeys still lets a writer remove one.
    let mut remove = Changes::default();
    remove.settings = Some(StoreSettings {
        passkeys: Some(false),
        ..snapshot.plain.settings.clone()
    });
    remove.passkeys.insert("github".into(), None);
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &remove)).unwrap();
    assert_eq!(
        snapshot.plain.passkeys.keys().collect::<Vec<_>>(),
        ["gitlab"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn rekeying_a_store_keeps_a_passkey_s_prf_secret() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let mut log = sync(|| {
        alice
            .client
            .create_org(Id::random(), "Acme", Settings::default())
    })
    .unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "personal")).unwrap();
    let passkey = passkey("github.com").with_new_prf();
    let mut changes = Changes::default();
    changes
        .passkeys
        .insert("github".into(), Some(passkey.clone()));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    let rekeyed = sync(|| alice.client.rekey(&log, &ring, &snapshot)).unwrap();
    assert_eq!(rekeyed.plain.passkeys["github"].version, 2);
    let wanted = [(Kind::Passkey, "github".into())];
    let values = sync(|| alice.client.objects(&log, &ring, &rekeyed, &wanted)).unwrap();
    assert_eq!(values[&wanted[0]], ObjectPlain::Passkey { passkey });
}

#[tokio::test(flavor = "multi_thread")]
async fn removing_a_reader_rotates_the_epoch_and_lists_what_to_rotate() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let store = ring.store;
    let mut changes = Changes::default();
    changes.secrets.insert("read".into(), Some("1".into()));
    changes.secrets.insert("unread".into(), Some("2".into()));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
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
    let bob_log = sync(|| bob.client.fetch_log(org, None, None)).unwrap();
    let bob_ring = sync(|| bob.client.keys(&bob_log, store, &bob.identities())).unwrap();
    let bob_view = sync(|| bob.client.index(&bob_log, &bob_ring, None)).unwrap();
    sync(|| {
        bob.client.objects(
            &bob_log,
            &bob_ring,
            &bob_view,
            &[(Kind::Secret, "read".into())],
        )
    })
    .unwrap();

    harness.advance(1_000);
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::None,
            None,
        )
    })
    .unwrap();
    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Done(Action::RotateEpoch { epoch: 1, .. }))),
        "{outcomes:?}"
    );
    assert_eq!(log.state().stores[&store].current_epoch(), Some(1));
    // Bob's access ended at once.
    let bob_log = sync(|| bob.client.fetch_log(org, Some(bob_log), None)).unwrap();
    assert!(sync(|| bob.client.keys(&bob_log, store, &bob.identities())).is_err());

    // Alice reads old objects through the chain; the index moved to epoch 1.
    let ring = sync(|| alice.client.keys(&log, store, &alice.identities())).unwrap();
    assert_eq!(ring.current, 1);
    let current = sync(|| alice.client.index(&log, &ring, snapshot.pin())).unwrap();
    assert_eq!(current.epoch, 1);
    let values = sync(|| {
        alice
            .client
            .objects(&log, &ring, &current, &[(Kind::Secret, "read".into())])
    })
    .unwrap();
    assert_eq!(values[&(Kind::Secret, "read".into())], secret("1"));

    let rotation = sync(|| alice.client.rotation(&log, store, bob.user())).unwrap();
    assert!(rotation.ended.is_some());
    let read_id = current.plain.secrets["read"].id;
    let item = rotation
        .items
        .iter()
        .find(|item| item.id == read_id)
        .unwrap();
    assert!(item.fetched && !item.rewritten);
    // Rekeying rewrites every object under the new epoch.
    let rekeyed = sync(|| alice.client.rekey(&log, &ring, &current)).unwrap();
    assert_eq!(rekeyed.plain.secrets["read"].version, 2);
    let rotation = sync(|| alice.client.rotation(&log, store, bob.user())).unwrap();
    assert!(rotation.items.iter().all(|item| item.rewritten));
}

#[tokio::test(flavor = "multi_thread")]
async fn automatic_approval_admits_members_devices_only() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let carol = signed_in(&harness, "carol").await;
    let org = Id::random();
    let settings = Settings {
        device_approval: Approval::Automatic,
        ..Settings::default()
    };
    let mut log = sync(|| alice.client.create_org(org, "Acme", settings)).unwrap();
    sync(|| {
        alice.client.append(
            &mut log,
            Body::MemberRole {
                user: bob.user(),
                role: RoleChange::Member,
            },
        )
    })
    .unwrap();
    sync(|| bob.client.enroll(org)).unwrap();
    sync(|| carol.client.enroll(org)).unwrap();
    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    assert!(log.state().active_device(bob.client.device.id).is_some());
    assert!(log.state().active_device(carol.client.device.id).is_none());
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Skipped(Action::ApproveDevice { .. }, _)))
    );
    assert!(sync(|| bob.client.enrollment_status(org)).unwrap().active);

    // In manual mode the action waits for a fingerprint comparison.
    let dave = signed_in(&harness, "dave").await;
    let manual = Id::random();
    let mut manual_log = sync(|| {
        alice
            .client
            .create_org(manual, "Manual", Settings::default())
    })
    .unwrap();
    sync(|| {
        alice.client.append(
            &mut manual_log,
            Body::MemberRole {
                user: dave.user(),
                role: RoleChange::Member,
            },
        )
    })
    .unwrap();
    sync(|| dave.client.enroll(manual)).unwrap();
    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut manual_log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    let reason = outcomes
        .iter()
        .find_map(|outcome| match outcome {
            Outcome::Skipped(Action::ApproveDevice { .. }, skip) => Some(skip.to_string()),
            _ => None,
        })
        .unwrap();
    assert!(
        reason.contains(&dave.client.device.fingerprint()),
        "{reason}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn two_admin_changes_go_through_proposals() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let carol = signed_in(&harness, "carol").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    sync(|| join(&alice, &mut log, &bob, RoleChange::Admin));
    sync(|| join(&alice, &mut log, &carol, RoleChange::Member));
    let two_admin = Settings {
        two_admin: true,
        ..Settings::default()
    };
    // Switching two-admin mode on or off already takes two admins.
    let enable = Body::OrgSettings {
        settings: two_admin.clone(),
    };
    assert!(sync(|| alice.client.append(&mut log, enable.clone())).is_err());
    let proposal = sync(|| alice.client.propose(&log, enable)).unwrap();
    let mut bob_log = sync(|| bob.client.fetch_log(org, None, None)).unwrap();
    sync(|| bob.client.cosign_proposal(&mut bob_log, &proposal)).unwrap();
    assert!(bob_log.state().settings.two_admin);
    log = sync(|| alice.client.fetch_log(org, Some(log), None)).unwrap();
    // A proposal that needs no second admin is refused.
    let plain = Body::TeamCreate {
        team: Id::random(),
        name: "ops".into(),
    };
    let error = sync(|| alice.client.propose(&log, plain)).unwrap_err();
    assert!(error.code().is_some(), "{error}");

    let promote = Body::MemberRole {
        user: carol.user(),
        role: RoleChange::Admin,
    };
    let error = sync(|| alice.client.append(&mut log, promote.clone())).unwrap_err();
    assert!(
        matches!(error, pasejo_client::Error::NeedsSecondAdmin),
        "{error}"
    );
    let proposal = sync(|| alice.client.propose(&log, promote.clone())).unwrap();
    // Members other than admins cannot co-sign.
    let mut carol_log = sync(|| carol.client.fetch_log(org, None, None)).unwrap();
    let error = sync(|| carol.client.cosign_proposal(&mut carol_log, &proposal)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    let proposals = sync(|| bob.client.proposals(org)).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].1.body, promote);
    sync(|| bob.client.cosign_proposal(&mut bob_log, &proposal)).unwrap();
    assert_eq!(
        bob_log.state().members[&carol.user()],
        pasejo_protocol::log::Role::Admin
    );
}

/// Creates the SCIM resource `body` under `path` and answers its identifier.
async fn provision(
    harness: &Harness,
    org: Id,
    token: &str,
    path: &str,
    body: serde_json::Value,
) -> Id {
    let reply = harness
        .http
        .post(format!("{}/scim/v2/{org}/{path}", harness.url))
        .bearer_auth(token)
        .header("content-type", "application/scim+json")
        .body(body.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::CREATED);
    let created: serde_json::Value = serde_json::from_str(&reply.text().await.unwrap()).unwrap();
    created["id"].as_str().unwrap().parse().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn team_syncs_create_their_teams_whatever_names_are_in_use() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    // A team an admin named by hand, and two groups of the same name.
    let by_hand = Body::TeamCreate {
        team: Id::random(),
        name: "ops".into(),
    };
    sync(|| alice.client.append(&mut log, by_hand)).unwrap();
    let token = sync(|| alice.client.create_scim_token(org)).unwrap().token;
    let bob = provision(
        &harness,
        org,
        &token,
        "Users",
        serde_json::json!({"userName": "bob", "emails": [{"value": "bob@example.com", "primary": true}], "active": true}),
    )
    .await;
    let mut groups = Vec::new();
    for name in ["ops", "OPS"] {
        let group =
            serde_json::json!({"displayName": name, "members": [{"value": bob.to_string()}]});
        groups.push(provision(&harness, org, &token, "Groups", group).await);
    }
    // The first run makes bob a member, the second adds members to teams.
    for _ in 0..2 {
        let outcomes = sync(|| {
            alice.client.run_actions(
                &mut log,
                &alice.identities(),
                &common::unpinned_server_key(),
                &Policy::default(),
                &common::FACTS,
            )
        })
        .unwrap();
        assert!(
            !outcomes
                .iter()
                .any(|outcome| matches!(outcome, Outcome::Failed(Action::SyncTeam { .. }, _))),
            "{outcomes:?}"
        );
    }
    for group in groups {
        assert!(log.state().teams[&group].members.contains(&bob));
    }
    let pending = sync(|| alice.client.actions(org)).unwrap();
    assert!(
        !pending
            .iter()
            .any(|action| matches!(action, Action::SyncTeam { .. })),
        "{pending:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn actions_needing_a_second_admin_fail_and_propose_nothing() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let token = sync(|| alice.client.create_scim_token(org)).unwrap().token;
    let person = |active| serde_json::json!({"userName": "bob", "emails": [{"value": "bob@example.com", "primary": true}], "active": active});
    let user = provision(&harness, org, &token, "Users", person(true)).await;
    let bob = signed_in(&harness, "bob").await;
    assert_eq!(bob.user(), user);
    sync(|| join(&alice, &mut log, &bob, RoleChange::Admin));
    let two_admin = Body::OrgSettings {
        settings: Settings {
            two_admin: true,
            ..Settings::default()
        },
    };
    let proposal = sync(|| alice.client.propose(&log, two_admin)).unwrap();
    let mut bob_log = sync(|| bob.client.fetch_log(org, None, None)).unwrap();
    sync(|| bob.client.cosign_proposal(&mut bob_log, &proposal)).unwrap();
    let suspended = harness
        .http
        .put(format!("{}/scim/v2/{org}/Users/{user}", harness.url))
        .bearer_auth(&token)
        .header("content-type", "application/scim+json")
        .body(person(false).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(suspended.status(), StatusCode::OK);

    for _ in 0..2 {
        let outcomes = sync(|| {
            alice.client.run_actions(
                &mut log,
                &alice.identities(),
                &common::unpinned_server_key(),
                &Policy::default(),
                &common::FACTS,
            )
        })
        .unwrap();
        assert!(
            outcomes.iter().any(|outcome| matches!(
                outcome,
                Outcome::Failed(
                    Action::RemoveMember { user },
                    pasejo_client::Error::NeedsSecondAdmin
                ) if *user == bob.user()
            )),
            "{outcomes:?}"
        );
    }
    assert!(sync(|| alice.client.proposals(org)).unwrap().is_empty());
    assert!(log.state().members.contains_key(&bob.user()));
}

#[tokio::test(flavor = "multi_thread")]
async fn stale_appends_are_retried_on_a_fresh_log() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let mut stale = log.clone();
    sync(|| {
        alice.client.append(
            &mut log,
            Body::TeamCreate {
                team: Id::random(),
                name: "a".into(),
            },
        )
    })
    .unwrap();
    let error = sync(|| {
        alice.client.append(
            &mut stale.clone(),
            Body::TeamCreate {
                team: Id::random(),
                name: "b".into(),
            },
        )
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict), "{error}");
    sync(|| {
        alice.client.append_fresh(
            &mut stale,
            Body::TeamCreate {
                team: Id::random(),
                name: "b".into(),
            },
        )
    })
    .unwrap();
    assert_eq!(stale.state().teams.len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn reviews_and_their_revocations_run_through_actions() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let carol = signed_in(&harness, "carol").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    sync(|| join(&alice, &mut log, &carol, RoleChange::Member));
    let (ring, _) = sync(|| alice.client.new_store(&mut log, "s")).unwrap();
    let store = ring.store;
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
    let due = harness.now() + 86_400_000;
    let review = sync(|| {
        alice
            .client
            .open_review(org, store, vec![carol.user()], due)
    })
    .unwrap();
    sync(|| {
        carol.client.decide(
            org,
            review.id,
            Principal::User(bob.user()),
            Decision::Revoke,
        )
    })
    .unwrap();
    assert_eq!(sync(|| carol.client.reviews(org)).unwrap().len(), 1);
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
    assert!(
        log.state()
            .store_role(store, bob.user(), harness.now())
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_trail_verifies_and_detects_tampering() {
    let harness = Harness::start_with(Options {
        extra: "[audit]\ncheckpoint_every = 3\n".into(),
        ..Options::default()
    })
    .await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "s")).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert("a".into(), Some("1".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    let key = harness.state.keys.checkpoint.public_key();
    let verified = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    assert!(
        verified.events > 5 && verified.checkpoints >= 2,
        "{verified:?}"
    );
    assert!(
        sync(|| alice
            .client
            .verify_audit(org, &common::unpinned_server_key(), None, None, None,))
        .is_err()
    );

    // Co-signing covers every checkpoint once.
    // Co-signing records events, which may produce further checkpoints;
    // repeating it signs only those and never one checkpoint twice.
    let before = sync(|| alice.client.checkpoints(org, 0)).unwrap().len();
    let signed = sync(|| alice.client.cosign_checkpoints(&log, &key)).unwrap();
    assert_eq!(signed, before);
    let mut rounds = 0;
    while sync(|| alice.client.cosign_checkpoints(&log, &key)).unwrap() > 0 {
        rounds += 1;
        assert!(rounds < 10, "co-signing does not converge");
    }
    let checkpoints = sync(|| alice.client.checkpoints(org, 0)).unwrap();
    let alice_key = alice.client.device.signer.public_key();
    for entry in &checkpoints {
        assert_eq!(
            entry.checkpoint.cosignatures.len(),
            1,
            "checkpoint {}",
            entry.seq
        );
        entry
            .checkpoint
            .verify_cosignature(alice.client.device.id, &alice_key)
            .unwrap();
    }

    // Continuing from the last verified point checks only new events.
    let again = sync(|| {
        alice
            .client
            .verify_audit(org, &key, Some(&log), verified.last, None)
    })
    .unwrap();
    assert!(again.events < verified.events);
    assert_eq!(again.cosignatures, checkpoints.len(), "{again:?}");

    // A forged co-signature, or one by a device the log does not name,
    // breaks verification.
    let seq = i64::try_from(checkpoints[0].seq).unwrap();
    let mut forged = checkpoints[0].checkpoint.cosignatures.clone();
    forged[0].signature = pasejo_protocol::Bytes(vec![7; 64]);
    let set_cosignatures = |value: String| {
        let harness = &harness;
        async move {
            sqlx::query(
                &harness
                    .state
                    .db
                    .sql("UPDATE checkpoints SET cosignatures = $1 WHERE chain = $2 AND seq = $3"),
            )
            .bind(value)
            .bind(org.to_string())
            .bind(seq)
            .execute(harness.state.db.pool())
            .await
            .unwrap();
        }
    };
    set_cosignatures(serde_json::to_string(&forged).unwrap()).await;
    let error = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap_err();
    assert!(error.to_string().contains("does not verify"), "{error}");
    forged[0].device = Id::random();
    set_cosignatures(serde_json::to_string(&forged).unwrap()).await;
    let error = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap_err();
    assert!(error.to_string().contains("unknown device"), "{error}");
    // Without a log there is nothing to check co-signatures against.
    assert!(sync(|| alice.client.verify_audit(org, &key, None, None, None)).is_ok());
    set_cosignatures(serde_json::to_string(&checkpoints[0].checkpoint.cosignatures).unwrap()).await;

    // Rewriting a stored event breaks verification.
    let (seq, text): (i64, String) =
        sqlx::query_as("SELECT seq, event FROM audit_events WHERE chain = $1 ORDER BY seq LIMIT 1")
            .bind(org.to_string())
            .fetch_one(harness.state.db.pool())
            .await
            .unwrap();
    let mut event: serde_json::Value = serde_json::from_str(&text).unwrap();
    event["detail"] = "rewritten".into();
    sqlx::query(
        &harness
            .state
            .db
            .sql("UPDATE audit_events SET event = $1 WHERE chain = $2 AND seq = $3"),
    )
    .bind(event.to_string())
    .bind(org.to_string())
    .bind(seq)
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    assert!(sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).is_err());
}

/// Runs `statement` with text values, whether or not it changes a row.
async fn run_sql(harness: &Harness, statement: &'static str, values: &[String]) {
    let mut query = sqlx::query(harness.state.db.sql(statement));
    for value in values {
        query = match value.parse::<i64>() {
            Ok(number) => query.bind(number),
            Err(_) => query.bind(value.clone()),
        };
    }
    query.execute(harness.state.db.pool()).await.unwrap();
}

/// Signs the next audit tree head an hour later.
async fn next_tree(harness: &Harness) {
    harness.advance(3_600_001);
    assert!(
        pasejo_server::audit::sign_tree_due(&harness.state)
            .await
            .unwrap()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_tree_anchors_organization_and_account_chains() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let key = harness.state.keys.checkpoint.public_key();

    // Before the first tree head, chains verify without an anchor.
    let first = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    assert_eq!((first.tree, first.leaf.as_ref()), (None, None), "{first:?}");
    assert!(first.pin.is_none());

    next_tree(&harness).await;
    let anchored = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    assert_eq!(anchored.tree, Some(1));
    let leaf = anchored.leaf.clone().unwrap();
    assert_eq!(leaf.chain, org.to_string());
    let pin = anchored.pin.clone().unwrap();
    assert_eq!(pin.leaf, Some((leaf.seq, leaf.hash)));

    // The account's sign-in sits in its own chain, which proves its leaf
    // in the same tree head.
    let user = alice.user();
    let account = sync(|| alice.client.verify_account_audit(user, &key, None, None)).unwrap();
    assert!(account.events >= 1, "{account:?}");
    assert_eq!(account.tree, Some(1));
    assert_eq!(account.leaf.unwrap().chain, format!("account:{user}"));
    let events = sync(|| alice.client.account_audit_events(0)).unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.action.starts_with("auth.") && event.org.is_none()),
        "{events:?}"
    );

    // Later tree heads continue the pin, also through several of them.
    sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    next_tree(&harness).await;
    sync(|| alice.client.verify_account_audit(user, &key, None, None)).unwrap();
    next_tree(&harness).await;
    let moved = sync(|| {
        alice
            .client
            .verify_audit(org, &key, Some(&log), anchored.last, Some(&pin))
    })
    .unwrap();
    assert_eq!(moved.tree, Some(3));
    assert!(moved.leaf.unwrap().seq > leaf.seq);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_audit_tree_detects_rolled_back_dropped_and_forged_chains() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let key = harness.state.keys.checkpoint.public_key();
    // Reading the chain records an event in it, so it has more than one.
    sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    next_tree(&harness).await;
    let pinned = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    let pin = pinned.pin.clone().unwrap();
    let (leaf_seq, _) = pin.leaf.unwrap();
    assert!(leaf_seq >= 2, "{pinned:?}");

    // A forged sibling in the stored tree breaks the inclusion proof.
    let rows: Vec<(String,)> = sqlx::query_as("SELECT chain FROM audit_tree_leaves")
        .fetch_all(harness.state.db.pool())
        .await
        .unwrap();
    assert!(rows.len() >= 3, "{rows:?}");
    let other = rows
        .iter()
        .find(|(chain,)| *chain != org.to_string())
        .unwrap()
        .0
        .clone();
    let original: (Vec<u8>,) = sqlx::query_as(
        harness
            .state
            .db
            .sql("SELECT hash FROM audit_tree_leaves WHERE chain = $1"),
    )
    .bind(other.clone())
    .fetch_one(harness.state.db.pool())
    .await
    .unwrap();
    sqlx::query(
        harness
            .state
            .db
            .sql("UPDATE audit_tree_leaves SET hash = $1 WHERE chain = $2"),
    )
    .bind(vec![9_u8; 32])
    .bind(other.clone())
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    let error = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap_err();
    assert!(error.to_string().contains("inclusion proof"), "{error}");
    sqlx::query(
        harness
            .state
            .db
            .sql("UPDATE audit_tree_leaves SET hash = $1 WHERE chain = $2"),
    )
    .bind(original.0)
    .bind(other)
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    sync(|| {
        alice
            .client
            .verify_audit(org, &key, Some(&log), None, Some(&pin))
    })
    .unwrap();

    // Rolling the organization's chain back to its first event: the chain
    // alone still verifies, the next tree head contradicts the pin.
    let (hash,): (Vec<u8>,) = sqlx::query_as(
        harness
            .state
            .db
            .sql("SELECT event FROM audit_events WHERE chain = $1 AND seq = 1"),
    )
    .bind(org.to_string())
    .fetch_one(harness.state.db.pool())
    .await
    .map(|(text,): (String,)| {
        let event: pasejo_protocol::checkpoint::AuditEvent = serde_json::from_str(&text).unwrap();
        (event.hash.0.to_vec(),)
    })
    .unwrap();
    run_sql(
        &harness,
        "DELETE FROM audit_events WHERE chain = $1 AND seq > 1",
        &[org.to_string()],
    )
    .await;
    run_sql(
        &harness,
        "DELETE FROM checkpoints WHERE chain = $1",
        &[org.to_string()],
    )
    .await;
    sqlx::query(
        harness
            .state
            .db
            .sql("UPDATE audit_heads SET seq = 1, hash = $1, checkpoint_seq = 0 WHERE chain = $2"),
    )
    .bind(hash)
    .bind(org.to_string())
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    // Another chain moves, so a tree head is due.
    sync(|| alice.client.account_audit_events(0)).unwrap();
    next_tree(&harness).await;
    assert!(sync(|| alice.client.verify_audit(org, &key, None, None, None)).is_ok());
    let error = sync(|| alice.client.verify_audit(org, &key, None, None, Some(&pin))).unwrap_err();
    assert!(
        error.to_string().contains("rolled the chain back"),
        "{error}"
    );
    // Continuing from the trusted point of an earlier run fails as well,
    // since the events after it no longer continue its hash.
    assert!(
        sync(|| {
            alice
                .client
                .verify_audit(org, &key, None, pinned.last, Some(&pin))
        })
        .is_err()
    );

    // Dropping the chain from the tree is no way out once it was pinned.
    for statement in [
        "DELETE FROM audit_heads WHERE chain = $1",
        "DELETE FROM audit_events WHERE chain = $1",
        "DELETE FROM checkpoints WHERE chain = $1",
    ] {
        run_sql(&harness, statement, &[org.to_string()]).await;
    }
    sync(|| alice.client.account_audit_events(0)).unwrap();
    next_tree(&harness).await;
    let error = sync(|| alice.client.verify_audit(org, &key, None, None, Some(&pin))).unwrap_err();
    assert!(error.to_string().contains("omits the chain"), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_sign_in_through_an_emergency_window() {
    let harness = Harness::start().await;
    let mut alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let error = sync(|| alice.client.emergency_login()).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    sqlx::query(
        &harness
            .state
            .db
            .sql("INSERT INTO settings (name, value) VALUES ($1, $2)"),
    )
    .bind("emergency_until")
    .bind((harness.now() + 600_000).to_string())
    .execute(harness.state.db.pool())
    .await
    .unwrap();
    let session = sync(|| alice.client.emergency_login()).unwrap();
    assert!(session.expires <= harness.now() + 600_000);
    assert_eq!(sync(|| alice.client.me()).unwrap().orgs.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_tokens_are_managed_through_the_client() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let created = sync(|| alice.client.create_scim_token(org)).unwrap();
    assert!(created.token.starts_with("pasejo-scim-"));
    assert_eq!(sync(|| alice.client.scim_tokens(org)).unwrap().len(), 1);
    sync(|| alice.client.revoke_scim_token(org, created.id)).unwrap();
    assert!(sync(|| alice.client.scim_tokens(org)).unwrap().is_empty());
    let users = sync(|| alice.client.users(org)).unwrap();
    assert_eq!(users.len(), 1);
}

/// A store with two secrets that `bob` reads, for tampering tests.
struct Shared {
    harness: Harness,
    alice: Device,
    bob: Device,
    org: Id,
    store: Id,
    log: OrgLog,
}

async fn shared() -> Shared {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "s")).unwrap();
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("one".into(), Some("1\nurl: https://one.example".into()));
    changes.secrets.insert("two".into(), Some("2".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    let store = ring.store;
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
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
    Shared {
        harness,
        alice,
        bob,
        org,
        store,
        log,
    }
}

async fn execute(harness: &Harness, sql: &'static str, binds: Vec<Bind>) {
    let sql = harness.state.db.sql(sql);
    let mut query = sqlx::query(&sql);
    for bind in binds {
        query = match bind {
            Bind::Text(text) => query.bind(text),
            Bind::Blob(blob) => query.bind(blob),
            Bind::Int(int) => query.bind(int),
        };
    }
    let done = query.execute(harness.state.db.pool()).await.unwrap();
    assert!(done.rows_affected() > 0, "{sql}");
}

enum Bind {
    Text(String),
    Blob(Vec<u8>),
    Int(i64),
}

#[tokio::test(flavor = "multi_thread")]
async fn a_swapped_object_is_detected() {
    let s = shared().await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap();
    let view = sync(|| s.bob.client.index(&log, &ring, None)).unwrap();
    let one = view.plain.secrets["one"].id;
    let two = view.plain.secrets["two"].id;
    // Both objects open under the same keys, so only the hash in the
    // index tells them apart.
    let (other,): (Vec<u8>,) = sqlx::query_as(
        &s.harness
            .state
            .db
            .sql("SELECT ciphertext FROM objects WHERE store = $1 AND id = $2"),
    )
    .bind(s.store.to_string())
    .bind(two.to_string())
    .fetch_one(s.harness.state.db.pool())
    .await
    .unwrap();
    execute(
        &s.harness,
        "UPDATE objects SET ciphertext = $1 WHERE store = $2 AND id = $3",
        vec![
            Bind::Blob(other),
            Bind::Text(s.store.to_string()),
            Bind::Text(one.to_string()),
        ],
    )
    .await;
    let error = sync(|| {
        s.bob
            .client
            .objects(&log, &ring, &view, &[(Kind::Secret, "one".into())])
    })
    .unwrap_err();
    assert!(
        error.to_string().contains("differs from the index"),
        "{error}"
    );
    // The untouched object still reads.
    sync(|| {
        s.bob
            .client
            .objects(&log, &ring, &view, &[(Kind::Secret, "two".into())])
    })
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_lookup_object_is_detected() {
    let s = shared().await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap();
    let view = sync(|| s.bob.client.index(&log, &ring, None)).unwrap();
    execute(
        &s.harness,
        "UPDATE stores SET lookup = $1 WHERE id = $2",
        vec![Bind::Blob(vec![0; 64]), Bind::Text(s.store.to_string())],
    )
    .await;
    let error = sync(|| s.bob.client.lookup(&log, &ring, &view)).unwrap_err();
    assert!(
        matches!(error, pasejo_client::Error::Verification(_)),
        "{error}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rolled_back_index_is_refused() {
    let s = shared().await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap();
    let view = sync(|| s.bob.client.index(&log, &ring, None)).unwrap();
    assert_eq!(view.version, 2);
    execute(
        &s.harness,
        "UPDATE stores SET version = 1 WHERE id = $1",
        vec![Bind::Text(s.store.to_string())],
    )
    .await;
    // Without a pin the old version verifies; with one it is refused.
    assert_eq!(
        sync(|| s.bob.client.index(&log, &ring, None))
            .unwrap()
            .version,
        1
    );
    assert!(sync(|| s.bob.client.index(&log, &ring, view.pin())).is_err());
    // An index that vanishes entirely is refused too.
    execute(
        &s.harness,
        "UPDATE stores SET version = 0 WHERE id = $1",
        vec![Bind::Text(s.store.to_string())],
    )
    .await;
    assert!(sync(|| s.bob.client.index(&log, &ring, view.pin())).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn another_stores_index_is_refused() {
    let mut s = shared().await;
    let (other, _) = sync(|| s.alice.client.new_store(&mut s.log, "other")).unwrap();
    let (envelope,): (String,) = sqlx::query_as(
        &s.harness
            .state
            .db
            .sql("SELECT envelope FROM index_versions WHERE store = $1 AND version = 1"),
    )
    .bind(other.store.to_string())
    .fetch_one(s.harness.state.db.pool())
    .await
    .unwrap();
    execute(
        &s.harness,
        "UPDATE index_versions SET envelope = $1 WHERE store = $2 AND version = $3",
        vec![
            Bind::Text(envelope),
            Bind::Text(s.store.to_string()),
            Bind::Int(2),
        ],
    )
    .await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap();
    assert!(sync(|| s.bob.client.index(&log, &ring, None)).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_that_differ_from_the_logged_commitments_are_refused() {
    let s = shared().await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    // A wrapping of fresh keys, readable by bob, that the log never
    // committed to.
    let forged = pasejo_protocol::crypto::EpochKeys::generate();
    let recipient = s.bob.identity.to_public();
    let ciphertext = pasejo_protocol::wrapping::wrap_age(s.store, 0, &forged, &recipient).unwrap();
    execute(
        &s.harness,
        "UPDATE wrappings SET ciphertext = $1 WHERE store = $2 AND device = $3",
        vec![
            Bind::Blob(ciphertext),
            Bind::Text(s.store.to_string()),
            Bind::Text(s.bob.client.device.id.to_string()),
        ],
    )
    .await;
    let error = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap_err();
    assert!(error.to_string().contains("commit"), "{error}");
    // A wrapping for a different epoch's binding does not open either.
    let ring = sync(|| s.alice.client.keys(&s.log, s.store, &s.alice.identities())).unwrap();
    let rebound =
        pasejo_protocol::wrapping::wrap_age(Id::random(), 0, ring.current(), &recipient).unwrap();
    execute(
        &s.harness,
        "UPDATE wrappings SET ciphertext = $1 WHERE store = $2 AND device = $3",
        vec![
            Bind::Blob(rebound),
            Bind::Text(s.store.to_string()),
            Bind::Text(s.bob.client.device.id.to_string()),
        ],
    )
    .await;
    assert!(sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_withheld_object_is_detected() {
    let s = shared().await;
    let log = sync(|| s.bob.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| s.bob.client.keys(&log, s.store, &s.bob.identities())).unwrap();
    let view = sync(|| s.bob.client.index(&log, &ring, None)).unwrap();
    let one = view.plain.secrets["one"].id;
    execute(
        &s.harness,
        "DELETE FROM objects WHERE store = $1 AND id = $2",
        vec![Bind::Text(s.store.to_string()), Bind::Text(one.to_string())],
    )
    .await;
    assert!(
        sync(|| s
            .bob
            .client
            .objects(&log, &ring, &view, &[(Kind::Secret, "one".into())]))
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_names_only_device_reads_names_but_not_values() {
    let mut s = shared().await;
    let auditor = signed_in(&s.harness, "audrey").await;
    sync(|| join(&s.alice, &mut s.log, &auditor, RoleChange::Auditor));
    sync(|| {
        s.alice.client.run_actions(
            &mut s.log,
            &s.alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    let log = sync(|| auditor.client.fetch_log(s.org, None, None)).unwrap();
    let ring = sync(|| auditor.client.keys(&log, s.store, &auditor.identities())).unwrap();
    assert!(!ring.full());
    let view = sync(|| auditor.client.index(&log, &ring, None)).unwrap();
    assert_eq!(
        view.plain.secrets.keys().collect::<Vec<_>>(),
        ["one", "two"]
    );
    assert!(sync(|| auditor.client.lookup(&log, &ring, &view)).is_err());
    assert!(
        sync(|| auditor
            .client
            .objects(&log, &ring, &view, &[(Kind::Secret, "one".into())]))
        .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn settings_changes_rewrite_lookup_texts() {
    let s = shared().await;
    let ring = sync(|| s.alice.client.keys(&s.log, s.store, &s.alice.identities())).unwrap();
    let view = sync(|| s.alice.client.index(&s.log, &ring, None)).unwrap();
    let mut settings = view.plain.settings.clone();
    settings.uri_keys = vec!["homepage".into()];
    let mut changes = Changes {
        settings: Some(settings),
        ..Changes::default()
    };
    for name in view.plain.secrets.keys() {
        changes.rewrite.insert((Kind::Secret, name.clone()));
    }
    let after = sync(|| s.alice.client.commit(&s.log, &ring, &view, &changes)).unwrap();
    assert_eq!(after.plain.settings.uri_keys, ["homepage"]);
    let lookup = sync(|| s.alice.client.lookup(&s.log, &ring, &after)).unwrap();
    assert_eq!(lookup.secrets["one"], "");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_recovery_identity_opens_every_store_and_only_admins_export_them() {
    let mut s = shared().await;
    let none = sync(|| s.alice.client.recovery_export(s.org)).unwrap_err();
    assert!(none.is(ErrorCode::NotFound), "{none}");

    let recovery = age::x25519::Identity::generate();
    let recipient = recovery.to_public().to_string();
    sync(|| {
        s.alice.client.append_fresh(
            &mut s.log,
            Body::RecoverySet {
                recipient: Some(recipient.clone()),
            },
        )
    })
    .unwrap();
    sync(|| {
        s.alice.client.run_actions(
            &mut s.log,
            &s.alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();

    let ring = sync(|| s.alice.client.keys(&s.log, s.store, &s.alice.identities())).unwrap();
    let view = sync(|| s.alice.client.index(&s.log, &ring, None)).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert("one".into(), Some("1 again".into()));
    changes.otp.insert("code".into(), Some(totp()));
    sync(|| s.alice.client.commit(&s.log, &ring, &view, &changes)).unwrap();
    let (_, empty) = sync(|| s.alice.client.new_store(&mut s.log, "empty")).unwrap();
    sync(|| {
        s.alice.client.run_actions(
            &mut s.log,
            &s.alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();

    let denied = sync(|| s.bob.client.recovery_export(s.org)).unwrap_err();
    assert!(denied.is(ErrorCode::Forbidden), "{denied}");

    let export = sync(|| s.alice.client.recovery_export(s.org)).unwrap();
    assert_eq!(export.stores.len(), 2);
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(recovery)];
    let recovered: Vec<_> = export
        .stores
        .iter()
        .map(|store| pasejo_client::store::recover(&s.log, store, &identities).unwrap())
        .collect();
    let team = recovered
        .iter()
        .find(|store| store.store == s.store)
        .unwrap();
    assert_eq!(team.label, "s");
    assert_eq!(
        team.values[&(Kind::Secret, "one".into())],
        secret("1 again")
    );
    assert_eq!(team.values[&(Kind::Secret, "two".into())], secret("2"));
    assert_eq!(
        team.values[&(Kind::Otp, "code".into())],
        ObjectPlain::Otp { otp: totp() }
    );
    let fresh = recovered
        .iter()
        .find(|store| store.store == empty.store)
        .unwrap();
    assert_eq!(fresh.label, "empty");
    assert!(fresh.values.is_empty());
    // Only the current version of each object travels.
    let exported = export
        .stores
        .iter()
        .find(|store| store.id == s.store)
        .unwrap();
    assert_eq!(exported.objects.len(), 3);

    let alice_identities = s.alice.identities();
    let wrong = pasejo_client::store::recover(&s.log, exported, &alice_identities);
    assert!(
        wrong.is_err(),
        "a member's own identity does not open the recovery wrapping"
    );

    let events = sync(|| s.alice.client.audit_events(s.org, 0)).unwrap();
    let outcomes: Vec<&str> = events
        .iter()
        .filter(|event| event.action == "recovery.export")
        .map(|event| event.outcome.as_str())
        .collect();
    assert!(outcomes.contains(&"ok"), "{outcomes:?}");
    assert!(outcomes.contains(&"denied"), "{outcomes:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_export_with_a_withheld_object_is_detected() {
    let mut s = shared().await;
    let recovery = age::x25519::Identity::generate();
    sync(|| {
        s.alice.client.append_fresh(
            &mut s.log,
            Body::RecoverySet {
                recipient: Some(recovery.to_public().to_string()),
            },
        )
    })
    .unwrap();
    sync(|| {
        s.alice.client.run_actions(
            &mut s.log,
            &s.alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    let mut export = sync(|| s.alice.client.recovery_export(s.org)).unwrap();
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(recovery)];
    let store = export
        .stores
        .iter_mut()
        .find(|store| store.id == s.store)
        .unwrap();
    assert!(pasejo_client::store::recover(&s.log, store, &identities).is_ok());
    store.objects.pop();
    let withheld = pasejo_client::store::recover(&s.log, store, &identities).unwrap_err();
    assert!(
        matches!(withheld, pasejo_client::Error::Verification(_)),
        "{withheld}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_reads_are_recorded_only_while_the_log_allows_them() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "production")).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert("api".into(), Some("token".into()));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    let entry = snapshot.plain.secrets["api"].clone();
    let read = |time| OfflineRead {
        id: entry.id,
        version: entry.version,
        time,
    };
    let before = harness.now();
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(before)])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");

    harness.advance(1_000);
    let allowed = Settings {
        offline_reads: true,
        ..Settings::default()
    };
    sync(|| {
        alice
            .client
            .append_fresh(&mut log, Body::OrgSettings { settings: allowed })
    })
    .unwrap();
    harness.advance(1_000);
    let during = harness.now();
    // A read before the setting allowed offline reads stays refused.
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(during), read(before)])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(during + 120_000)])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::BadRequest), "{error}");
    let missing = OfflineRead {
        version: entry.version + 1,
        ..read(during)
    };
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[missing])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotFound), "{error}");
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, Id::random(), &[read(during)])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::UnknownStore), "{error}");
    let reported = |events: &[pasejo_protocol::checkpoint::AuditEvent]| {
        events
            .iter()
            .filter(|event| event.action == "object.read.offline")
            .count()
    };
    let events = sync(|| alice.client.audit_events(org, 0)).unwrap();
    assert_eq!(reported(&events), 0, "refused reports record no read");

    sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(during)])
    })
    .unwrap();

    // Reads from the allowed period are still accepted after it ends.
    harness.advance(1_000);
    sync(|| {
        alice.client.append_fresh(
            &mut log,
            Body::OrgSettings {
                settings: Settings::default(),
            },
        )
    })
    .unwrap();
    harness.advance(1_000);
    sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(during + 500)])
    })
    .unwrap();
    let error = sync(|| {
        alice
            .client
            .report_offline_reads(&log, ring.store, &[read(harness.now())])
    })
    .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    assert_eq!(log.offline_read_periods().len(), 1);

    let events = sync(|| alice.client.audit_events(org, 0)).unwrap();
    let offline: Vec<_> = events
        .iter()
        .filter(|event| event.action == "object.read.offline")
        .collect();
    assert_eq!(offline.len(), 2);
    assert_eq!(offline[0].store, Some(ring.store));
    assert_eq!(offline[0].object, Some(entry.id));
    assert_eq!(offline[0].outcome, "ok");
    assert!(
        offline[0]
            .detail
            .as_deref()
            .is_some_and(|detail| detail.starts_with("read at ")),
        "{:?}",
        offline[0].detail
    );
    assert_eq!(offline[0].actor_device, Some(alice.client.device.id));
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_short_of_key_protection_are_refused_and_left_out_of_new_epochs() {
    let harness = Harness::start().await;
    let mut alice = signed_in(&harness, "alice").await;
    alice.client.device.protection = Some(pasejo_protocol::policy::Protection::Hardware);
    let bob = signed_in(&harness, "bob").await;
    let carol = signed_in(&harness, "carol").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, _) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let store = ring.store;
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    sync(|| {
        alice.client.grant(
            &mut log,
            store,
            Principal::User(bob.user()),
            StoreRoleChange::Reader,
            None,
        )
    })
    .unwrap();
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
    assert!(sync(|| bob.client.keys(&log, store, &bob.identities())).is_ok());

    sync(|| {
        alice.client.append_fresh(
            &mut log,
            Body::OrgPolicy {
                set: std::collections::BTreeMap::from([(
                    "key_protection".to_owned(),
                    pasejo_protocol::log::PolicySetting {
                        scope: pasejo_protocol::policy::Scope::Client,
                        value: serde_json::json!("verified"),
                    },
                )]),
                unset: Vec::new(),
            },
        )
    })
    .unwrap();
    match sync(|| carol.client.enroll(org)) {
        Err(pasejo_client::Error::Api { code, policy, .. }) => {
            assert_eq!(
                (code, policy.as_deref()),
                (Some(ErrorCode::Policy), Some("key_protection"))
            );
        }
        other => panic!("{other:?}"),
    }

    let outcomes = sync(|| {
        alice.client.run_actions(
            &mut log,
            &alice.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
    })
    .unwrap();
    assert!(
        outcomes.iter().any(|outcome| matches!(
            outcome,
            Outcome::Skipped(Action::ReplaceDevice { device, .. }, _) if *device == bob.client.device.id
        )),
        "{outcomes:?}"
    );
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Done(Action::RotateEpoch { epoch: 1, .. }))),
        "{outcomes:?}"
    );
    let epoch = log.epoch(store, 1).unwrap();
    assert!(epoch.full.contains(&alice.client.device.id));
    assert!(!epoch.full.contains(&bob.client.device.id));
    assert!(!epoch.names_only.contains(&bob.client.device.id));
}

/// Whether `outcomes` hold a finished action that `matches` picks.
fn finished(outcomes: &[Outcome], matches: impl Fn(&Action) -> bool) -> bool {
    outcomes
        .iter()
        .any(|outcome| matches!(outcome, Outcome::Done(action) if matches(action)))
}

#[tokio::test(flavor = "multi_thread")]
async fn settling_uses_held_rings_and_falls_back_to_identities_for_stale_ones() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, _) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let store = ring.store;
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    let policy = pasejo_protocol::policy::Policy::default();
    let key = common::unpinned_server_key();
    let set_bob = |log: &mut OrgLog, role| {
        sync(|| {
            alice
                .client
                .grant(log, store, Principal::User(bob.user()), role, None)
        })
        .unwrap();
    };
    let settle = |log: &mut OrgLog,
                  rings: &mut std::collections::BTreeMap<Id, pasejo_client::keys::KeyRing>,
                  identities: &[Box<dyn age::Identity>]| {
        sync(|| {
            alice.client.settle(
                log,
                &policy,
                common::FACTS,
                rings,
                identities,
                &key,
                Some(store),
            )
        })
        .unwrap()
    };

    // Held keys settle without any identity.
    let mut rings = std::collections::BTreeMap::from([(store, ring.clone())]);
    set_bob(&mut log, StoreRoleChange::Reader);
    let outcomes = settle(&mut log, &mut rings, &[]);
    assert!(
        finished(&outcomes, |action| matches!(
            action,
            Action::WrapKeys { .. }
        )),
        "{outcomes:?}"
    );
    harness.advance(1_000);
    set_bob(&mut log, StoreRoleChange::None);
    let outcomes = settle(&mut log, &mut rings, &[]);
    assert!(
        finished(&outcomes, |action| matches!(
            action,
            Action::RotateEpoch { epoch: 1, .. }
        )),
        "{outcomes:?}"
    );
    assert_eq!(rings[&store].current, 1);

    // A ring of an older epoch is opened again from the identities.
    set_bob(&mut log, StoreRoleChange::Reader);
    let mut stale = std::collections::BTreeMap::from([(store, ring)]);
    let outcomes = settle(&mut log, &mut stale, &[]);
    assert!(
        outcomes
            .iter()
            .any(|outcome| matches!(outcome, Outcome::Failed(Action::WrapKeys { .. }, _))),
        "{outcomes:?}"
    );
    let outcomes = settle(&mut log, &mut stale, &alice.identities());
    assert!(
        finished(&outcomes, |action| matches!(
            action,
            Action::WrapKeys { .. }
        )),
        "{outcomes:?}"
    );
    assert_eq!(stale[&store].current, 1);

    // Settling changes the organization, so an outdated release may not.
    let outdated = pasejo_protocol::policy::Policy {
        min_client_version: Some(pasejo_protocol::policy::CalVer(9999, 1, 1)),
        ..pasejo_protocol::policy::Policy::default()
    };
    assert!(matches!(
        sync(|| alice.client.settle(
            &mut log,
            &outdated,
            common::FACTS,
            &mut rings,
            &[],
            &key,
            None
        )),
        Err(pasejo_client::Error::Declined(
            pasejo_admin::Refusal::Policy(_)
        ))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_purge_is_refused_while_classic_keys_are_entitled() {
    let harness = Harness::start().await;
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let store = ring.store;
    let mut rings = std::collections::BTreeMap::from([(store, ring)]);
    let refused = sync(|| {
        alice.client.purge_classic(
            &mut log,
            &pasejo_protocol::policy::Policy::default(),
            common::FACTS,
            &mut rings,
            &[],
            &common::unpinned_server_key(),
            store,
            snapshot.pin(),
        )
    });
    let Err(pasejo_client::Error::Declined(pasejo_admin::Refusal::ClassicKeys(keys))) = refused
    else {
        panic!("{refused:?}");
    };
    assert_eq!(
        keys,
        [pasejo_admin::stores::ClassicKey::Device {
            device: alice.client.device.id,
            label: "laptop".into()
        }]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_admin_reads_the_organizations_plan() {
    let harness = Harness::start_with(Options {
        extra: "[plans]\ndefault = \"team\"\n[plans.catalog.team]\nseats = 3\n".into(),
        ..Options::default()
    })
    .await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    sync(|| join(&alice, &mut log, &bob, RoleChange::Member));
    let view = sync(|| alice.client.plan(org)).unwrap().unwrap();
    assert_eq!(view.plan.as_deref(), Some("team"));
    assert_eq!(view.limits.seats, Some(3));
    assert_eq!(view.usage.seats, 2);
    let error = sync(|| bob.client.plan(org)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    let error = sync(|| alice.client.plan(Id::random())).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::UnknownOrg), "{error}");
}

/// A server released before the plan route answers its path like any path
/// it does not know.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_the_plan_route_has_no_plan_to_show() {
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
    let alice = signed_in(&harness, "alice").await;
    let org = Id::random();
    sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let unknown = harness
        .raw(
            reqwest::Method::GET,
            &format!("/v1/orgs/{org}/nothing"),
            None,
        )
        .await;
    assert_eq!(
        (unknown.status, unknown.text().as_str()),
        (StatusCode::NOT_FOUND, "")
    );
    assert_eq!(sync(|| alice.client.plan(org)).unwrap(), None);
}

/// A store of alice, its admin, that bob reads in epoch 0.
struct Rotating {
    harness: Harness,
    alice: Device,
    bob: Device,
    org: Id,
    log: OrgLog,
    ring: KeyRing,
}

impl Rotating {
    async fn start(options: Options) -> Self {
        let harness = Harness::start_with(options).await;
        let alice = signed_in(&harness, "alice").await;
        let bob = signed_in(&harness, "bob").await;
        let org = Id::random();
        let (log, ring) = sync(|| {
            let mut log = alice
                .client
                .create_org(org, "Acme", Settings::default())
                .unwrap();
            let (ring, _) = alice.client.new_store(&mut log, "shared").unwrap();
            join(&alice, &mut log, &bob, RoleChange::Member);
            let reader = Principal::User(bob.user());
            alice
                .client
                .grant(&mut log, ring.store, reader, StoreRoleChange::Reader, None)
                .unwrap();
            let left_out = alice
                .client
                .wrap(&log, &ring, &[bob.client.device.id])
                .unwrap();
            assert!(left_out.is_empty(), "{left_out:?}");
            (log, ring)
        });
        let rotating = Self {
            harness,
            alice,
            bob,
            org,
            log,
            ring,
        };
        rotating.everybody_opens(0);
        rotating
    }

    /// Everything the server stores of the log, the chain and the wrappings.
    async fn stored(&self) -> impl PartialEq + std::fmt::Debug + use<> {
        stored(&self.harness, self.org, self.ring.store).await
    }

    fn everybody_opens(&self, epoch: u64) {
        for device in [&self.alice, &self.bob] {
            assert_eq!(
                opened(device, &device.identities(), self.org, self.ring.store).unwrap(),
                epoch,
                "{}",
                device.client.device.id
            );
        }
    }

    /// Alice, with nothing but her identity, rotates and everybody follows.
    fn rotates_again(&self, epoch: u64) {
        let store = self.ring.store;
        sync(|| {
            let client = &self.alice.client;
            let mut log = client.fetch_log(self.org, None, None).unwrap();
            let ring = client.keys(&log, store, &self.alice.identities()).unwrap();
            let started = client.start_epoch(&mut log, store, Some(&ring)).unwrap();
            assert!(started.left_out.is_empty(), "{:?}", started.left_out);
            assert_eq!(started.ring.current, epoch);
        });
        self.everybody_opens(epoch);
    }
}

async fn stored(harness: &Harness, org: Id, store: Id) -> impl PartialEq + std::fmt::Debug + use<> {
    use pasejo_server_core::storage::{LogStorage, OrgStorage};

    let db = &harness.state.db;
    (
        db.log_last_seq(org).await.unwrap(),
        db.chain(store).await.unwrap(),
        db.all_wrappings(store).await.unwrap(),
    )
}

/// The newest epoch whose full keys `identities` open on `device`, from
/// what the server answers now.
fn opened(
    device: &Device,
    identities: &[Box<dyn age::Identity>],
    org: Id,
    store: Id,
) -> pasejo_client::Result<u64> {
    sync(|| {
        let log = device.client.fetch_log(org, None, None)?;
        let ring = device.client.keys(&log, store, identities)?;
        assert!(ring.full());
        assert_eq!(
            Some(ring.current),
            log.state().stores[&store].current_epoch()
        );
        Ok(ring.current)
    })
}

/// A front that takes `field` out of what the server says about itself
/// while the flag is set.
fn hiding(field: &'static str) -> (common::Wrap, Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};

    use axum::response::IntoResponse;

    let hidden = Arc::new(AtomicBool::new(true));
    let flag = Arc::clone(&hidden);
    let wrap: common::Wrap = Arc::new(move |router: axum::Router| {
        let flag = Arc::clone(&flag);
        router.layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let hide = flag.load(Ordering::SeqCst) && request.uri().path() == "/v1/server";
                async move {
                    let answer = next.run(request).await;
                    if !hide {
                        return answer;
                    }
                    let body = axum::body::to_bytes(answer.into_body(), 1 << 20)
                        .await
                        .unwrap();
                    let mut info: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert!(info.as_object_mut().unwrap().remove(field).is_some());
                    axum::Json(info).into_response()
                }
            },
        ))
    });
    (wrap, hidden)
}

const UNREADABLE: &str = "age1unreadable";

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_leaves_out_a_device_nobody_can_wrap_to() {
    let mut rotating = Rotating::start(Options::default()).await;
    let store = rotating.ring.store;
    let bob = rotating.bob.client.device.id;
    let mut own = rotating.log.clone();
    sync(|| rotating.bob.client.change_keys(&mut own, UNREADABLE, None)).unwrap();

    let run = |rotating: &mut Rotating| {
        sync(|| {
            rotating.alice.client.run_actions(
                &mut rotating.log,
                &rotating.alice.identities(),
                &common::unpinned_server_key(),
                &Policy::default(),
                &common::FACTS,
            )
        })
        .unwrap()
    };
    let left_bob_out = |outcomes: &[Outcome], matches: &dyn Fn(&Action) -> bool| {
        outcomes.iter().any(|outcome| match outcome {
            Outcome::Incomplete(action, left_out) => {
                matches(action)
                    && matches!(
                        left_out.as_slice(),
                        [left] if left.device == bob && matches!(
                            left.error,
                            Error::Unavailable(Unavailable::UnsupportedRecipient(_))
                        )
                    )
            }
            _ => false,
        })
    };
    let outcomes = run(&mut rotating);
    assert!(
        left_bob_out(&outcomes, &|action| matches!(
            action,
            Action::RotateEpoch { epoch: 1, .. }
        )),
        "{outcomes:?}"
    );
    let record = rotating.log.epoch(store, 1).unwrap();
    assert!(!record.full.contains(&bob) && !record.names_only.contains(&bob));
    let alice = &rotating.alice;
    assert_eq!(
        opened(alice, &alice.identities(), rotating.org, store).unwrap(),
        1
    );

    // His device stays in a pending action, which changes nothing either.
    let before = rotating.stored().await;
    let outcomes = run(&mut rotating);
    assert!(
        left_bob_out(&outcomes, &|action| matches!(
            action,
            Action::WrapKeys { .. }
        )),
        "{outcomes:?}"
    );
    assert_eq!(rotating.stored().await, before);

    // A usable recipient ends the exception.
    let recipient = rotating.bob.identity.to_public().to_string();
    let mut own = rotating.log.clone();
    sync(|| rotating.bob.client.change_keys(&mut own, &recipient, None)).unwrap();
    run(&mut rotating);
    rotating.everybody_opens(1);
    rotating.rotates_again(2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_stops_when_its_own_device_or_the_recovery_would_be_left_out() {
    let mut rotating = Rotating::start(Options::default()).await;
    let store = rotating.ring.store;
    let set_recovery = |rotating: &mut Rotating, recipient: Option<String>| {
        sync(|| {
            rotating
                .alice
                .client
                .append_fresh(&mut rotating.log, Body::RecoverySet { recipient })
        })
        .unwrap();
    };
    set_recovery(&mut rotating, Some(UNREADABLE.into()));
    let before = rotating.stored().await;
    let client = &rotating.alice.client;
    let error =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring))).unwrap_err();
    assert!(
        matches!(error, Error::Unavailable(Unavailable::RecoveryRecipient(_))),
        "{error}"
    );
    let error = sync(|| client.new_store(&mut rotating.log, "second")).unwrap_err();
    assert!(
        matches!(error, Error::Unavailable(Unavailable::RecoveryRecipient(_))),
        "{error}"
    );
    assert_eq!(rotating.stored().await, before);
    rotating.everybody_opens(0);
    set_recovery(&mut rotating, None);

    let change = |rotating: &mut Rotating, recipient: &str| {
        sync(|| {
            rotating
                .alice
                .client
                .change_keys(&mut rotating.log, recipient, None)
        })
        .unwrap();
    };
    change(&mut rotating, UNREADABLE);
    let before = rotating.stored().await;
    let client = &rotating.alice.client;
    let error =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring))).unwrap_err();
    assert!(
        matches!(error, Error::Unavailable(Unavailable::RotatingDevice(_))),
        "{error}"
    );
    assert_eq!(rotating.stored().await, before);
    rotating.everybody_opens(0);
    let recipient = rotating.alice.identity.to_public().to_string();
    change(&mut rotating, &recipient);
    rotating.rotates_again(1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_rotation_changes_nothing() {
    use std::sync::atomic::Ordering;

    let (wrap, hidden) = hiding("require_pq_wrappings");
    let harness = Harness::start_with(Options {
        extra: "[orgs]\nrequire_pq_wrappings = true\n".into(),
        wrap: Some(wrap),
        ..Options::default()
    })
    .await;
    let identity = age::pq::Identity::generate();
    let mut alice = unsigned(&harness, "laptop");
    alice.client.device.recipient = identity.to_public().to_string();
    let alice = sign_in(&harness, "alice", alice).await;
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(identity)];
    let bob = signed_in(&harness, "bob").await;
    let classic = bob.client.device.id;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let (ring, _) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let store = ring.store;
    sync(|| {
        join(&alice, &mut log, &bob, RoleChange::Member);
        let reader = Principal::User(bob.user());
        alice
            .client
            .grant(&mut log, store, reader, StoreRoleChange::Reader, None)
            .unwrap();
    });

    let before = stored(&harness, org, store).await;
    let error = sync(|| alice.client.start_epoch(&mut log, store, Some(&ring))).unwrap_err();
    assert!(error.is(ErrorCode::Rejected), "{error}");
    assert_eq!(stored(&harness, org, store).await, before);
    assert_eq!(opened(&alice, &identities, org, store).unwrap(), 0);

    // A server that announces its rule gets a rotation that follows it.
    hidden.store(false, Ordering::SeqCst);
    let started = sync(|| alice.client.start_epoch(&mut log, store, Some(&ring))).unwrap();
    let left_classic_out = |left_out: &[pasejo_client::epochs::LeftOut]| {
        matches!(
            left_out,
            [left] if left.device == classic && matches!(
                left.error,
                Error::Unavailable(Unavailable::ClassicWrapping)
            )
        )
    };
    assert!(left_classic_out(&started.left_out), "{started:?}");
    let left_out = sync(|| alice.client.wrap(&log, &started.ring, &[classic])).unwrap();
    assert!(left_classic_out(&left_out), "{left_out:?}");
    assert_eq!(opened(&alice, &identities, org, store).unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_that_never_arrives_changes_nothing() {
    let faults = Faults::default();
    let mut rotating = Rotating::start(Options {
        wrap: Some(faults.wrap()),
        ..Options::default()
    })
    .await;
    let store = rotating.ring.store;
    let before = rotating.stored().await;
    faults.add(
        "POST",
        "/epochs",
        Fault::Plain(StatusCode::SERVICE_UNAVAILABLE),
    );
    let client = &rotating.alice.client;
    let error =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring))).unwrap_err();
    assert!(error.outcome_unknown(), "{error}");
    faults.take();
    assert_eq!(rotating.stored().await, before);
    rotating.everybody_opens(0);
    rotating.rotates_again(1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_whose_answer_is_lost_still_opens_for_everybody() {
    let faults = Faults::default();
    let mut rotating = Rotating::start(Options {
        wrap: Some(faults.wrap()),
        ..Options::default()
    })
    .await;
    let store = rotating.ring.store;
    let client = &rotating.alice.client;
    faults.add("POST", "/epochs", Fault::Lost);
    let started =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring))).unwrap();
    assert_eq!(started.ring.current, 1);
    assert_eq!(
        rotating.log.state().stores[&store].current_epoch(),
        Some(1),
        "the log in hand holds the epoch"
    );
    faults.take();
    rotating.everybody_opens(1);

    // Without the log the client cannot tell, and says so.
    faults.add("POST", "/epochs", Fault::Lost);
    faults.add("GET", "/log", Fault::Plain(StatusCode::SERVICE_UNAVAILABLE));
    let error =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&started.ring))).unwrap_err();
    assert!(error.outcome_unknown(), "{error}");
    faults.take();
    rotating.everybody_opens(2);
    rotating.rotates_again(3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_wraps_for_the_recipient_that_got_into_the_log_first() {
    let mut rotating = Rotating::start(Options::default()).await;
    let store = rotating.ring.store;
    let new = age::x25519::Identity::generate();
    let mut own = rotating.log.clone();
    sync(|| {
        rotating
            .bob
            .client
            .change_keys(&mut own, &new.to_public().to_string(), None)
    })
    .unwrap();
    // Alice's log does not hold that entry yet.
    let client = &rotating.alice.client;
    let started =
        sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring))).unwrap();
    assert!(started.left_out.is_empty(), "{started:?}");
    let old = rotating.bob.identities();
    assert!(opened(&rotating.bob, &old, rotating.org, store).is_err());
    rotating.bob.identity = new;
    rotating.everybody_opens(1);
    rotating.rotates_again(2);
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_admins_rotating_at_once_the_loser_changes_nothing() {
    let mut rotating = Rotating::start(Options::default()).await;
    let store = rotating.ring.store;
    let admin = Principal::User(rotating.bob.user());
    sync(|| {
        rotating.alice.client.grant(
            &mut rotating.log,
            store,
            admin,
            StoreRoleChange::Admin,
            None,
        )
    })
    .unwrap();
    let mut log = rotating.log.clone();
    let bob = &rotating.bob;
    let ring = sync(|| bob.client.keys(&log, store, &bob.identities())).unwrap();
    let alice = &rotating.alice;
    sync(|| {
        alice
            .client
            .start_epoch(&mut rotating.log, store, Some(&rotating.ring))
    })
    .unwrap();
    let winner = rotating.stored().await;
    let error = sync(|| bob.client.start_epoch(&mut log, store, Some(&ring))).unwrap_err();
    assert!(
        matches!(error, Error::Unavailable(Unavailable::CurrentEpochKeys)),
        "{error}"
    );
    assert_eq!(rotating.stored().await, winner);
    rotating.everybody_opens(1);
    let ring = sync(|| bob.client.keys(&log, store, &bob.identities())).unwrap();
    sync(|| bob.client.start_epoch(&mut log, store, Some(&ring))).unwrap();
    rotating.everybody_opens(2);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_without_the_epoch_request_is_asked_for_nothing() {
    use std::sync::atomic::Ordering;

    let (wrap, hidden) = hiding("epoch_start");
    hidden.store(false, Ordering::SeqCst);
    let mut rotating = Rotating::start(Options {
        wrap: Some(wrap),
        ..Options::default()
    })
    .await;
    let store = rotating.ring.store;
    let before = rotating.stored().await;
    hidden.store(true, Ordering::SeqCst);
    let client = &rotating.alice.client;
    let rotated = sync(|| client.start_epoch(&mut rotating.log, store, Some(&rotating.ring)));
    assert!(matches!(rotated, Err(Error::ServerOutdated)), "{rotated:?}");
    let created = sync(|| client.new_store(&mut rotating.log, "second"));
    assert!(matches!(created, Err(Error::ServerOutdated)), "{created:?}");
    assert_eq!(rotating.stored().await, before);
    hidden.store(false, Ordering::SeqCst);
    rotating.rotates_again(1);
}
