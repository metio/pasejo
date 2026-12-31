// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Moving an organization between servers: `GET /v1/orgs/{org}/export` on
//! one server and `pasejo-server import` on another, after which clients
//! keep their keys and pins, read every store and verify the audit chain
//! under the new server's checkpoint key.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{Harness, NewStore, Options, between};
use pasejo_client::actions::Outcome;
use pasejo_client::session::Poll;
use pasejo_client::store::{Changes, Kind, Snapshot};
use pasejo_client::{Client, Clock, DeviceIdentity};
use pasejo_protocol::api::{Action, ErrorCode};
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::{PublicKey, Signer as _};
use pasejo_protocol::log::{OrgLog, Principal, RoleChange, Settings, StoreRoleChange};
use pasejo_protocol::policy::Policy;
use pasejo_protocol::store::ObjectPlain;
use pasejo_protocol::{Hash, Id};
use pasejo_server::import::{Imported, import, plan_lines};
use pasejo_server::plans::set_plan;
use pasejo_server_core::export::{self, OrgArchive};
use pasejo_server_core::plans::{Limited, PlanRecord, excess};
use pasejo_server_core::storage::Directory as _;
use pasejo_server_core::storage::plans::PlanStorage as _;
use reqwest::StatusCode;
use serde_json::Value;

const LIMIT: u64 = 1 << 30;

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

fn client(harness: &Harness, device: &DeviceIdentity) -> Client {
    Client::new(
        &harness.url,
        DeviceIdentity {
            id: device.id,
            signer: Arc::clone(&device.signer),
            kind: device.kind,
            recipient: device.recipient.clone(),
            label: device.label.clone(),
            protection: device.protection,
            attestation: device.attestation.clone(),
        },
        clock(harness),
        Duration::from_secs(20),
    )
}

/// Signs `device`'s key in at `harness` as `subject`.
async fn sign_in(harness: &Harness, client: &mut Client, subject: &str) {
    let authorization = sync(|| client.start_login()).unwrap();
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &common::capitalize(subject),
    );
    let page = harness
        .follow_to_callback(&authorization.verification_uri_complete)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
    match sync(|| client.poll_login(&authorization)).unwrap() {
        Poll::Done(session) => assert!(session.user.is_some()),
        other => panic!("{other:?}"),
    }
}

async fn signed_in(harness: &Harness, subject: &str) -> Device {
    let identity = age::x25519::Identity::generate();
    let device = DeviceIdentity {
        id: Id::random(),
        signer: Arc::new(pasejo_protocol::composite::CompositeKey::generate()),
        kind: DeviceKind::Age,
        recipient: identity.to_public().to_string(),
        label: "laptop".into(),
        protection: None,
        attestation: None,
    };
    let mut client = client(harness, &device);
    sign_in(harness, &mut client, subject).await;
    Device { client, identity }
}

/// The same device, signed in at another server.
async fn moved(harness: &Harness, device: &Device, subject: &str) -> Device {
    let mut client = client(harness, &device.client.device);
    sign_in(harness, &mut client, subject).await;
    Device {
        client,
        identity: device.identity.clone(),
    }
}

fn join(admin: &Device, log: &mut OrgLog, member: &Device) {
    let org = log.state().org;
    member.client.enroll(org).unwrap();
    let enrollment = admin
        .client
        .enrollments(org)
        .unwrap()
        .into_iter()
        .find(|enrollment| enrollment.device.id == member.client.device.id)
        .unwrap();
    admin
        .client
        .append_fresh(
            log,
            pasejo_protocol::log::Body::MemberRole {
                user: member.user(),
                role: RoleChange::Member,
            },
        )
        .unwrap();
    admin
        .client
        .append_fresh(
            log,
            pasejo_protocol::log::Body::DeviceAdd {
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

fn grant(admin: &Device, log: &mut OrgLog, store: Id, user: Id, role: StoreRoleChange) {
    admin
        .client
        .grant(log, store, Principal::User(user), role, None)
        .unwrap();
    admin
        .client
        .run_actions(
            log,
            &admin.identities(),
            &common::unpinned_server_key(),
            &Policy::default(),
            &common::FACTS,
        )
        .unwrap();
}

/// What the source server holds before the move.
struct Source {
    harness: Harness,
    alice: Device,
    bob: Device,
    org: Id,
    genesis: Hash,
    shared: Id,
    rotated: Id,
    /// Bob's pin of the shared store.
    bob_pin: pasejo_protocol::store::Pin,
    /// Alice's last verified audit event.
    trusted: (u64, Hash),
}

/// An organization with a store Bob reads and one whose epoch rotated after
/// Bob lost access, audit checkpoints co-signed by Alice, and Bob's pins.
async fn source() -> Source {
    let harness = Harness::start_with(Options {
        extra: "[audit]\ncheckpoint_every = 3\n".into(),
        ..Options::default()
    })
    .await;
    let alice = signed_in(&harness, "alice").await;
    let bob = signed_in(&harness, "bob").await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", Settings::default())).unwrap();
    let genesis = log.genesis_hash();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "shared")).unwrap();
    let shared = ring.store;
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("db".into(), Some("one\nurl: https://db.example.com".into()));
    changes.secrets.insert("api".into(), Some("token".into()));
    let snapshot = sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("db".into(), Some("two\nurl: https://db.example.com".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();

    sync(|| join(&alice, &mut log, &bob));
    sync(|| {
        grant(
            &alice,
            &mut log,
            shared,
            bob.user(),
            StoreRoleChange::Reader,
        )
    });

    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "rotated")).unwrap();
    let rotated = ring.store;
    let mut changes = Changes::default();
    changes.secrets.insert("old".into(), Some("1".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    sync(|| {
        grant(
            &alice,
            &mut log,
            rotated,
            bob.user(),
            StoreRoleChange::Reader,
        )
    });
    harness.advance(1_000);
    sync(|| {
        alice.client.grant(
            &mut log,
            rotated,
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

    let bob_log = sync(|| bob.client.fetch_log(org, None, Some(genesis))).unwrap();
    let bob_ring = sync(|| bob.client.keys(&bob_log, shared, &bob.identities())).unwrap();
    let bob_view = sync(|| bob.client.index(&bob_log, &bob_ring, None)).unwrap();
    let key = harness.state.keys.checkpoint.public_key();
    while sync(|| alice.client.cosign_checkpoints(&log, &key)).unwrap() > 0 {}
    let verified = sync(|| alice.client.verify_audit(org, &key, Some(&log), None, None)).unwrap();
    assert!(verified.cosignatures > 0, "{verified:?}");
    Source {
        harness,
        alice,
        bob,
        org,
        genesis,
        shared,
        rotated,
        bob_pin: bob_view.pin().unwrap(),
        trusted: verified.last.unwrap(),
    }
}

async fn target(source: &Harness) -> Harness {
    target_with(source, "").await
}

/// A target server with `extra` in its configuration.
async fn target_with(source: &Harness, extra: &str) -> Harness {
    Harness::start_with(Options {
        master_key: Some([7; 32]),
        idp: Some(Arc::clone(&source.idp)),
        extra: extra.into(),
        ..Options::default()
    })
    .await
}

fn key_of(harness: &Harness) -> PublicKey {
    harness.state.keys.checkpoint.public_key()
}

fn values(
    device: &Device,
    log: &OrgLog,
    store: Id,
    pin: Option<pasejo_protocol::store::Pin>,
) -> (Snapshot, Vec<ObjectPlain>) {
    let ring = device
        .client
        .keys(log, store, &device.identities())
        .unwrap();
    let view = device.client.index(log, &ring, pin).unwrap();
    let names: Vec<(Kind, String)> = view
        .plain
        .secrets
        .keys()
        .map(|name| (Kind::Secret, name.clone()))
        .collect();
    let values = device.client.objects(log, &ring, &view, &names).unwrap();
    let values = names.iter().map(|name| values[name].clone()).collect();
    (view, values)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_moves_and_clients_keep_their_pins() {
    let source = source().await;
    let org = source.org;
    let source_key = key_of(&source.harness);

    // Only admins export, and a refusal is audited.
    let error = sync(|| source.bob.client.export_org(org, LIMIT)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Forbidden), "{error}");
    let bytes = sync(|| source.alice.client.export_org(org, LIMIT)).unwrap();
    let alice_log = sync(|| {
        source
            .alice
            .client
            .fetch_log(org, None, Some(source.genesis))
    })
    .unwrap();
    let events = sync(|| source.alice.client.audit_events(org, 0)).unwrap();
    assert!(events.iter().any(|event| event.action == "org.export"
        && event.outcome == "denied"
        && event.actor_user == Some(source.bob.user())));
    assert!(events.iter().any(|event| event.action == "org.export"
        && event.outcome == "ok"
        && event.actor_user == Some(source.alice.user())));

    // The archive carries no sessions or enrollments, and nothing of the
    // accounts but their identities.
    let text = String::from_utf8(bytes.clone()).unwrap();
    for absent in [
        "token_hash",
        "sessions",
        "enrollments",
        "passkeys",
        "recovery_codes",
    ] {
        assert!(!text.contains(absent), "{absent}");
    }

    let target = target(&source.harness).await;
    let target_key = key_of(&target);
    assert_ne!(source_key, target_key);

    // The import refuses another server's key and a changed archive.
    let error = import(&target.state, &bytes, &target_key, None)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains("another server key"),
        "{error:#}"
    );
    let mut changed = bytes.clone();
    let position = text.find("\"Acme\"").unwrap();
    changed[position + 1] = b'X';
    let error = import(&target.state, &changed, &source_key, None)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("signature"), "{error:#}");

    let imported = import(&target.state, &bytes, &source_key, None)
        .await
        .unwrap();
    assert_eq!(imported.org, org);
    assert_eq!(imported.genesis, source.genesis);
    assert_eq!(imported.stores, 2);
    assert_eq!(imported.checkpoint_key, target_key);
    let error = import(&target.state, &bytes, &source_key, None)
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("exists"), "{error:#}");

    // Bob's device signs in at the new server and reads with its old pins.
    let bob = moved(&target, &source.bob, "bob").await;
    assert_eq!(bob.user(), source.bob.user());
    let bob_log = sync(|| bob.client.fetch_log(org, None, Some(source.genesis))).unwrap();
    assert_eq!(bob_log.head(), alice_log.head());
    let (_, moved_values) = sync(|| values(&bob, &bob_log, source.shared, Some(source.bob_pin)));
    let (_, old_values) =
        sync(|| values(&source.bob, &bob_log, source.shared, Some(source.bob_pin)));
    assert_eq!(moved_values, old_values);
    assert!(moved_values.contains(&secret("two\nurl: https://db.example.com")));
    // Bob lost the rotated store before the move, and still has no keys.
    assert!(sync(|| bob.client.keys(&bob_log, source.rotated, &bob.identities())).is_err());

    // Alice reads every store, verifies the chain from her trusted point
    // and from its start under the new key, and the move is in it.
    let alice = moved(&target, &source.alice, "alice").await;
    let log = sync(|| alice.client.fetch_log(org, None, Some(source.genesis))).unwrap();
    for store in [source.shared, source.rotated] {
        let (_, after) = sync(|| values(&alice, &log, store, None));
        let (_, before) = sync(|| values(&source.alice, &log, store, None));
        assert_eq!(after, before);
    }
    let rotation = sync(|| alice.client.rotation(&log, source.rotated, bob.user())).unwrap();
    let before = sync(|| {
        source
            .alice
            .client
            .rotation(&log, source.rotated, bob.user())
    })
    .unwrap();
    assert_eq!(rotation, before);
    let continued = sync(|| {
        alice.client.verify_audit(
            org,
            &key_of(&target),
            Some(&log),
            Some(source.trusted),
            None,
        )
    })
    .unwrap();
    assert!(continued.events > 0, "{continued:?}");
    let full = sync(|| {
        alice
            .client
            .verify_audit(org, &key_of(&target), Some(&log), None, None)
    })
    .unwrap();
    assert!(full.cosignatures > 0 && full.checkpoints > 0, "{full:?}");
    assert!(
        sync(|| alice
            .client
            .verify_audit(org, &key_of(&source.harness), Some(&log), None, None,))
        .is_err()
    );
    let events = sync(|| alice.client.audit_events(org, 0)).unwrap();
    let import = events
        .iter()
        .find(|event| event.action == "org.import")
        .unwrap();
    // The signed archive is the file's last field.
    let start = text.find("\"archive\":").unwrap() + "\"archive\":".len();
    let digest = Hash::of(&text.as_bytes()[start..text.len() - 1]);
    assert_eq!(
        import.detail.as_deref(),
        Some(
            format!(
                "source key {}, archive {}",
                b64(source_key.bytes()),
                b64(&digest.0)
            )
            .as_str()
        ),
    );
    let checkpoints = sync(|| alice.client.checkpoints(org, 0)).unwrap();
    assert_eq!(checkpoints.last().unwrap().seq, import.seq);

    // The organization lives on at the new server.
    let ring = sync(|| alice.client.keys(&log, source.shared, &alice.identities())).unwrap();
    let view = sync(|| alice.client.index(&log, &ring, None)).unwrap();
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("new".into(), Some("after the move".into()));
    let view = sync(|| alice.client.commit(&log, &ring, &view, &changes)).unwrap();
    let (latest, _) = sync(|| values(&bob, &bob_log, source.shared, Some(source.bob_pin)));
    assert_eq!(latest.version, view.version);
}

/// Exports the source's organization and parses its archive.
async fn archive(source: &Source) -> OrgArchive {
    let bytes = sync(|| source.alice.client.export_org(source.org, LIMIT)).unwrap();
    let signed: Value = serde_json::from_slice(&bytes).unwrap();
    serde_json::from_value(signed["archive"].clone()).unwrap()
}

/// Signs `archive` with the source's key, as if the source had exported it.
fn resealed(source: &Source, archive: &OrgArchive) -> Vec<u8> {
    export::seal(archive, &source.harness.state.keys.checkpoint).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_archives_with_inconsistent_content_are_refused() {
    let source = source().await;
    let source_key = key_of(&source.harness);
    let archive = archive(&source).await;
    let target = target(&source.harness).await;

    let refused = |archive: OrgArchive, expected: &'static str| {
        let bytes = resealed(&source, &archive);
        let state = target.state.clone();
        let source_key = source_key.clone();
        async move {
            let error = import(&state, &bytes, &source_key, None).await.unwrap_err();
            assert!(
                format!("{error:#}").contains(expected),
                "{expected}: {error:#}"
            );
        }
    };

    let mut missing = archive.clone();
    missing.stores.retain(|store| store.id != source.rotated);
    refused(missing, "stores differ").await;

    let mut truncated = archive.clone();
    truncated.log.truncate(1);
    refused(truncated, "store").await;

    let mut altered = archive.clone();
    altered.log.swap(1, 2);
    refused(altered, "does not replay").await;

    let mut withheld = archive.clone();
    let shared = withheld
        .stores
        .iter_mut()
        .find(|store| store.id == source.shared)
        .unwrap();
    shared.objects.clear();
    refused(withheld, "is missing").await;

    let mut rolled_back = archive.clone();
    let shared = rolled_back
        .stores
        .iter_mut()
        .find(|store| store.id == source.shared)
        .unwrap();
    shared.index_versions.pop();
    refused(rolled_back, "head does not match").await;

    let mut gap = archive.clone();
    gap.audit.remove(gap.audit.len() / 2);
    refused(gap, "audit chain").await;

    let mut rewritten = archive.clone();
    let last = rewritten.audit.len() - 1;
    rewritten.audit[last].detail = Some("rewritten".into());
    refused(rewritten, "audit chain").await;

    let mut forged = archive.clone();
    forged.checkpoints[0].checkpoint.cosignatures[0].signature =
        pasejo_protocol::Bytes(vec![7; 64]);
    refused(forged, "co-signature").await;

    let mut duplicated = archive.clone();
    let user = duplicated.users[0].clone();
    duplicated.users.push(user);
    refused(duplicated, "appears twice").await;

    // Nothing of the refused archives was written.
    assert!(
        import(
            &target.state,
            &resealed(&source, &archive),
            &source_key,
            None
        )
        .await
        .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_identity_taken_by_another_user_refuses_the_import() {
    let source = source().await;
    let source_key = key_of(&source.harness);
    let bytes = sync(|| source.alice.client.export_org(source.org, LIMIT)).unwrap();
    let target = target_with(&source.harness, PLANS).await;
    // Bob signs in at the new server before the move and gets a user of
    // his own there, which the imported log does not name.
    let early = signed_in(&target, "bob").await;
    assert_ne!(early.user(), source.bob.user());
    let error = import(&target.state, &bytes, &source_key, None)
        .await
        .unwrap_err();
    assert!(
        format!("{error:#}").contains(&format!("user {}", source.bob.user())),
        "{error:#}"
    );
    let orgs = sync(|| early.client.me()).unwrap().orgs;
    assert!(orgs.is_empty());
    assert_eq!(target.state.db.plan(source.org).await.unwrap(), None);
}

/// Plans the source's organization of two people and two stores exactly
/// fills (`team`), exceeds (`tiny`) and is free under (`big`).
const PLANS: &str = "[plans]
default = \"team\"
[plans.catalog.team]
seats = 2
stores = 2
[plans.catalog.big]
[plans.catalog.tiny]
seats = 1
stores = 1
storage_bytes = 1
";

/// Exports the source's organization and imports it into `target`.
async fn imported(
    source: &Source,
    target: &Harness,
    plan: Option<&str>,
) -> anyhow::Result<Imported> {
    let bytes = sync(|| source.alice.client.export_org(source.org, LIMIT)).unwrap();
    import(&target.state, &bytes, &key_of(&source.harness), plan).await
}

async fn stored_plan(target: &Harness, org: Id) -> Option<PlanRecord> {
    target.state.db.plan(org).await.unwrap()
}

/// Alice's device at `target`, and the organization's log there.
async fn alice_at(source: &Source, target: &Harness) -> (Device, OrgLog) {
    let alice = moved(target, &source.alice, "alice").await;
    let log = sync(|| {
        alice
            .client
            .fetch_log(source.org, None, Some(source.genesis))
    })
    .unwrap();
    (alice, log)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_imported_organization_gets_the_default_plan() {
    let source = source().await;
    let target = target_with(&source.harness, PLANS).await;
    let imported = imported(&source, &target, None).await.unwrap();
    assert_eq!(plan_lines(source.org, &imported.plan), ["plan: team"]);
    let record = stored_plan(&target, source.org).await.unwrap();
    assert_eq!(record, PlanRecord::active("team", record.updated));

    let (alice, mut log) = alice_at(&source, &target).await;
    let events = sync(|| alice.client.audit_events(source.org, 0)).unwrap();
    let import = events
        .iter()
        .find(|event| event.action == "org.import")
        .unwrap();
    let detail = import.detail.as_deref().unwrap();
    assert!(detail.ends_with(", plan team"), "{detail}");
    assert!(!events.iter().any(|event| event.action == "plan.set"));
    let error = sync(|| alice.client.new_store(&mut log, "third")).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::PlanLimit), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_named_plan_wins_over_the_default_and_must_be_in_the_catalog() {
    let source = source().await;
    let target = target_with(&source.harness, PLANS).await;
    let error = imported(&source, &target, Some("gold")).await.unwrap_err();
    assert!(
        format!("{error:#}").contains("plans.catalog names no plan gold"),
        "{error:#}"
    );
    assert!(!target.state.db.org_exists(source.org).await.unwrap());
    assert_eq!(stored_plan(&target, source.org).await, None);

    imported(&source, &target, Some("big")).await.unwrap();
    let record = stored_plan(&target, source.org).await.unwrap();
    assert_eq!(record.plan, "big");
    let (alice, mut log) = alice_at(&source, &target).await;
    let events = sync(|| alice.client.audit_events(source.org, 0)).unwrap();
    let import = events
        .iter()
        .find(|event| event.action == "org.import")
        .unwrap();
    let detail = import.detail.as_deref().unwrap();
    assert!(detail.ends_with(", plan big"), "{detail}");
    sync(|| alice.client.new_store(&mut log, "third")).unwrap();

    // A repeated import is refused and leaves the record alone.
    let error = imported(&source, &target, Some("tiny")).await.unwrap_err();
    assert!(format!("{error:#}").contains("exists"), "{error:#}");
    assert_eq!(stored_plan(&target, source.org).await, Some(record));
}

#[tokio::test(flavor = "multi_thread")]
async fn without_plans_an_imported_organization_is_unlimited() {
    let source = source().await;
    let target = target(&source.harness).await;
    let imported = imported(&source, &target, None).await.unwrap();
    assert_eq!(stored_plan(&target, source.org).await, None);
    assert_eq!(imported.plan.plan, None);
    assert_eq!(
        plan_lines(source.org, &imported.plan),
        ["plan: none; the organization is unlimited"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organization_above_its_plan_is_imported_and_held_to_it() {
    let source = source().await;
    let target = target_with(&source.harness, PLANS).await;
    let imported = imported(&source, &target, Some("tiny")).await.unwrap();
    let above: Vec<Limited> = excess(&imported.plan)
        .iter()
        .map(|excess| excess.limited)
        .collect();
    assert_eq!(
        above,
        [Limited::Seats, Limited::Stores, Limited::StorageBytes]
    );

    let (alice, log) = alice_at(&source, &target).await;
    let ring = sync(|| alice.client.keys(&log, source.shared, &alice.identities())).unwrap();
    let view = sync(|| alice.client.index(&log, &ring, None)).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert("api".into(), Some("changed".into()));
    let error = sync(|| alice.client.commit(&log, &ring, &view, &changes)).unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::PlanLimit), "{error}");
    let (_, held) = sync(|| values(&alice, &log, source.shared, None));
    assert!(held.contains(&secret("token")));

    set_plan(&target.state, source.org, Some("big"), None)
        .await
        .unwrap();
    sync(|| alice.client.commit(&log, &ring, &view, &changes)).unwrap();
    let (_, held) = sync(|| values(&alice, &log, source.shared, None));
    assert!(held.contains(&secret("changed")));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_import_counts_usage_as_the_server_does() {
    let source = source().await;
    let mut archive = archive(&source).await;
    let bob = source.bob.user();
    archive
        .users
        .iter_mut()
        .find(|user| user.id == bob)
        .unwrap()
        .machine = true;
    let target = target_with(&source.harness, PLANS).await;
    let imported = import(
        &target.state,
        &resealed(&source, &archive),
        &key_of(&source.harness),
        Some("tiny"),
    )
    .await
    .unwrap();
    assert_eq!(imported.plan.usage.seats, 1);
    assert!(imported.plan.usage.storage_bytes > 0);
    let (alice, _) = alice_at(&source, &target).await;
    let served = sync(|| alice.client.plan(source.org)).unwrap();
    assert_eq!(served, Some(imported.plan));
}
