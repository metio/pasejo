// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Remote stores: epochs, wrappings, the index, objects, commits and
//! rotation lists.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use common::stores::{Target, Write, commit, draft, wrappings};
use common::{Harness, Member};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Committed, EpochStart, IndexResponse, Keys, LookupResponse, ObjectRef, ObjectsRequest,
    ObjectsResponse, Rotation, Stores, WrappingsUpload,
};
use pasejo_protocol::crypto::{EpochKeys, check_commitments, open_chain};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Bytes, Hash, b64};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::log::{Body, Principal, RoleChange, Settings, StoreRole, StoreRoleChange};
use pasejo_protocol::store::{IndexPlain, ObjectPlain, open_index, open_object};
use pasejo_protocol::wrapping::{hpke_keypair, unwrap_age, unwrap_hpke};
use pasejo_server_core::storage::{AuditStorage, LogStorage, NewEpoch, OrgStorage};
use reqwest::{Method, StatusCode};
use serde_json::Value;

struct Setup {
    harness: Harness,
    alice: Member,
    org: Id,
    store: Id,
    keys: EpochKeys,
}

/// Alice founds an organization and creates a store in epoch 0.
async fn setup() -> Setup {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let store = alice.create_store(org).await;
    let keys = EpochKeys::generate();
    assert_eq!(
        alice
            .start_epoch(org, store, 0, &keys, None, &[Target::Age(&alice)])
            .await
            .status,
        StatusCode::OK
    );
    Setup {
        harness,
        alice,
        org,
        store,
        keys,
    }
}

fn path(org: Id, store: Id, rest: &str) -> String {
    format!("/v1/orgs/{org}/stores/{store}/{rest}")
}

async fn grant(admin: &Member, org: Id, store: Id, user: Id, role: StoreRoleChange) {
    admin
        .append(
            org,
            Body::StoreGrant {
                store,
                principal: Principal::User(user),
                role,
                expires: None,
            },
        )
        .await
        .ok::<Value>();
}

async fn wrap_for(
    admin: &Member,
    org: Id,
    store: Id,
    epoch: u64,
    keys: &EpochKeys,
    targets: &[Target<'_>],
) {
    let reply = admin.wrap(org, store, epoch, keys, targets).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
}

#[tokio::test]
async fn a_written_secret_reaches_another_reader() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let id = Id::random();
    let draft = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "db/prod",
            id,
            version: 1,
            value: "hunter2",
        }],
        &[],
    )
    .await;
    let committed: Committed = commit(&alice, org, store, &draft.sign(&alice)).await.ok();
    assert_eq!(committed.version, 1);

    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    grant(&alice, org, store, bob.user(), StoreRoleChange::Reader).await;
    wrap_for(&alice, org, store, 0, &keys, &[Target::Age(&bob)]).await;

    // Bob unwraps his keys and checks them against the log's commitments.
    let fetched: Keys = bob.client.get(&path(org, store, "keys")).await.ok();
    assert_eq!(fetched.wrappings.len(), 1);
    let unwrapped = unwrap_age(
        store,
        0,
        &fetched.wrappings[0].ciphertext.0,
        &bob.identities(),
    )
    .unwrap();
    let log = bob.log(org).await;
    let record = log.epoch(store, 0).unwrap();
    check_commitments(
        store,
        0,
        &unwrapped,
        &record.names_commit,
        &record.data_commit,
    )
    .unwrap();

    let index: IndexResponse = bob.client.get(&path(org, store, "index")).await.ok();
    let envelope = index.index.unwrap();
    let payload = log.check_index(&envelope).unwrap();
    let plain = open_index(
        store,
        0,
        payload.version,
        &unwrapped.names,
        &payload.index.0,
    )
    .unwrap();
    let entry = &plain.secrets["db/prod"];
    let objects: ObjectsResponse = bob
        .client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: vec![ObjectRef {
                    id: entry.id,
                    version: entry.version,
                }],
                tenant: None,
            },
        )
        .await
        .ok();
    assert_eq!(Hash::of(&objects.objects[0].ciphertext.0), entry.hash);
    let opened = open_object(
        store,
        0,
        entry.id,
        entry.version,
        unwrapped.data().unwrap(),
        &objects.objects[0].ciphertext.0,
    )
    .unwrap();
    assert!(matches!(&opened, ObjectPlain::Secret { secret } if secret == "hunter2"));

    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap();
    let read = events
        .iter()
        .find(|event| event.action == "object.read")
        .unwrap();
    assert_eq!(
        (read.actor_user, read.store, read.object, read.version),
        (Some(bob.user()), Some(store), Some(id), Some(1))
    );
    assert!(events.iter().any(|event| event.action == "object.write"
        && event.object == Some(id)
        && event.actor_user == Some(alice.user())));
    assert!(
        events
            .iter()
            .any(|event| event.action == "keys.read" && event.actor_user == Some(bob.user()))
    );
    assert!(
        events
            .iter()
            .any(|event| event.action == "index.read" && event.actor_user == Some(bob.user()))
    );
}

#[tokio::test]
async fn the_index_answers_not_modified_for_the_current_version() {
    let Setup {
        alice,
        org,
        store,
        keys,
        harness: _harness,
        ..
    } = setup().await;
    let empty: IndexResponse = alice.client.get(&path(org, store, "index")).await.ok();
    assert!(empty.index.is_none());
    let d = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .ok::<Committed>();
    let reply = alice.client.get(&path(org, store, "index")).await;
    assert_eq!(reply.header("etag").as_deref(), Some("\"1\""));
    let proof = pasejo_protocol::request::prove(
        "GET",
        &path(org, store, "index"),
        alice.client.clock.now(),
        b"",
        &alice.client.token,
        &alice.client.key,
    )
    .unwrap();
    let cached = alice
        .client
        .send_with(
            Method::GET,
            &path(org, store, "index"),
            vec![],
            &[
                ("authorization", proof.authorization),
                (pasejo_protocol::request::TIMESTAMP_HEADER, proof.timestamp),
                (pasejo_protocol::request::NONCE_HEADER, proof.nonce),
                (pasejo_protocol::request::PROOF_HEADER, proof.proof),
                ("if-none-match", "\"1\"".into()),
            ],
        )
        .await;
    assert_eq!(cached.status, StatusCode::NOT_MODIFIED);
}

#[tokio::test]
async fn commits_are_checked_against_the_store_and_the_log() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let id = Id::random();
    let first = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id,
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    let first_commit = first.sign(&alice);
    commit(&alice, org, store, &first_commit)
        .await
        .ok::<Committed>();
    let head = Some(first_commit.index.hash());
    let mut merging = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        2,
        head,
        &first.plain,
        &[],
        &[],
    )
    .await;
    merging.payload.merges = vec![Hash([1; 32])];
    commit(&alice, org, store, &merging.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let next = |version, prev, writes: &'static [(&'static str, u64)]| {
        let alice = &alice;
        let keys = &keys;
        let base = first.plain.clone();
        async move {
            let writes: Vec<Write> = writes
                .iter()
                .map(|(name, v)| Write {
                    name,
                    id,
                    version: *v,
                    value: "x",
                })
                .collect();
            draft(
                alice,
                org,
                store,
                0,
                keys,
                version,
                prev,
                &base,
                &writes,
                &[],
            )
            .await
        }
    };

    // A stale version and a wrong predecessor conflict.
    let stale = commit(
        &alice,
        org,
        store,
        &next(1, None, &[("a", 2)]).await.sign(&alice),
    )
    .await;
    stale.expect(StatusCode::CONFLICT, "conflict");
    assert_eq!(stale.json::<Value>()["current_version"], 1);
    commit(
        &alice,
        org,
        store,
        &next(2, Some(Hash([0; 32])), &[("a", 2)]).await.sign(&alice),
    )
    .await
    .expect(StatusCode::CONFLICT, "conflict");
    commit(
        &alice,
        org,
        store,
        &next(3, head, &[("a", 2)]).await.sign(&alice),
    )
    .await
    .expect(StatusCode::CONFLICT, "conflict");

    // Object versions must grow.
    commit(
        &alice,
        org,
        store,
        &next(2, head, &[("a", 1)]).await.sign(&alice),
    )
    .await
    .expect(StatusCode::BAD_REQUEST, "bad_request");

    // Changed identifiers must match the uploaded objects.
    let mut d = next(2, head, &[("a", 2)]).await;
    d.objects.clear();
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.changed.push(Id::random());
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.changed.push(id);
    d.objects.push(d.objects[0].clone());
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.deleted.push(id);
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");

    // Objects carry the index's epoch and a sane size.
    let mut d = next(2, head, &[("a", 2)]).await;
    d.objects[0].epoch = 1;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.objects[0].ciphertext = Bytes(Vec::new());
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");

    // The lookup object must match its hash, and be present when named.
    let mut d = next(2, head, &[("a", 2)]).await;
    d.lookup = Some(b"other".to_vec());
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.lookup = None;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");

    // The index must use the current epoch and name this store.
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.epoch = 1;
    for object in &mut d.objects {
        object.epoch = 1;
    }
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.store = Id::random();
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");

    // A backdated index is refused.
    let mut d = next(2, head, &[("a", 2)]).await;
    d.payload.time -= 301_000;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");

    // Nothing of the refused commits was stored.
    let lookup: LookupResponse = alice.client.get(&path(org, store, "lookup")).await.ok();
    assert_eq!(lookup.version, 1);
    commit(
        &alice,
        org,
        store,
        &next(2, head, &[("a", 2)]).await.sign(&alice),
    )
    .await
    .ok::<Committed>();

    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .filter(|event| event.action == "commit" && event.outcome == "denied")
            .count()
            >= 10
    );
}

#[tokio::test]
async fn only_writers_commit_and_only_as_their_own_device() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    grant(&alice, org, store, bob.user(), StoreRoleChange::Reader).await;
    let d = draft(
        &bob,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    commit(&bob, org, store, &d.sign(&bob))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    // Alice's signature uploaded by bob, and bob's signature uploaded by alice.
    commit(&bob, org, store, &d.sign(&alice))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    grant(&alice, org, store, bob.user(), StoreRoleChange::Writer).await;
    commit(&alice, org, store, &d.sign(&bob))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let d = draft(
        &bob,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    commit(&bob, org, store, &d.sign(&bob))
        .await
        .ok::<Committed>();
}

#[tokio::test]
async fn concurrent_commits_to_one_version_conflict() {
    let Setup {
        alice,
        org,
        store,
        keys,
        harness: _harness,
        ..
    } = setup().await;
    let a = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    let b = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "b",
            id: Id::random(),
            version: 1,
            value: "2",
        }],
        &[],
    )
    .await;
    let (a, b) = (a.sign(&alice), b.sign(&alice));
    let (first, second) = tokio::join!(
        commit(&alice, org, store, &a),
        commit(&alice, org, store, &b)
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(
        statuses,
        [StatusCode::OK, StatusCode::CONFLICT],
        "{} / {}",
        first.text(),
        second.text()
    );
}

#[tokio::test]
async fn ten_versions_of_each_object_are_kept() {
    let Setup {
        alice,
        org,
        store,
        keys,
        harness: _harness,
        ..
    } = setup().await;
    let id = Id::random();
    let mut base = IndexPlain::default();
    let mut prev = None;
    for version in 1..=12 {
        let d = draft(
            &alice,
            org,
            store,
            0,
            &keys,
            version,
            prev,
            &base,
            &[Write {
                name: "a",
                id,
                version,
                value: "v",
            }],
            &[],
        )
        .await;
        let signed = d.sign(&alice);
        commit(&alice, org, store, &signed).await.ok::<Committed>();
        prev = Some(signed.index.hash());
        base = d.plain;
    }
    let fetch = |version| {
        let alice = &alice;
        async move {
            alice
                .client
                .post(
                    &path(org, store, "objects"),
                    &ObjectsRequest {
                        objects: vec![ObjectRef { id, version }],
                        tenant: None,
                    },
                )
                .await
        }
    };
    fetch(2).await.expect(StatusCode::NOT_FOUND, "not_found");
    fetch(3).await.ok::<ObjectsResponse>();
    fetch(12).await.ok::<ObjectsResponse>();
    fetch(13).await.expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn deletions_are_committed_and_audited() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let id = Id::random();
    let first = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id,
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    let signed = first.sign(&alice);
    commit(&alice, org, store, &signed).await.ok::<Committed>();
    let second = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        2,
        Some(signed.index.hash()),
        &first.plain,
        &[],
        &["a"],
    )
    .await;
    assert_eq!(second.payload.deleted, vec![id]);
    commit(&alice, org, store, &second.sign(&alice))
        .await
        .ok::<Committed>();
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|event| event.action == "object.delete" && event.object == Some(id))
    );
}

#[tokio::test]
async fn names_only_devices_read_the_index_but_never_secrets() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let d = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .ok::<Committed>();
    // Alice's browser: same user, an HPKE device.
    let browser_client = harness.sign_in("alice").await;
    let (private, public) = hpke_keypair();
    let browser = Member {
        record: DeviceRecord {
            id: Id::random(),
            user: alice.user(),
            kind: DeviceKind::Hpke,
            recipient: b64(&public),
            signing_key: browser_client.key.public_key(),
            label: "browser".into(),
            protection: None,
            attestation: None,
        },
        client: browser_client,
        identity: age::x25519::Identity::generate(),
    };
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: browser.record.clone(),
            },
        )
        .await
        .ok::<Value>();
    // A full wrapping to a browser is refused; a names-only one is accepted.
    let mut full = wrappings(store, 0, &keys, &[Target::Hpke(browser.record.id, &public)]);
    full[0].full = true;
    alice
        .client
        .post(
            &path(org, store, "wrappings"),
            &WrappingsUpload {
                epoch: 0,
                wrappings: full,
            },
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    wrap_for(
        &alice,
        org,
        store,
        0,
        &keys,
        &[Target::Hpke(browser.record.id, &public)],
    )
    .await;

    let fetched: Keys = browser.client.get(&path(org, store, "keys")).await.ok();
    assert!(!fetched.wrappings[0].full);
    let names = unwrap_hpke(
        store,
        0,
        browser.record.id,
        &private,
        &fetched.wrappings[0].ciphertext.0,
    )
    .unwrap();
    assert!(names.data.is_none());
    let index: IndexResponse = browser.client.get(&path(org, store, "index")).await.ok();
    let payload: pasejo_protocol::store::IndexPayload = index.index.unwrap().open().unwrap();
    let plain = open_index(store, 0, 1, &names.names, &payload.index.0).unwrap();
    assert!(plain.secrets.contains_key("a"));
    browser
        .client
        .get(&path(org, store, "lookup"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    browser
        .client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: vec![ObjectRef {
                    id: plain.secrets["a"].id,
                    version: 1,
                }],
                tenant: None,
            },
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn devices_without_a_grant_read_nothing() {
    let Setup {
        harness,
        alice,
        org,
        store,
        ..
    } = setup().await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    for rest in ["keys", "index", "lookup"] {
        bob.client
            .get(&path(org, store, rest))
            .await
            .expect(StatusCode::FORBIDDEN, "forbidden");
    }
    bob.client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: vec![],
                tenant: None,
            },
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let listed: Stores = bob.client.get(&format!("/v1/orgs/{org}/stores")).await.ok();
    assert!(listed.stores.is_empty());
    let listed: Stores = alice
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .ok();
    assert_eq!(listed.stores.len(), 1);
    assert_eq!(listed.stores[0].role, Some(StoreRole::Admin));
    assert_eq!(listed.stores[0].epoch, Some(0));
    // Unknown stores.
    alice
        .client
        .get(&path(org, Id::random(), "keys"))
        .await
        .expect(StatusCode::NOT_FOUND, "unknown_store");
}

#[tokio::test]
async fn auditors_see_every_store_without_its_keys() {
    let Setup {
        harness,
        alice,
        org,
        store,
        ..
    } = setup().await;
    let carol = harness.member("carol").await;
    harness.join(&alice, &carol, org, RoleChange::Auditor).await;
    let listed: Stores = carol
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .ok();
    assert_eq!(listed.stores.len(), 1);
    assert_eq!(listed.stores[0].role, None);
    // Auditors hold the names key, to resolve names in the audit log, and
    // nothing more.
    let log = alice.log(org).await;
    assert!(
        log.state()
            .entitled(store, harness.now())
            .names_only
            .contains(&carol.record.id)
    );
    carol
        .client
        .get(&path(org, store, "keys"))
        .await
        .ok::<Keys>();
    carol
        .client
        .get(&path(org, store, "index"))
        .await
        .ok::<IndexResponse>();
    carol
        .client
        .get(&path(org, store, "lookup"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn deleted_stores_are_gone() {
    let Setup {
        alice,
        org,
        store,
        harness: _harness,
        ..
    } = setup().await;
    alice
        .append(org, Body::StoreDelete { store })
        .await
        .ok::<Value>();
    alice
        .client
        .get(&path(org, store, "keys"))
        .await
        .expect(StatusCode::NOT_FOUND, "unknown_store");
    let listed: Stores = alice
        .client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .ok();
    assert!(listed.stores.is_empty());
}

#[tokio::test]
async fn an_epoch_start_is_stored_whole_or_refused() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let bob = harness.member("bob").await;
    let carol = harness.member("carol").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    harness.join(&alice, &carol, org, RoleChange::Member).await;
    grant(&alice, org, store, bob.user(), StoreRoleChange::Writer).await;
    let other = alice.create_store(org).await;
    let stored = async || {
        let db = &harness.state.db;
        let mut kept = Vec::new();
        for store in [store, other] {
            kept.push((
                db.chain(store).await.unwrap(),
                db.all_wrappings(store).await.unwrap(),
            ));
        }
        (db.log_last_seq(org).await.unwrap(), kept)
    };
    let before = stored().await;

    let next = EpochKeys::generate();
    let both = [Target::Age(&alice), Target::Age(&bob)];
    let whole = alice
        .epoch_start(org, store, 1, &next, Some(&keys), &both)
        .await;
    let altered = |alter: &dyn Fn(&mut EpochStart)| {
        let mut start = whole.clone();
        alter(&mut start);
        start
    };
    let for_carol = wrappings(store, 1, &next, &[Target::Age(&carol)]);
    let naming = |full: &[Id]| Body::StoreEpoch {
        store,
        epoch: 1,
        names_commit: Hash([1; 32]),
        data_commit: Hash([2; 32]),
        full: full.to_vec(),
        names_only: Vec::new(),
    };
    for (case, start) in [
        (
            "missing",
            altered(&|start| {
                start.wrappings.pop();
            }),
        ),
        (
            "extra",
            altered(&|start| {
                start.wrappings.extend(for_carol.clone());
            }),
        ),
        (
            "duplicate",
            altered(&|start| {
                start.wrappings.push(start.wrappings[0].clone());
            }),
        ),
        (
            "names only for a full device",
            altered(&|start| {
                start.wrappings[1].full = false;
            }),
        ),
        ("no chain link", altered(&|start| start.chain = None)),
        (
            "a large previous names key",
            altered(&|start| {
                start.chain.as_mut().unwrap().prev_names = Bytes(vec![1; 1 << 20]);
            }),
        ),
        (
            "a large previous data key",
            altered(&|start| {
                start.chain.as_mut().unwrap().prev_data = Bytes(vec![1; 1 << 20]);
            }),
        ),
        ("a device named twice", {
            let mut start = whole.clone();
            start.entry = alice.sealed(org, naming(&[alice.record.id; 2])).await;
            start.wrappings.truncate(1);
            start
        }),
        ("author without keys", {
            alice
                .epoch_start(org, store, 1, &next, Some(&keys), &both[1..])
                .await
        }),
    ] {
        let reply = alice.send_epoch(org, store, &start).await;
        assert_eq!(reply.code(), "bad_request", "{case}: {}", reply.text());
        assert_eq!(stored().await, before, "{case}");
    }
    // The room for wrappings is none for the entry, which everybody fetches
    // with the log: it is refused here as it is there.
    let mut large = whole.clone();
    large.entry = alice
        .sealed(org, naming(&vec![alice.record.id; 30_000]))
        .await;
    alice
        .send_epoch(org, store, &large)
        .await
        .expect(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    let alone = pasejo_protocol::api::Append { entry: large.entry };
    let alone = alice
        .client
        .post(&format!("/v1/orgs/{org}/log"), &alone)
        .await;
    assert_eq!(alone.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(stored().await, before);
    // The entry of one store does not start an epoch of another, and a
    // first epoch has no link.
    alice
        .send_epoch(org, other, &whole)
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    alice
        .start_epoch(org, other, 0, &next, Some(&keys), &both[..1])
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    // Only store admins rotate, only for entitled devices, and only with an
    // entry of their own.
    let by_bob = bob
        .start_epoch(org, store, 1, &next, Some(&keys), &both)
        .await;
    assert_eq!(by_bob.code(), "rejected", "{}", by_bob.text());
    let with_carol = [Target::Age(&alice), Target::Age(&carol)];
    let for_outsider = alice
        .start_epoch(org, store, 1, &next, Some(&keys), &with_carol)
        .await;
    assert_eq!(for_outsider.code(), "rejected", "{}", for_outsider.text());
    bob.send_epoch(org, store, &whole)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    // The log alone takes no epoch.
    let bare = alice
        .client
        .post(
            &format!("/v1/orgs/{org}/log"),
            &pasejo_protocol::api::Append {
                entry: whole.entry.clone(),
            },
        )
        .await;
    assert_eq!(bare.code(), "rejected", "{}", bare.text());
    assert!(bare.text().contains("upgrade pasejo"), "{}", bare.text());
    assert_eq!(stored().await, before);

    alice
        .send_epoch(org, store, &whole)
        .await
        .ok::<pasejo_protocol::api::Appended>();
    let started = stored().await;
    assert_eq!(started.1[0].1.len(), 3);
    // The same request again finds its sequence number taken.
    alice
        .send_epoch(org, store, &whole)
        .await
        .expect(StatusCode::CONFLICT, "conflict");
    assert_eq!(stored().await, started);
    let events = harness
        .state
        .db
        .audit_events(&org.to_string(), 0, 1_000)
        .await
        .unwrap();
    assert!(
        events.iter().any(|event| event.action == "log.append"
            && event.store == Some(store)
            && event.detail.as_deref() == Some("store.epoch: epoch 1, 2 wrappings")),
        "{events:?}"
    );

    // Alice reaches epoch 0 through the chain.
    let fetched: Keys = alice.client.get(&path(org, store, "keys")).await.ok();
    assert_eq!(fetched.chain.len(), 1);
    let current = unwrap_age(
        store,
        1,
        &fetched
            .wrappings
            .iter()
            .find(|w| w.epoch == 1)
            .unwrap()
            .ciphertext
            .0,
        &alice.identities(),
    )
    .unwrap();
    let chain = pasejo_protocol::crypto::Chain {
        prev_names: fetched.chain[0].prev_names.0.clone(),
        prev_data: fetched.chain[0].prev_data.0.clone(),
    };
    assert_eq!(open_chain(store, 1, &current, &chain).unwrap(), keys);
}

#[tokio::test]
async fn wrapping_uploads_are_checked() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let bob = harness.member("bob").await;
    let carol = harness.member("carol").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    harness.join(&alice, &carol, org, RoleChange::Member).await;
    grant(&alice, org, store, bob.user(), StoreRoleChange::Reader).await;
    grant(&alice, org, store, carol.user(), StoreRoleChange::Reader).await;
    // Only the current epoch.
    alice
        .client
        .post(
            &path(org, store, "wrappings"),
            &WrappingsUpload {
                epoch: 1,
                wrappings: wrappings(store, 1, &keys, &[Target::Age(&bob)]),
            },
        )
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    // Bob holds no keys yet, so he cannot wrap them for carol.
    bob.client
        .post(
            &path(org, store, "wrappings"),
            &WrappingsUpload {
                epoch: 0,
                wrappings: wrappings(store, 0, &keys, &[Target::Age(&carol)]),
            },
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    wrap_for(&alice, org, store, 0, &keys, &[Target::Age(&bob)]).await;
    // A reader may add a missing wrapping but cannot replace one.
    wrap_for(&bob, org, store, 0, &keys, &[Target::Age(&carol)]).await;
    let before: Keys = carol.client.get(&path(org, store, "keys")).await.ok();
    wrap_for(&bob, org, store, 0, &keys, &[Target::Age(&carol)]).await;
    let after: Keys = carol.client.get(&path(org, store, "keys")).await.ok();
    assert_eq!(before, after);
    // A store admin replaces it.
    wrap_for(&alice, org, store, 0, &keys, &[Target::Age(&carol)]).await;
    let replaced: Keys = carol.client.get(&path(org, store, "keys")).await.ok();
    assert_ne!(before, replaced);
}

#[tokio::test]
async fn object_requests_are_bounded_and_audited_when_missing() {
    let Setup {
        harness,
        alice,
        org,
        store,
        ..
    } = setup().await;
    let refs: Vec<ObjectRef> = (0..10_001)
        .map(|_| ObjectRef {
            id: Id([1; 16]),
            version: 1,
        })
        .collect();
    let reply = alice
        .client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: refs,
                tenant: None,
            },
        )
        .await;
    assert!(
        reply.status == StatusCode::BAD_REQUEST || reply.status == StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        reply.status
    );
    let id = Id::random();
    alice
        .client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: vec![ObjectRef { id, version: 1 }],
                tenant: None,
            },
        )
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap();
    assert!(events.iter().any(|event| event.action == "object.read"
        && event.outcome == "denied"
        && event.object == Some(id)));
}

#[tokio::test]
async fn commits_may_exceed_the_general_body_limit() {
    let Setup {
        alice,
        org,
        store,
        keys,
        harness: _harness,
        ..
    } = setup().await;
    let big = "x".repeat(700_000);
    let writes: Vec<Write> = ["a", "b"]
        .iter()
        .map(|name| Write {
            name,
            id: Id::random(),
            version: 1,
            value: &big,
        })
        .collect();
    let d = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &writes,
        &[],
    )
    .await;
    commit(&alice, org, store, &d.sign(&alice))
        .await
        .ok::<Committed>();
    // Other endpoints keep the 1 MiB cap.
    let padding = vec![
        ObjectRef {
            id: Id([2; 16]),
            version: 1
        };
        40_000
    ];
    alice
        .client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: padding,
                tenant: None,
            },
        )
        .await
        .expect(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
}

#[tokio::test]
async fn rotation_lists_name_what_a_former_reader_could_read() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let (read_id, unread_id) = (Id::random(), Id::random());
    let first = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[
            Write {
                name: "read",
                id: read_id,
                version: 1,
                value: "1",
            },
            Write {
                name: "unread",
                id: unread_id,
                version: 1,
                value: "2",
            },
        ],
        &[],
    )
    .await;
    let signed = first.sign(&alice);
    commit(&alice, org, store, &signed).await.ok::<Committed>();
    grant(&alice, org, store, bob.user(), StoreRoleChange::Reader).await;
    wrap_for(&alice, org, store, 0, &keys, &[Target::Age(&bob)]).await;
    bob.client
        .post(
            &path(org, store, "objects"),
            &ObjectsRequest {
                objects: vec![ObjectRef {
                    id: read_id,
                    version: 1,
                }],
                tenant: None,
            },
        )
        .await
        .ok::<ObjectsResponse>();

    let ongoing: Rotation = alice
        .client
        .get(&path(org, store, &format!("rotation?user={}", bob.user())))
        .await
        .ok();
    assert_eq!(ongoing.ended, None);
    assert!(ongoing.items.is_empty());
    // Bob cannot see rotation lists.
    bob.client
        .get(&path(org, store, &format!("rotation?user={}", bob.user())))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    harness.advance(1_000);
    grant(&alice, org, store, bob.user(), StoreRoleChange::None).await;
    let ended: Rotation = alice
        .client
        .get(&path(org, store, &format!("rotation?user={}", bob.user())))
        .await
        .ok();
    assert!(ended.ended.is_some());
    let mut items = ended.items.clone();
    items.sort_by_key(|item| item.id);
    let read = items.iter().find(|item| item.id == read_id).unwrap();
    assert!(read.fetched && !read.rewritten);
    let unread = items.iter().find(|item| item.id == unread_id).unwrap();
    assert!(!unread.fetched && !unread.rewritten);

    // Rotating the read secret marks it rewritten.
    harness.advance(1_000);
    let next = EpochKeys::generate();
    alice
        .start_epoch(org, store, 1, &next, Some(&keys), &[Target::Age(&alice)])
        .await;
    let second = draft(
        &alice,
        org,
        store,
        1,
        &next,
        2,
        Some(signed.index.hash()),
        &first.plain,
        &[Write {
            name: "read",
            id: read_id,
            version: 2,
            value: "new",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &second.sign(&alice))
        .await
        .ok::<Committed>();
    let after: Rotation = alice
        .client
        .get(&path(org, store, &format!("rotation?user={}", bob.user())))
        .await
        .ok();
    assert!(
        after
            .items
            .iter()
            .find(|item| item.id == read_id)
            .unwrap()
            .rewritten
    );
    assert!(
        !after
            .items
            .iter()
            .find(|item| item.id == unread_id)
            .unwrap()
            .rewritten
    );

    // A user who never had access has no list.
    let never: Rotation = alice
        .client
        .get(&path(
            org,
            store,
            &format!("rotation?user={}", Id::random()),
        ))
        .await
        .ok();
    assert_eq!(never.ended, None);
    assert!(never.items.is_empty());
}

#[tokio::test]
async fn expired_grants_end_access_on_their_own() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let expires = harness.now() + 60_000;
    alice
        .append(
            org,
            Body::StoreGrant {
                store,
                principal: Principal::User(bob.user()),
                role: StoreRoleChange::Writer,
                expires: Some(expires),
            },
        )
        .await
        .ok::<Value>();
    wrap_for(&alice, org, store, 0, &keys, &[Target::Age(&bob)]).await;
    bob.client.get(&path(org, store, "keys")).await.ok::<Keys>();
    harness.advance(61_000);
    bob.client
        .get(&path(org, store, "keys"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let d = draft(
        &bob,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "a",
            id: Id::random(),
            version: 1,
            value: "1",
        }],
        &[],
    )
    .await;
    commit(&bob, org, store, &d.sign(&bob))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let rotation: Rotation = alice
        .client
        .get(&path(org, store, &format!("rotation?user={}", bob.user())))
        .await
        .ok();
    assert_eq!(rotation.ended, Some(expires));
}

#[tokio::test]
async fn an_epoch_that_cannot_be_stored_whole_leaves_nothing() {
    let Setup {
        harness,
        alice,
        org,
        store,
        keys,
    } = setup().await;
    let db = &harness.state.db;
    let stored = async || {
        (
            db.log_last_seq(org).await.unwrap(),
            db.chain(store).await.unwrap(),
            db.all_wrappings(store).await.unwrap(),
        )
    };
    let before = stored().await;
    let held = before.0.unwrap();
    let next = EpochKeys::generate();
    let start = alice
        .epoch_start(org, store, 1, &next, Some(&keys), &[Target::Age(&alice)])
        .await;
    let twice = [start.wrappings[0].clone(), start.wrappings[0].clone()];
    let epoch = |wrappings| NewEpoch {
        store,
        epoch: 1,
        uploader: alice.record.id,
        chain: start.chain.as_ref(),
        wrappings,
    };
    // Another entry holds the sequence number.
    let taken = db
        .append_epoch(org, held, &start.entry, 1, epoch(&start.wrappings))
        .await;
    assert!(!taken.unwrap());
    assert_eq!(stored().await, before);
    // The last wrapping fails once the entry and the chain link are written.
    let failed = db
        .append_epoch(org, held + 1, &start.entry, 1, epoch(&twice))
        .await;
    assert!(failed.is_err());
    assert_eq!(stored().await, before);

    let whole = db
        .append_epoch(org, held + 1, &start.entry, 1, epoch(&start.wrappings))
        .await;
    assert!(whole.unwrap());
    let after = stored().await;
    assert_eq!(after.0, Some(held + 1));
    assert_eq!(after.1.len(), before.1.len() + 1);
    assert_eq!(after.2.len(), before.2.len() + 1);
}
