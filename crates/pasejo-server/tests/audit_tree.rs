// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Account chains and the audit tree: where events go, when tree heads are
//! signed, who reads which proof, and the upgrade of a server whose sign-ins
//! sit in the operator's chain.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::Arc;

use common::{Harness, Options};
use pasejo_protocol::api::{AuditAnchor, AuditPage, ServerInfo, TreeHeads};
use pasejo_protocol::checkpoint::verify_chain;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::log::Settings;
use pasejo_protocol::tree::{check_anchor, check_leaf, verify_inclusion};
use pasejo_server::audit::{self, Event, SERVER_CHAIN, account_chain};
use pasejo_server::clock::Clock;
use pasejo_server::config::Config;
use pasejo_server::db::Db;
use pasejo_server::state::{AppState, ServerKeys};
use pasejo_server_core::audit::{Origin, Sealer};
use pasejo_server_core::storage::{AuditStorage, StorageError};
use reqwest::{Method, StatusCode};

#[tokio::test]
async fn sign_ins_go_to_the_account_and_anonymous_refusals_to_the_operator() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let account = audit::events(&harness.state, &account_chain(alice.user()), 0, 100)
        .await
        .unwrap();
    assert!(
        account
            .iter()
            .any(|event| event.action.starts_with("auth.") && event.outcome == "ok"),
        "{account:?}"
    );
    assert!(
        account
            .iter()
            .all(|event| event.actor_user == Some(alice.user()))
    );
    verify_chain(Hash::default(), 1, &account).unwrap();
    harness
        .raw(Method::GET, "/v1/me", None)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let operator = audit::events(&harness.state, SERVER_CHAIN, 0, 100)
        .await
        .unwrap();
    assert!(
        operator
            .iter()
            .any(|event| event.action == "request.refused" && event.actor_user.is_none())
    );
    assert!(
        operator
            .iter()
            .all(|event| event.actor_user != Some(alice.user())),
        "{operator:?}"
    );
    // An organization's events stay in its chain whoever caused them.
    let org = harness.org(&alice, Settings::default()).await;
    let in_org = audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    assert!(!in_org.is_empty());
    assert!(in_org.iter().all(|event| event.org == Some(org)));
}

#[tokio::test]
async fn tenants_prove_their_chains_leaf_in_the_signed_tree_head() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    let info: ServerInfo = harness.raw(Method::GET, "/v1/server", None).await.ok();
    let key = info.checkpoint_key.0;

    let before: AuditAnchor = alice
        .client
        .get(&format!("/v1/orgs/{org}/audit/tree"))
        .await
        .ok();
    assert_eq!(before.head, None);
    assert!(audit::sign_tree_due(&harness.state).await.unwrap());

    let anchor: AuditAnchor = alice
        .client
        .get(&format!("/v1/orgs/{org}/audit/tree"))
        .await
        .ok();
    let head = anchor.head.clone().unwrap();
    let payload = head.verify(&key).unwrap();
    assert_eq!(payload.seq, 1);
    // The operator's chain, two accounts and one organization.
    assert_eq!(payload.size, 4);
    let proof = anchor.proof.clone().unwrap();
    assert_eq!(proof.leaf.chain, org.to_string());
    verify_inclusion(&proof, payload.size, &payload.root).unwrap();
    let checked = check_anchor(&org.to_string(), &key, None, &[head], Some(&proof)).unwrap();
    let events = audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    let last = events.last().unwrap();
    check_leaf(
        checked.leaf.as_ref().unwrap(),
        1,
        (last.seq, last.hash),
        |seq| {
            events
                .iter()
                .find(|event| event.seq == seq)
                .map(|event| event.hash)
        },
    )
    .unwrap();

    // Bob is no member, so neither the organization's chain nor its proof
    // is his to read; his own account's are.
    let refused = bob.client.get(&format!("/v1/orgs/{org}/audit/tree")).await;
    assert!(!refused.status.is_success());
    let mine: AuditAnchor = bob.client.get("/v1/me/audit/tree").await.ok();
    let mine = mine.proof.unwrap();
    assert_eq!(mine.leaf.chain, account_chain(bob.user()));
    verify_inclusion(&mine, payload.size, &payload.root).unwrap();
    let page: AuditPage = bob.client.get("/v1/me/audit").await.ok();
    assert!(
        page.events
            .iter()
            .all(|event| event.actor_user == Some(bob.user()))
    );
    // Reading the account's chain is recorded in it.
    let again: AuditPage = bob.client.get("/v1/me/audit").await.ok();
    assert!(
        again
            .events
            .iter()
            .any(|event| event.action == "audit.read")
    );

    // Tree heads carry no chain names and every session may read them.
    let heads: TreeHeads = bob.client.get("/v1/audit/trees?since=0").await.ok();
    assert_eq!(heads.heads.len(), 1);
    assert_eq!(heads.next, None);
    // Only break-glass sessions read the operator's tree proof.
    let refused = bob.client.get("/v1/audit/tree").await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tree_heads_follow_the_interval_and_link_to_their_predecessor() {
    let harness = Harness::start_with(Options {
        extra: "[audit]\ntree_interval_seconds = 60\n".into(),
        ..Options::default()
    })
    .await;
    let alice = harness.member("alice").await;
    let key = harness
        .state
        .keys
        .checkpoint
        .ed25519
        .verifying_key()
        .to_bytes();
    assert!(audit::sign_tree_due(&harness.state).await.unwrap());
    // Too early, then nothing moved.
    alice.client.get("/v1/me").await;
    audit::record(&harness.state, None, Event::ok("test.event"))
        .await
        .unwrap();
    assert!(!audit::sign_tree_due(&harness.state).await.unwrap());
    harness.advance(60_000);
    assert!(audit::sign_tree_due(&harness.state).await.unwrap());
    harness.advance(60_000);
    assert!(!audit::sign_tree_due(&harness.state).await.unwrap());
    audit::record(&harness.state, None, Event::ok("test.event"))
        .await
        .unwrap();
    assert!(audit::sign_tree_due(&harness.state).await.unwrap());

    let heads: TreeHeads = alice.client.get("/v1/audit/trees").await.ok();
    assert_eq!(heads.heads.len(), 3);
    let mut previous = Hash::default();
    for (index, head) in heads.heads.iter().enumerate() {
        let payload = head.verify(&key).unwrap();
        assert_eq!(payload.seq, index as u64 + 1);
        assert_eq!(payload.prev, previous);
        previous = head.digest();
    }
    let window: TreeHeads = alice
        .client
        .get("/v1/audit/trees?since=1&until=2&limit=5")
        .await
        .ok();
    assert_eq!(window.heads, heads.heads[1..2]);
    let paged: TreeHeads = alice
        .client
        .get("/v1/audit/trees?since=0&limit=2")
        .await
        .ok();
    assert_eq!(paged.heads, heads.heads[..2]);
    assert_eq!(paged.next, Some(2));

    // Maintenance signs them too.
    audit::record(&harness.state, None, Event::ok("test.event"))
        .await
        .unwrap();
    harness.advance(60_000);
    pasejo_server::app::maintain(&harness.state).await.unwrap();
    let heads: TreeHeads = alice.client.get("/v1/audit/trees?since=3").await.ok();
    assert_eq!(heads.heads.len(), 1);
}

/// The server before the audit tree: migrations up to 4, and sign-ins
/// recorded in the operator's chain, as that server routed them.
#[tokio::test]
async fn an_upgraded_server_keeps_its_operator_history_and_anchors_it() {
    let dir = tempfile::tempdir().unwrap();
    let url = common::database_url(&dir).await;
    let db = Db::connect(&url).await.unwrap();
    db.migrate_until(4).await.unwrap();
    let keys = ServerKeys::derive(&common::MASTER_KEY);
    let user = pasejo_protocol::Id::random();
    // The history is written without checkpoints: today's checkpoint rows
    // carry columns the earlier server's schema lacks.
    let sealer = Sealer {
        now: 1_800_000_000_000,
        log_head: None,
        checkpoint_every: u64::MAX,
        key: &keys.checkpoint,
    };
    for action in ["server.start", "auth.session", "auth.logout"] {
        db.append_audit(SERVER_CHAIN, |head| {
            let mut sealed = sealer
                .seal(head, Event::ok(action), Origin::default())
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))?;
            // The earlier server recorded the actor in the operator's chain.
            if action != "server.start" {
                sealed.event.actor_user = Some(user);
                sealed.event.hash = sealed.event.compute_hash();
            }
            Ok(sealed)
        })
        .await
        .unwrap();
    }
    let history = db.audit_events(SERVER_CHAIN, 0, 100).await.unwrap();
    let head = verify_chain(Hash::default(), 1, &history).unwrap();

    db.migrate().await.unwrap();
    let config = Config::parse(&format!(
        "listen = \"127.0.0.1:0\"\npublic_url = \"http://127.0.0.1\"\ndatabase_url = \"{url}\"\nmaster_key_file = \"/nonexistent\"\n"
    ))
    .unwrap();
    let state = AppState::new(config, db, keys, Arc::new(Clock::default())).unwrap();
    // The history stays where it was and still verifies.
    let kept = audit::events(&state, SERVER_CHAIN, 0, 100).await.unwrap();
    assert_eq!(kept, history);
    assert_eq!(verify_chain(Hash::default(), 1, &kept).unwrap(), head);
    // The first maintenance run signs a tree head over it.
    pasejo_server::app::maintain(&state).await.unwrap();
    let anchor = audit::anchor(&state, SERVER_CHAIN).await.unwrap();
    let payload = anchor
        .head
        .clone()
        .unwrap()
        .verify(&state.keys.checkpoint.ed25519.verifying_key().to_bytes())
        .unwrap();
    assert_eq!(payload.seq, 1);
    let proof = anchor.proof.unwrap();
    assert_eq!((proof.leaf.seq, proof.leaf.hash), (3, head));
    verify_inclusion(&proof, payload.size, &payload.root).unwrap();
    // New events of the account go to its own chain.
    audit::record(&state, None, Event::ok("auth.session").user(user))
        .await
        .unwrap();
    let account = audit::events(&state, &account_chain(user), 0, 100)
        .await
        .unwrap();
    assert_eq!(account.len(), 1);
    assert_eq!(account[0].seq, 1);
    assert_eq!(
        audit::events(&state, SERVER_CHAIN, 0, 100)
            .await
            .unwrap()
            .len(),
        3
    );
}
