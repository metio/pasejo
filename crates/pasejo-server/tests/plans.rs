// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Plans: the limits of the refusal table, the lapsed organization's
//! protective writes, the move to disabled and to deletion against the
//! test clock, and the admin command's rules.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::stores::{Target, Write, commit, draft};
use common::{Harness, Member, Options};
use pasejo_protocol::Id;
use pasejo_protocol::api::{Committed, CreateOrg, InvitationCreated, Stores};
use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::log::{Body, Principal, RoleChange, Settings, StoreRoleChange, genesis};
use pasejo_protocol::store::IndexPlain;
use pasejo_server::auth::{SessionKind, create_session};
use pasejo_server::plans::set_plan;
use pasejo_server_core::auth::PERSON_LIFETIME;
use pasejo_server_core::plans::{DAY, Status};
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::storage::{StoredWebhook, WebhookStorage};
use reqwest::StatusCode;
use serde_json::{Value, json};

const PLANS: &str = "[plans]
default = \"team\"
orgs_per_account = 1
";

const CATALOG: &str = "[plans.catalog.team]
seats = 2
devices_per_person = 2
stores = 1
[plans.catalog.big]
[plans.catalog.tiny]
storage_bytes = 1
";

async fn start() -> Harness {
    start_with("").await
}

/// A server with the plans above, `plans` adding keys to `[plans]`.
async fn start_with(plans: &str) -> Harness {
    Harness::start_with(Options {
        extra: format!("{PLANS}{plans}{CATALOG}"),
        ..Options::default()
    })
    .await
}

async fn lapse(harness: &Harness, org: Id) {
    set_plan(&harness.state, org, None, Some(Status::Lapsed))
        .await
        .unwrap();
}

/// Gives `member` a new session bound to the same key, after the clock
/// moved past the old one's lifetime. The test identity provider signs
/// with the wall clock, so the session is created directly.
async fn refresh(harness: &Harness, member: &mut Member) {
    let (token, _) = create_session(
        &harness.state,
        Some(member.user()),
        &member.record.signing_key,
        SessionKind::Person,
        PERSON_LIFETIME,
        None,
    )
    .await
    .unwrap();
    member.client.token = token;
}

fn stores_path(org: Id) -> String {
    format!("/v1/orgs/{org}/stores")
}

/// A store in epoch 0 holding one secret, and the commit that wrote it.
async fn store_with_secret(
    admin: &Member,
    org: Id,
) -> (Id, EpochKeys, pasejo_protocol::api::Commit, IndexPlain) {
    let store = admin.create_store(org).await;
    let keys = EpochKeys::generate();
    let reply = admin
        .start_epoch(org, store, 0, &keys, None, &[Target::Age(admin)])
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    let first = draft(
        admin,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[Write {
            name: "db",
            id: Id::random(),
            version: 1,
            value: "hunter2",
        }],
        &[],
    )
    .await;
    let signed = first.sign(admin);
    commit(admin, org, store, &signed).await.ok::<Committed>();
    (store, keys, signed, first.plain)
}

#[tokio::test]
async fn new_organizations_get_the_default_plan_and_an_account_founds_only_its_limit() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.status, Status::Active);
    let second = genesis(
        Id::random(),
        "Second",
        alice.record.clone(),
        Settings::default(),
        harness.now(),
        &alice.client.key,
    )
    .unwrap();
    alice
        .client
        .post("/v1/orgs", &CreateOrg { genesis: second })
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    let bob = harness.member("bob").await;
    harness.org(&bob, Settings::default()).await;
}

#[tokio::test]
async fn a_full_plan_refuses_new_members_and_invitations() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let invitation: InvitationCreated = alice
        .client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .ok();
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let carol = harness.member("carol").await;
    carol.enroll(org).await.ok::<Value>();
    alice
        .append(
            org,
            Body::MemberRole {
                user: carol.user(),
                role: RoleChange::Member,
            },
        )
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    alice
        .client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    carol
        .client
        .post(
            "/v1/invitations/redeem",
            &json!({"token": invitation.token}),
        )
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    // Changing a member's role takes no seat.
    alice
        .append(
            org,
            Body::MemberRole {
                user: bob.user(),
                role: RoleChange::Approver,
            },
        )
        .await
        .ok::<Value>();
}

#[tokio::test]
async fn the_plan_limits_devices_per_person_and_stores() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let second = harness.member("alice").await;
    second.enroll(org).await.ok::<Value>();
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: second.record.clone(),
            },
        )
        .await
        .ok::<Value>();
    let third = harness.member("alice").await;
    third.enroll(org).await.ok::<Value>();
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: third.record.clone(),
            },
        )
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    alice.create_store(org).await;
    alice
        .append(
            org,
            Body::StoreCreate {
                store: Id::random(),
            },
        )
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
}

#[tokio::test]
async fn a_commit_past_the_storage_quota_is_refused() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    set_plan(&harness.state, org, Some("tiny"), None)
        .await
        .unwrap();
    let store = alice.create_store(org).await;
    let keys = EpochKeys::generate();
    alice
        .start_epoch(org, store, 0, &keys, None, &[Target::Age(&alice)])
        .await;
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
            name: "db",
            id: Id::random(),
            version: 1,
            value: "hunter2",
        }],
        &[],
    )
    .await;
    commit(&alice, org, store, &first.sign(&alice))
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_limit");
    // A commit that stores no object fits any quota.
    let empty = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        1,
        None,
        &IndexPlain::default(),
        &[],
        &[],
    )
    .await;
    commit(&alice, org, store, &empty.sign(&alice))
        .await
        .ok::<Committed>();
}

#[tokio::test]
async fn a_lapsed_organization_refuses_growth_and_changes() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    set_plan(&harness.state, org, Some("big"), None)
        .await
        .unwrap();
    let (store, keys, first, plain) = store_with_secret(&alice, org).await;
    let bob = harness.member("bob").await;
    bob.enroll(org).await.ok::<Value>();
    let invitation: InvitationCreated = alice
        .client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .ok();
    lapse(&harness, org).await;

    let refused = |reply: common::Reply| reply.expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed");
    refused(
        alice
            .append(
                org,
                Body::MemberRole {
                    user: bob.user(),
                    role: RoleChange::Member,
                },
            )
            .await,
    );
    refused(
        alice
            .append(
                org,
                Body::DeviceAdd {
                    device: bob.record.clone(),
                },
            )
            .await,
    );
    refused(
        alice
            .append(
                org,
                Body::StoreCreate {
                    store: Id::random(),
                },
            )
            .await,
    );
    refused(
        alice
            .append(
                org,
                Body::StoreGrant {
                    store,
                    principal: Principal::User(bob.user()),
                    role: StoreRoleChange::Reader,
                    expires: None,
                },
            )
            .await,
    );
    refused(
        alice
            .client
            .post_empty(&format!("/v1/orgs/{org}/invitations"))
            .await,
    );
    refused(
        bob.client
            .post(
                "/v1/invitations/redeem",
                &json!({"token": invitation.token}),
            )
            .await,
    );
    let carol = harness.member("carol").await;
    refused(carol.enroll(org).await);
    // A commit that adds a secret, and one that changes nothing under the
    // same epoch.
    let write = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        2,
        Some(first.index.hash()),
        &plain,
        &[Write {
            name: "new",
            id: Id::random(),
            version: 1,
            value: "x",
        }],
        &[],
    )
    .await;
    refused(commit(&alice, org, store, &write.sign(&alice)).await);
    let same = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        2,
        Some(first.index.hash()),
        &plain,
        &[],
        &[],
    )
    .await;
    refused(commit(&alice, org, store, &same.sign(&alice)).await);
    let delete = draft(
        &alice,
        org,
        store,
        0,
        &keys,
        2,
        Some(first.index.hash()),
        &plain,
        &[],
        &["db"],
    )
    .await;
    refused(commit(&alice, org, store, &delete.sign(&alice)).await);
}

#[tokio::test]
async fn a_lapsed_organization_still_reads_and_completes_revocations() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    set_plan(&harness.state, org, Some("big"), None)
        .await
        .unwrap();
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let (store, keys, first, plain) = store_with_secret(&alice, org).await;
    alice
        .append(
            org,
            Body::StoreGrant {
                store,
                principal: Principal::User(bob.user()),
                role: StoreRoleChange::Reader,
                expires: None,
            },
        )
        .await
        .ok::<Value>();
    let invitation: InvitationCreated = alice
        .client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .ok();
    lapse(&harness, org).await;

    // Reads.
    let stores: Stores = alice.client.get(&stores_path(org)).await.ok();
    assert_eq!(stores.stores.len(), 1);
    for rest in ["keys", "index", "lookup", "rotation"] {
        let path = if rest == "rotation" {
            format!("{}/{store}/rotation?user={}", stores_path(org), bob.user())
        } else {
            format!("{}/{store}/{rest}", stores_path(org))
        };
        let reply = alice.client.get(&path).await;
        assert!(reply.status.is_success(), "{rest}: {}", reply.text());
    }
    alice
        .client
        .get(&format!("/v1/orgs/{org}/audit"))
        .await
        .ok::<Value>();
    alice
        .client
        .get(&format!("/v1/orgs/{org}/actions"))
        .await
        .ok::<Value>();
    // Revoking an invitation.
    let revoked = alice
        .client
        .delete(&format!("/v1/orgs/{org}/invitations/{}", invitation.id))
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.text());
    // Taking a store away, revoking a device and removing a member.
    alice
        .append(
            org,
            Body::StoreGrant {
                store,
                principal: Principal::User(bob.user()),
                role: StoreRoleChange::None,
                expires: None,
            },
        )
        .await
        .ok::<Value>();
    alice
        .append(
            org,
            Body::DeviceRevoke {
                device: bob.record.id,
            },
        )
        .await
        .ok::<Value>();
    alice
        .append(
            org,
            Body::MemberRole {
                user: bob.user(),
                role: RoleChange::None,
            },
        )
        .await
        .ok::<Value>();
    // Rotating the store's keys: a new epoch, its wrappings and the index
    // sealed again under it.
    let next = EpochKeys::generate();
    let reply = alice
        .start_epoch(org, store, 1, &next, Some(&keys), &[Target::Age(&alice)])
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    let reseal = draft(
        &alice,
        org,
        store,
        1,
        &next,
        2,
        Some(first.index.hash()),
        &plain,
        &[],
        &[],
    )
    .await;
    commit(&alice, org, store, &reseal.sign(&alice))
        .await
        .ok::<Committed>();
}

#[tokio::test]
async fn a_past_due_organization_keeps_working() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    set_plan(&harness.state, org, None, Some(Status::PastDue))
        .await
        .unwrap();
    harness.advance(i64::try_from(60 * DAY).unwrap());
    let mut alice = alice;
    refresh(&harness, &mut alice).await;
    alice.create_store(org).await;
    alice.client.get(&stores_path(org)).await.ok::<Stores>();
}

#[tokio::test]
async fn a_disabled_organization_answers_only_its_export_until_it_pays() {
    let harness = start().await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let recovery = age::x25519::Identity::generate().to_public().to_string();
    alice
        .append(
            org,
            Body::RecoverySet {
                recipient: Some(recovery),
            },
        )
        .await
        .ok::<Value>();
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    lapse(&harness, org).await;
    harness.advance(i64::try_from(7 * DAY - 60_000).unwrap());
    refresh(&harness, &mut alice).await;
    alice.client.get(&stores_path(org)).await.ok::<Stores>();
    harness.advance(60_000);

    let disabled =
        |reply: common::Reply| reply.expect(StatusCode::PAYMENT_REQUIRED, "plan_disabled");
    disabled(alice.client.get(&stores_path(org)).await);
    disabled(alice.client.get(&format!("/v1/orgs/{org}/audit")).await);
    disabled(
        alice
            .append(
                org,
                Body::DeviceRevoke {
                    device: bob.record.id,
                },
            )
            .await,
    );
    // The export: the log and the recovery bundle.
    alice
        .client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .ok::<Value>();
    alice
        .client
        .get(&format!("/v1/orgs/{org}/recovery"))
        .await
        .ok::<Value>();
    // A payment returns the organization to active.
    set_plan(&harness.state, org, None, Some(Status::Active))
        .await
        .unwrap();
    alice.client.get(&stores_path(org)).await.ok::<Stores>();
}

#[tokio::test]
async fn lapsed_organizations_are_deleted_after_thirty_days_only_when_configured() {
    let harness = start_with("delete_lapsed = true\n").await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.member("bob").await;
    let kept = harness.org(&bob, Settings::default()).await;
    let webhook = StoredWebhook {
        url: "https://hooks.example.com/pasejo".into(),
        sealed_secret: vec![1, 2, 3],
        created: 0,
        rotated: 0,
    };
    harness
        .state
        .db
        .put_org_webhook(org, &webhook)
        .await
        .unwrap();
    lapse(&harness, org).await;
    harness.advance(i64::try_from(30 * DAY - 60_000).unwrap());
    pasejo_server::app::maintain(&harness.state).await.unwrap();
    assert!(harness.state.db.plan(org).await.unwrap().is_some());
    harness.advance(60_000);
    pasejo_server::app::maintain(&harness.state).await.unwrap();
    assert!(harness.state.db.plan(org).await.unwrap().is_none());
    assert!(harness.state.db.org_webhook(org).await.unwrap().is_none());
    refresh(&harness, &mut alice).await;
    alice
        .client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .expect(StatusCode::NOT_FOUND, "unknown_org");
    assert!(harness.state.db.plan(kept).await.unwrap().is_some());
}

#[tokio::test]
async fn without_delete_lapsed_a_lapsed_organization_stays_disabled() {
    let harness = start().await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    lapse(&harness, org).await;
    harness.advance(i64::try_from(60 * DAY).unwrap());
    pasejo_server::app::maintain(&harness.state).await.unwrap();
    refresh(&harness, &mut alice).await;
    alice
        .client
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .ok::<Value>();
    alice
        .client
        .get(&stores_path(org))
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_disabled");
}

#[tokio::test]
async fn the_admin_command_names_only_cataloged_plans_and_existing_organizations() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let unknown = set_plan(&harness.state, org, Some("gold"), None)
        .await
        .unwrap_err();
    assert_eq!(unknown.code, pasejo_protocol::api::ErrorCode::BadRequest);
    let missing = set_plan(&harness.state, Id::random(), Some("team"), None)
        .await
        .unwrap_err();
    assert_eq!(missing.code, pasejo_protocol::api::ErrorCode::UnknownOrg);
    let lapsed = set_plan(&harness.state, org, None, Some(Status::Lapsed))
        .await
        .unwrap();
    let at = lapsed.lapsed_at.unwrap();
    assert!(at <= harness.now() && at + 60_000 > harness.now());
    harness.advance(1_000);
    let again = set_plan(&harness.state, org, Some("big"), Some(Status::Lapsed))
        .await
        .unwrap();
    assert_eq!(again.lapsed_at, lapsed.lapsed_at);
    assert_eq!(again.plan, "big");
}

#[tokio::test]
async fn organizations_without_a_plan_are_unlimited() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    assert!(harness.state.db.plan(org).await.unwrap().is_none());
    for _ in 0..3 {
        alice.create_store(org).await;
    }
    let stores: Stores = alice.client.get(&stores_path(org)).await.ok();
    assert_eq!(stores.stores.len(), 3);
}
