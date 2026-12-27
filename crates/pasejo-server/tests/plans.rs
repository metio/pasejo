// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Plans: the limits of the refusal table, the lapsed organization's
//! protective writes and daily replacements of one object, the move to
//! disabled and to deletion against the test clock, and the admin
//! command's rules.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::stores::{Target, Write, commit, draft};
use common::{Harness, Member, Options};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Committed, CreateOrg, DeviceUsage, InvitationCreated, PlanLimits, PlanPhase, PlanStatus,
    PlanView, Stores, TokenResponse,
};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::EpochKeys;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::log::{Body, Principal, RoleChange, Settings, StoreRoleChange, genesis};
use pasejo_protocol::store::IndexPlain;
use pasejo_server::auth::{SessionKind, SessionSource, create_session};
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
        SessionSource::DeviceCode,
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

fn plan_path(org: Id) -> String {
    format!("/v1/orgs/{org}/plan")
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

/// A store's head, for committing on top of it.
struct Head {
    version: u64,
    prev: Hash,
    plain: IndexPlain,
}

impl Head {
    fn of(first: &pasejo_protocol::api::Commit, plain: IndexPlain) -> Self {
        Self {
            version: 1,
            prev: first.index.hash(),
            plain,
        }
    }

    fn id(&self, name: &str) -> Id {
        self.plain.secrets[name].id
    }

    /// Commits `writes` and `deleted` in epoch 0 on top of the head, and
    /// moves the head when the server accepts the commit.
    async fn commit(
        &mut self,
        author: &Member,
        org: Id,
        store: Id,
        keys: &EpochKeys,
        writes: &[Write<'_>],
        deleted: &[&str],
    ) -> common::Reply {
        let base = self.plain.clone();
        self.commit_on(author, org, store, keys, &base, writes, deleted)
            .await
    }

    /// Like [`Head::commit`], with `base` as the index the commit starts
    /// from.
    #[allow(clippy::too_many_arguments)]
    async fn commit_on(
        &mut self,
        author: &Member,
        org: Id,
        store: Id,
        keys: &EpochKeys,
        base: &IndexPlain,
        writes: &[Write<'_>],
        deleted: &[&str],
    ) -> common::Reply {
        let next = draft(
            author,
            org,
            store,
            0,
            keys,
            self.version + 1,
            Some(self.prev),
            base,
            writes,
            deleted,
        )
        .await;
        let signed = next.sign(author);
        let reply = commit(author, org, store, &signed).await;
        if reply.status.is_success() {
            self.version += 1;
            self.prev = signed.index.hash();
            self.plain = next.plain;
        }
        reply
    }

    /// Replaces the secret `name` with its next version.
    async fn replace(
        &mut self,
        author: &Member,
        org: Id,
        store: Id,
        keys: &EpochKeys,
        name: &str,
    ) -> common::Reply {
        let id = self.id(name);
        let version = self.plain.secrets[name].version + 1;
        self.commit(
            author,
            org,
            store,
            keys,
            &[Write {
                name,
                id,
                version,
                value: "next",
            }],
            &[],
        )
        .await
    }
}

/// A lapsed organization on the "big" plan with one store holding `db`,
/// and the store's keys and head.
async fn lapsed_store(harness: &Harness, admin: &Member) -> (Id, Id, EpochKeys, Head) {
    let org = harness.org(admin, Settings::default()).await;
    set_plan(&harness.state, org, Some("big"), None)
        .await
        .unwrap();
    let (store, keys, first, plain) = store_with_secret(admin, org).await;
    lapse(harness, org).await;
    (org, store, keys, Head::of(&first, plain))
}

#[tokio::test]
async fn a_lapsed_organization_replaces_one_existing_object_per_commit() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    set_plan(&harness.state, org, Some("big"), None)
        .await
        .unwrap();
    let (store, keys, first, plain) = store_with_secret(&alice, org).await;
    let mut head = Head::of(&first, plain);
    let (web, old) = (Id::random(), Id::random());
    head.commit(
        &alice,
        org,
        store,
        &keys,
        &[
            Write {
                name: "web",
                id: web,
                version: 1,
                value: "w",
            },
            Write {
                name: "old",
                id: old,
                version: 1,
                value: "o",
            },
        ],
        &[],
    )
    .await
    .ok::<Committed>();
    head.commit(&alice, org, store, &keys, &[], &["old"])
        .await
        .ok::<Committed>();
    lapse(&harness, org).await;

    // One existing object under its identifier, as an HOTP code advances
    // its counter.
    head.replace(&alice, org, store, &keys, "db")
        .await
        .ok::<Committed>();
    head.replace(&alice, org, store, &keys, "web")
        .await
        .ok::<Committed>();
    head.replace(&alice, org, store, &keys, "db")
        .await
        .ok::<Committed>();

    let refused = |reply: common::Reply| reply.expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed");
    let db = head.id("db");
    let next = |name, id, version| Write {
        name,
        id,
        version,
        value: "x",
    };
    // An addition.
    refused(
        head.commit(
            &alice,
            org,
            store,
            &keys,
            &[next("new", Id::random(), 1)],
            &[],
        )
        .await,
    );
    // A removal, alone and beside a replacement.
    refused(head.commit(&alice, org, store, &keys, &[], &["web"]).await);
    refused(
        head.commit(&alice, org, store, &keys, &[next("db", db, 4)], &["web"])
            .await,
    );
    // A rename, which keeps the identifier and uploads no object.
    let mut renamed = head.plain.clone();
    let entry = renamed.secrets.remove("db").unwrap();
    renamed.secrets.insert("database".into(), entry);
    refused(
        head.commit_on(&alice, org, store, &keys, &renamed, &[], &[])
            .await,
    );
    // Two objects at once.
    refused(
        head.commit(
            &alice,
            org,
            store,
            &keys,
            &[next("db", db, 4), next("web", web, 3)],
            &[],
        )
        .await,
    );
    // An identifier the store held before it was removed.
    refused(
        head.commit(&alice, org, store, &keys, &[next("old", old, 2)], &[])
            .await,
    );
    // The refusals wrote nothing; the store moves on from its last
    // replacement.
    assert_eq!(head.version, 6);
    head.replace(&alice, org, store, &keys, "web")
        .await
        .ok::<Committed>();
}

#[tokio::test]
async fn a_lapsed_organization_replaces_objects_up_to_its_daily_allowance() {
    let harness = start_with("lapsed_replacements_per_day = 2\n").await;
    let mut alice = harness.member("alice").await;
    let mut bob = harness.member("bob").await;
    let (org, store, keys, mut head) = lapsed_store(&harness, &alice).await;
    let (other, other_store, other_keys, mut other_head) = lapsed_store(&harness, &bob).await;
    // A minute after midnight UTC, so the day does not end mid-test.
    let now = harness.state.now();
    harness.advance(i64::try_from(DAY - now % DAY + 60_000).unwrap());
    refresh(&harness, &mut alice).await;
    refresh(&harness, &mut bob).await;
    for _ in 0..2 {
        head.replace(&alice, org, store, &keys, "db")
            .await
            .ok::<Committed>();
    }
    let spent = head.replace(&alice, org, store, &keys, "db").await;
    spent.expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed_limit");
    assert_eq!(head.version, 3);
    // The allowance belongs to one organization.
    other_head
        .replace(&bob, other, other_store, &other_keys, "db")
        .await
        .ok::<Committed>();
    // The next day starts a new allowance.
    harness.advance(i64::try_from(DAY).unwrap());
    refresh(&harness, &mut alice).await;
    head.replace(&alice, org, store, &keys, "db")
        .await
        .ok::<Committed>();
    head.replace(&alice, org, store, &keys, "db")
        .await
        .ok::<Committed>();
    head.replace(&alice, org, store, &keys, "db")
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed_limit");
    let audit: Value = alice
        .client
        .get(&format!("/v1/orgs/{org}/audit"))
        .await
        .ok();
    let text = audit.to_string();
    assert!(text.contains("lapsed replacement"), "{text}");
    assert!(text.contains("lapsed: 2 replacements today"), "{text}");
}

#[tokio::test]
async fn a_lapsed_organization_without_an_allowance_replaces_nothing() {
    let harness = start_with("lapsed_replacements_per_day = 0\n").await;
    let alice = harness.member("alice").await;
    let (org, store, keys, mut head) = lapsed_store(&harness, &alice).await;
    head.replace(&alice, org, store, &keys, "db")
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed");
}

#[tokio::test]
async fn a_disabled_organization_replaces_nothing() {
    let harness = start().await;
    let mut alice = harness.member("alice").await;
    let (org, store, keys, mut head) = lapsed_store(&harness, &alice).await;
    harness.advance(i64::try_from(7 * DAY).unwrap());
    refresh(&harness, &mut alice).await;
    head.replace(&alice, org, store, &keys, "db")
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_disabled");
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
    let phone = harness.member("alice").await;
    phone.enroll(org).await.ok::<Value>();
    lapse(&harness, org).await;

    // A pending device is still refused.
    let refused = alice
        .client
        .delete(&format!("/v1/orgs/{org}/enrollments/{}", phone.record.id))
        .await;
    assert_eq!(refused.status, StatusCode::NO_CONTENT, "{}", refused.text());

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
    // The export: the log, the recovery bundle and the archive.
    let archive = alice.client.get(&format!("/v1/orgs/{org}/export")).await;
    assert!(
        archive.status.is_success(),
        "expected success, got {} {}",
        archive.status,
        archive.text()
    );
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

#[tokio::test]
async fn admins_read_the_plan_with_its_limits_and_what_is_used_of_them() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let read = || async { alice.client.get(&plan_path(org)).await.ok::<PlanView>() };

    let fresh = read().await;
    assert_eq!(fresh.plan.as_deref(), Some("team"));
    assert_eq!(fresh.status, Some(PlanStatus::Active));
    assert_eq!(fresh.phase, PlanPhase::Active);
    assert!(!fresh.unknown_plan);
    assert_eq!(
        fresh.limits,
        PlanLimits {
            seats: Some(2),
            devices_per_person: Some(2),
            stores: Some(1),
            storage_bytes: None,
        }
    );
    assert_eq!(
        (
            fresh.usage.seats,
            fresh.usage.stores,
            fresh.usage.storage_bytes
        ),
        (1, 0, 0)
    );
    assert_eq!(fresh.usage.devices_per_person.most, 1);

    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let key = CompositeKey::generate();
    let jwt = harness.workload_jwt("system:serviceaccount:ci:deployer", "pasejo-server", 300);
    let session: TokenResponse = harness.workload(&key, &jwt).await.ok();
    let machine = Member::new(harness.client(key, session));
    harness
        .join(&alice, &machine, org, RoleChange::Member)
        .await;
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
    let (_, _, committed, _) = store_with_secret(&alice, org).await;

    let used = read().await.usage;
    assert_eq!((used.seats, used.stores), (2, 1));
    assert_eq!(
        used.devices_per_person,
        DeviceUsage {
            most: 2,
            at_limit: vec![alice.user()],
        }
    );
    let stored: usize = committed
        .objects
        .iter()
        .map(|object| object.ciphertext.0.len())
        .sum();
    assert!(stored > 0);
    assert_eq!(used.storage_bytes, u64::try_from(stored).unwrap());

    alice
        .append(
            org,
            Body::DeviceRevoke {
                device: second.record.id,
            },
        )
        .await
        .ok::<Value>();
    let after = read().await.usage.devices_per_person;
    assert_eq!((after.most, after.at_limit), (1, Vec::new()));
}

#[tokio::test]
async fn only_admins_read_the_plan() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.member("bob").await;
    bob.client
        .get(&plan_path(org))
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");
    harness.join(&alice, &bob, org, RoleChange::Approver).await;
    bob.client
        .get(&plan_path(org))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn an_organization_without_a_plan_reads_as_active_and_unlimited() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let view: PlanView = alice.client.get(&plan_path(org)).await.ok();
    assert_eq!((view.plan, view.status, view.updated), (None, None, None));
    assert_eq!(view.phase, PlanPhase::Active);
    assert_eq!(view.limits, PlanLimits::default());
    assert_eq!(view.usage.seats, 1);
}

#[tokio::test]
async fn admins_of_a_lapsed_or_disabled_organization_still_read_its_plan() {
    let harness = start().await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    lapse(&harness, org).await;
    let lapsed: PlanView = alice.client.get(&plan_path(org)).await.ok();
    assert_eq!(lapsed.status, Some(PlanStatus::Lapsed));
    assert_eq!(lapsed.phase, PlanPhase::Lapsed);
    let at = lapsed.lapsed_at.unwrap();
    assert_eq!(lapsed.disabled_from, Some(at + 7 * DAY));
    assert_eq!(lapsed.deletable_from, Some(at + 30 * DAY));

    harness.advance(i64::try_from(7 * DAY).unwrap());
    refresh(&harness, &mut alice).await;
    alice
        .client
        .get(&format!("/v1/orgs/{org}/users"))
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_disabled");
    let disabled: PlanView = alice.client.get(&plan_path(org)).await.ok();
    assert_eq!(disabled.phase, PlanPhase::Disabled);
    assert_eq!(disabled.lapsed_at, Some(at));
}
