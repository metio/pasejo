// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paddle notifications against the real router: the signature check, the
//! subscription events from Paddle's documentation samples folded into
//! subscriptions and plan records in any order, attaching a subscription
//! to an organization, and an organization on an operator-set plan that no
//! subscription pays for.
//!
//! The samples under `crates/pasejo-server-core/tests/fixtures/paddle` are
//! reduced from the example payloads in Paddle's developer documentation,
//! not recordings of notifications a Paddle account sent.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Harness, Options, Reply};
use pasejo_protocol::Id;
use pasejo_protocol::log::Settings;
use pasejo_server::billing::attach;
use pasejo_server::plans::{delete_lapsed, set_plan, standing};
use pasejo_server_core::billing::SubscriptionStatus;
use pasejo_server_core::billing::paddle::{ACCOUNT_KEY, sign};
use pasejo_server_core::plans::{Limits, Phase, Status};
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::time::parse_rfc3339_micros;
use reqwest::StatusCode;
use serde_json::{Value, json};

const SECRET: &str = "pdl_ntfset_01testtesttesttesttesttestte_secretfortests";
const SUBSCRIPTION: &str = "sub_01hv8x29kz0t586xy6zn1a62ny";
const PATH: &str = "/v1/billing/paddle";

const CATALOG: &str = "[plans.catalog.team]
seats = 2
";

/// A complimentary plan with a team's limits and no Paddle price, and
/// deletion of lapsed organizations switched on, so a lapse would show.
const COMPLIMENTARY: &str = "[plans]
delete_lapsed = true
[plans.catalog.team]
seats = 2
[plans.catalog.complimentary]
seats = 10
devices_per_person = 5
stores = 50
storage_bytes = 1073741824
";

const COMPLIMENTARY_LIMITS: Limits = Limits {
    seats: Some(10),
    devices_per_person: Some(5),
    stores: Some(50),
    storage_bytes: Some(1_073_741_824),
};

async fn start() -> Harness {
    start_with_plans(CATALOG).await
}

async fn start_with_plans(plans: &str) -> Harness {
    let secrets = tempfile::tempdir().unwrap();
    let secret_file = secrets.path().join("paddle.key");
    std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();
    let harness = Harness::start_with(Options {
        extra: format!(
            "{plans}[billing.paddle]\nsecret_file = \"{}\"\n[billing.paddle.prices]\npri_01gsz8x8sawmvhz1pv30nge1ke = \"team\"\n",
            secret_file.display()
        ),
        ..Options::default()
    })
    .await;
    // The secret is read when the server starts.
    drop(secrets);
    harness
}

/// The notification of a documentation sample.
fn sample(name: &str) -> Value {
    let path = format!(
        "{}/../pasejo-server-core/tests/fixtures/paddle/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    fixture["notification"].clone()
}

/// The sample `name` with the checkout naming `account`.
fn bought_by(name: &str, account: Id) -> Value {
    let mut notification = sample(name);
    notification["data"]["custom_data"] = json!({ ACCOUNT_KEY: account.to_string() });
    notification
}

async fn post(harness: &Harness, path: &str, signature: Option<&str>, body: &[u8]) -> Reply {
    let mut request = harness
        .http
        .post(format!("{}{path}", harness.url))
        .header("content-type", "application/json")
        .body(body.to_vec());
    if let Some(signature) = signature {
        request = request.header("Paddle-Signature", signature);
    }
    Reply::from(request.send().await.unwrap()).await
}

/// Delivers `notification` signed now, as Paddle does.
async fn deliver(harness: &Harness, notification: &Value) -> Reply {
    let body = serde_json::to_vec(notification).unwrap();
    let signature = sign(SECRET.as_bytes(), harness.now() / 1_000, &body);
    post(harness, PATH, Some(&signature), &body).await
}

/// Delivers `notification` and expects Paddle to count it as delivered.
async fn delivered(harness: &Harness, notification: &Value) {
    let reply = deliver(harness, notification).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

fn millis_of(notification: &Value) -> u64 {
    parse_rfc3339_micros(notification["occurred_at"].as_str().unwrap()).unwrap() / 1_000
}

#[tokio::test]
async fn a_server_without_billing_serves_no_billing_endpoint() {
    let harness = Harness::start().await;
    let body = serde_json::to_vec(&sample("subscription.created")).unwrap();
    let signature = sign(SECRET.as_bytes(), harness.now() / 1_000, &body);
    post(&harness, PATH, Some(&signature), &body)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn unsigned_stale_and_forged_notifications_are_refused() {
    let harness = start().await;
    let body = serde_json::to_vec(&sample("subscription.created")).unwrap();
    let seconds = harness.now() / 1_000;
    post(&harness, PATH, None, &body)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    for signature in [
        String::from("garbage"),
        // The test clock follows real time, so the margins stay far outside
        // the five-second tolerance however long the requests take.
        sign(SECRET.as_bytes(), seconds - 60, &body),
        sign(SECRET.as_bytes(), seconds + 60, &body),
        sign(b"pdl_ntfset_another_destination", seconds, &body),
        sign(SECRET.as_bytes(), seconds, b"{}"),
    ] {
        post(&harness, PATH, Some(&signature), &body)
            .await
            .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    assert_eq!(
        harness
            .state
            .db
            .subscription("paddle", SUBSCRIPTION)
            .await
            .unwrap(),
        None
    );
    // The same body signed now passes.
    let signature = sign(SECRET.as_bytes(), seconds, &body);
    let reply = post(&harness, PATH, Some(&signature), &body).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    post(&harness, "/v1/billing/stripe", Some(&signature), &body)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn a_signed_body_that_is_no_paddle_notification_is_a_bad_request() {
    let harness = start().await;
    let mut notification = sample("subscription.created");
    notification["data"]["status"] = "expired".into();
    deliver(&harness, &notification)
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    let body = b"[]";
    let signature = sign(SECRET.as_bytes(), harness.now() / 1_000, body);
    post(&harness, PATH, Some(&signature), body)
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
}

#[tokio::test]
async fn transaction_events_are_acknowledged_without_storing_anything() {
    let harness = start().await;
    for name in [
        "transaction.completed",
        "transaction.past_due",
        "transaction.payment_failed",
    ] {
        let reply = deliver(&harness, &sample(name)).await;
        assert_eq!(reply.status, StatusCode::OK, "{name}: {}", reply.text());
    }
    assert_eq!(
        harness
            .state
            .db
            .subscription("paddle", SUBSCRIPTION)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_checkout_entitles_its_account_until_the_subscription_pays_for_an_organization() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let account = alice.user();
    for name in ["subscription.created", "subscription.activated"] {
        let reply = deliver(&harness, &bought_by(name, account)).await;
        assert_eq!(reply.status, StatusCode::OK, "{name}: {}", reply.text());
    }
    let bought = harness.state.db.subscriptions_of(account).await.unwrap();
    assert_eq!(bought.len(), 1);
    assert!(bought[0].may_found());
    assert_eq!(bought[0].plan, "team");
    assert_eq!(bought[0].seats, Some(10));

    let org = harness.org(&alice, Settings::default()).await;
    assert_eq!(harness.state.db.plan(org).await.unwrap(), None);
    let record = attach(&harness.state, org, "paddle", SUBSCRIPTION)
        .await
        .unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.seats, Some(10));
    assert_eq!(harness.state.db.plan(org).await.unwrap(), Some(record));
    let bought = harness.state.db.subscriptions_of(account).await.unwrap();
    assert!(!bought[0].may_found());
    assert_eq!(bought[0].org, Some(org));
    // The bought seats replace the catalog's two.
    let limits = standing(&harness.state, org).await.unwrap().limits;
    assert_eq!(limits.seats, Some(10));

    // A subscription pays for one organization only.
    let other = harness
        .org(&harness.member("bob").await, Settings::default())
        .await;
    assert!(
        attach(&harness.state, other, "paddle", SUBSCRIPTION)
            .await
            .is_err()
    );
    assert!(
        attach(&harness.state, org, "paddle", "sub_unknown")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn notifications_in_any_order_and_repeated_end_in_the_newest_state() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    let account = alice.user();
    delivered(&harness, &bought_by("subscription.created", account)).await;
    let org = harness.org(&alice, Settings::default()).await;
    attach(&harness.state, org, "paddle", SUBSCRIPTION)
        .await
        .unwrap();

    let canceled = sample("subscription.canceled");
    let updated = sample("subscription.updated");
    let activated = sample("subscription.activated");
    assert!(millis_of(&activated) < millis_of(&updated));
    assert!(millis_of(&updated) < millis_of(&canceled));
    // The cancellation arrives first, twice, then the older events.
    for notification in [&canceled, &canceled, &updated, &activated, &canceled] {
        let reply = deliver(&harness, notification).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    }
    let stored = harness
        .state
        .db
        .subscription("paddle", SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, SubscriptionStatus::Canceled);
    assert_eq!(stored.stamp.event, canceled["event_id"].as_str().unwrap());
    assert_eq!(stored.account, Some(account));
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&canceled)));
    // The cancelled subscription still lists the 20 seats of the update.
    assert_eq!(record.seats, Some(20));

    // The past_due sample occurred a month later and supersedes them all.
    let past_due = sample("subscription.past_due");
    assert!(millis_of(&past_due) > millis_of(&canceled));
    delivered(&harness, &past_due).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::PastDue);
    assert_eq!(record.lapsed_at, None);
    assert_eq!(record.seats, Some(10));
}

#[tokio::test]
async fn a_paused_subscription_lapses_its_organization_and_resuming_restores_it() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    let org = harness.org(&alice, Settings::default()).await;
    attach(&harness.state, org, "paddle", SUBSCRIPTION)
        .await
        .unwrap();
    let paused = sample("subscription.paused");
    delivered(&harness, &paused).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&paused)));
    delivered(&harness, &sample("subscription.resumed")).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.lapsed_at, None);
}

/// Founds an organization for `founder` and gives it the complimentary
/// plan, as an operator does with `pasejo-server plan set`.
async fn complimentary_org(harness: &Harness, founder: &common::Member) -> Id {
    let org = harness.org(founder, Settings::default()).await;
    let record = set_plan(
        &harness.state,
        org,
        Some("complimentary"),
        Some(Status::Active),
    )
    .await
    .unwrap();
    assert_eq!(record.plan, "complimentary");
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.seats, None);
    org
}

#[tokio::test]
async fn a_complimentary_organization_stays_active_within_its_catalog_limits_without_a_subscription()
 {
    let harness = start_with_plans(COMPLIMENTARY).await;
    let alice = harness.member("alice").await;
    let org = complimentary_org(&harness, &alice).await;
    let record = harness.state.db.plan(org).await.unwrap();

    // A year passes without any subscription.
    harness.advance(400 * 86_400_000);
    assert!(delete_lapsed(&harness.state).await.unwrap().is_empty());
    let now = standing(&harness.state, org).await.unwrap();
    assert_eq!(now.phase, Phase::Active);
    assert_eq!(now.limits, COMPLIMENTARY_LIMITS);
    assert_eq!(harness.state.db.plan(org).await.unwrap(), record);
    assert!(
        harness
            .state
            .db
            .subscriptions_of(alice.user())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn notifications_about_unattached_subscriptions_leave_a_complimentary_organization_alone() {
    let harness = start_with_plans(COMPLIMENTARY).await;
    let alice = harness.member("alice").await;
    let org = complimentary_org(&harness, &alice).await;
    let record = harness.state.db.plan(org).await.unwrap();

    // Its founder buys a subscription that pays for no organization, and
    // the subscription runs through every state, cancellation included.
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    for name in [
        "subscription.activated",
        "subscription.updated",
        "subscription.past_due",
        "subscription.paused",
        "subscription.canceled",
    ] {
        delivered(&harness, &sample(name)).await;
    }
    let stored = harness
        .state
        .db
        .subscription("paddle", SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, None);
    assert_eq!(harness.state.db.plan(org).await.unwrap(), record);
    let now = standing(&harness.state, org).await.unwrap();
    assert_eq!(now.phase, Phase::Active);
    assert_eq!(now.limits, COMPLIMENTARY_LIMITS);
}

#[tokio::test]
async fn attaching_a_subscription_is_the_only_way_billing_changes_a_complimentary_organization() {
    let harness = start_with_plans(COMPLIMENTARY).await;
    let alice = harness.member("alice").await;
    let org = complimentary_org(&harness, &alice).await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    assert_eq!(
        harness.state.db.plan(org).await.unwrap().unwrap().plan,
        "complimentary"
    );

    let record = attach(&harness.state, org, "paddle", SUBSCRIPTION)
        .await
        .unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.seats, Some(10));
    // From now on the subscription decides, a cancellation included.
    let canceled = sample("subscription.canceled");
    delivered(&harness, &canceled).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&canceled)));
}
