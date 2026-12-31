// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paddle notifications against the real router: the signature check, the
//! subscription events folded into subscriptions and plan records in any
//! order, attaching a subscription to an organization, and an organization
//! on an operator-set plan that no subscription pays for.
//!
//! The payloads are the fixtures under
//! `crates/pasejo-server-core/tests/fixtures/paddle`, signed here with a
//! secret of the tests. Identifiers, seats and links are read from them, and
//! a payload no single subscription produces is edited where it is used.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use common::{Harness, Options, Reply};
use pasejo_protocol::Id;
use pasejo_protocol::api::{BillingPortal, CreateOrg, Me, OrgCreation};
use pasejo_protocol::log::{RoleChange, Settings, genesis};
use pasejo_server::billing::attach;
use pasejo_server::plans::{delete_lapsed, set_plan, standing};
use pasejo_server_core::billing::SubscriptionStatus;
use pasejo_server_core::billing::paddle::{ACCOUNT_KEY, sign};
use pasejo_server_core::plans::{Limits, Phase, Status};
use pasejo_server_core::storage::Directory;
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::time::{parse_rfc3339_micros, rfc3339};
use reqwest::StatusCode;
use serde_json::{Value, json};

const SECRET: &str = "pdl_ntfset_01testtesttesttesttesttestte_secretfortests";
static SUBSCRIPTION: LazyLock<String> =
    LazyLock::new(|| text(&notification("subscription.created"), "/data/id"));
static PRICE: LazyLock<String> = LazyLock::new(|| {
    text(
        &notification("subscription.created"),
        "/data/items/0/price/id",
    )
});
const PATH: &str = "/v1/billing/paddle";

const CATALOG: &str = "[plans.catalog.team]
seats = 2
";

/// A plan with a team's limits that no Paddle price maps to, and
/// deletion of lapsed organizations switched on, so a lapse would show.
const MANUAL: &str = "[plans]
delete_lapsed = true
[plans.catalog.team]
seats = 2
[plans.catalog.manual]
seats = 10
devices_per_person = 5
stores = 50
storage_bytes = 1073741824
";

const MANUAL_LIMITS: Limits = Limits {
    seats: Some(10),
    devices_per_person: Some(5),
    stores: Some(50),
    storage_bytes: Some(1_073_741_824),
};

async fn start() -> Harness {
    start_with_plans(CATALOG).await
}

async fn start_with_plans(plans: &str) -> Harness {
    start_with_billing(plans, "").await
}

/// A server with `plans` and Paddle billing, `billing` appended after the
/// price table.
async fn start_with_billing(plans: &str, billing: &str) -> Harness {
    let secrets = tempfile::tempdir().unwrap();
    let secret_file = secrets.path().join("paddle.key");
    std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();
    let harness = Harness::start_with(Options {
        extra: format!(
            "{plans}[billing.paddle]\nsecret_file = \"{}\"\n[billing.paddle.prices]\n{} = \"team\"\n{billing}",
            secret_file.display(),
            *PRICE
        ),
        ..Options::default()
    })
    .await;
    // The secret is read when the server starts.
    drop(secrets);
    harness
}

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/../pasejo-server-core/tests/fixtures/paddle/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The notification of fixture `name`.
fn notification(name: &str) -> Value {
    fixture(name)["notification"].clone()
}

fn text(value: &Value, pointer: &str) -> String {
    value.pointer(pointer).unwrap().as_str().unwrap().to_owned()
}

/// The seats the subscription has in fixture `name`.
fn seats(name: &str) -> Option<u64> {
    let seats = notification(name)["data"]["items"][0]["quantity"].as_u64();
    assert!(seats.is_some(), "{name} names no quantity");
    seats
}

/// The notification `name` with the checkout naming `account`.
fn bought_by(name: &str, account: Id) -> Value {
    let mut notification = notification(name);
    notification["data"]["custom_data"] = json!({ ACCOUNT_KEY: account.to_string() });
    notification
}

/// The notification `name` edited to be about [`SUBSCRIPTION`], bought with
/// [`PRICE`], and to occur a second after `previous`.
fn following(previous: &Value, name: &str) -> Value {
    let mut notification = notification(name);
    notification["data"]["id"] = json!(*SUBSCRIPTION);
    notification["data"]["items"][0]["price"]["id"] = json!(*PRICE);
    notification["occurred_at"] = rfc3339(millis_of(previous) + 1_000).into();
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
    let body = serde_json::to_vec(&notification("subscription.created")).unwrap();
    let signature = sign(SECRET.as_bytes(), harness.now() / 1_000, &body);
    post(&harness, PATH, Some(&signature), &body)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn unsigned_stale_and_forged_notifications_are_refused() {
    let harness = start().await;
    let body = serde_json::to_vec(&notification("subscription.created")).unwrap();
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
            .subscription("paddle", &SUBSCRIPTION)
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
    let mut notification = notification("subscription.created");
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
        let reply = deliver(&harness, &notification(name)).await;
        assert_eq!(reply.status, StatusCode::OK, "{name}: {}", reply.text());
    }
    assert_eq!(
        harness
            .state
            .db
            .subscription("paddle", &SUBSCRIPTION)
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
    assert_eq!(bought[0].seats, seats("subscription.created"));

    // Founding claims the subscription for the new organization.
    let org = harness.org(&alice, Settings::default()).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.seats, seats("subscription.created"));
    assert_eq!(harness.state.db.plan(org).await.unwrap(), Some(record));
    let bought = harness.state.db.subscriptions_of(account).await.unwrap();
    assert!(!bought[0].may_found());
    assert_eq!(bought[0].org, Some(org));
    // The bought seats replace the catalog's two.
    let limits = standing(&harness.state, org).await.unwrap().limits;
    assert_eq!(limits.seats, seats("subscription.created"));

    // A subscription pays for one organization only.
    let other = harness
        .org(&harness.member("bob").await, Settings::default())
        .await;
    assert!(
        attach(&harness.state, other, "paddle", &SUBSCRIPTION)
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
    attach(&harness.state, org, "paddle", &SUBSCRIPTION)
        .await
        .unwrap();

    let canceled = notification("subscription.canceled");
    let updated = notification("subscription.updated");
    let mut activated = notification("subscription.activated");
    // An event without custom data keeps the account the checkout named.
    activated["data"]["custom_data"] = Value::Null;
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
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, SubscriptionStatus::Canceled);
    assert_eq!(stored.stamp.event, canceled["event_id"].as_str().unwrap());
    assert_eq!(stored.account, Some(account));
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&canceled)));
    // The cancelled subscription still lists the seats of the update.
    assert_eq!(record.seats, seats("subscription.updated"));
    assert_ne!(record.seats, seats("subscription.created"));

    // A later past_due supersedes them all.
    let past_due = following(&canceled, "subscription.past_due");
    delivered(&harness, &past_due).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::PastDue);
    assert_eq!(record.lapsed_at, None);
    assert_eq!(record.seats, seats("subscription.past_due"));
}

#[tokio::test]
async fn a_paused_subscription_lapses_its_organization_and_resuming_restores_it() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    let org = harness.org(&alice, Settings::default()).await;
    attach(&harness.state, org, "paddle", &SUBSCRIPTION)
        .await
        .unwrap();
    let paused = notification("subscription.paused");
    delivered(&harness, &paused).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&paused)));
    delivered(&harness, &notification("subscription.resumed")).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.lapsed_at, None);
}

/// Founds an organization for `founder` and gives it the plan no price
/// maps to, as an operator does with `pasejo-server plan set`.
async fn manual_org(harness: &Harness, founder: &common::Member) -> Id {
    let org = harness.org(founder, Settings::default()).await;
    let record = set_plan(&harness.state, org, Some("manual"), Some(Status::Active))
        .await
        .unwrap();
    assert_eq!(record.plan, "manual");
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.seats, None);
    org
}

#[tokio::test]
async fn a_manual_organization_stays_active_within_its_catalog_limits_without_a_subscription() {
    let harness = start_with_plans(MANUAL).await;
    let alice = harness.member("alice").await;
    let org = manual_org(&harness, &alice).await;
    let record = harness.state.db.plan(org).await.unwrap();

    // A year passes without any subscription.
    harness.advance(400 * 86_400_000);
    assert_eq!(
        delete_lapsed(&harness.state).await.unwrap(),
        Vec::<Id>::new()
    );
    let now = standing(&harness.state, org).await.unwrap();
    assert_eq!(now.phase, Phase::Active);
    assert_eq!(now.limits, MANUAL_LIMITS);
    assert_eq!(harness.state.db.plan(org).await.unwrap(), record);
}

#[tokio::test]
async fn notifications_about_unattached_subscriptions_leave_a_manual_organization_alone() {
    let harness = start_with_plans(MANUAL).await;
    let alice = harness.member("alice").await;
    let org = manual_org(&harness, &alice).await;
    let record = harness.state.db.plan(org).await.unwrap();

    // Its founder buys a subscription that pays for no organization, and
    // the subscription runs through every state, cancellation included.
    let mut last = bought_by("subscription.created", alice.user());
    delivered(&harness, &last).await;
    for name in [
        "subscription.activated",
        "subscription.updated",
        "subscription.past_due",
        "subscription.paused",
        "subscription.canceled",
    ] {
        last = following(&last, name);
        delivered(&harness, &last).await;
    }
    let stored = harness
        .state
        .db
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, None);
    assert_eq!(stored.status, SubscriptionStatus::Canceled);
    assert_eq!(harness.state.db.plan(org).await.unwrap(), record);
    let now = standing(&harness.state, org).await.unwrap();
    assert_eq!(now.phase, Phase::Active);
    assert_eq!(now.limits, MANUAL_LIMITS);
}

#[tokio::test]
async fn attaching_a_subscription_is_the_only_way_billing_changes_a_manual_organization() {
    let harness = start_with_plans(MANUAL).await;
    let alice = harness.member("alice").await;
    let org = manual_org(&harness, &alice).await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    assert_eq!(
        harness.state.db.plan(org).await.unwrap().unwrap().plan,
        "manual"
    );

    let record = attach(&harness.state, org, "paddle", &SUBSCRIPTION)
        .await
        .unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.seats, seats("subscription.created"));
    // From now on the subscription decides, a cancellation included.
    let canceled = notification("subscription.canceled");
    delivered(&harness, &canceled).await;
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(record.lapsed_at, Some(millis_of(&canceled)));
}

/// A server where nobody founds an organization without a subscription,
/// and founding without one is capped at none per account.
const CLOSED: &str = "[orgs]
creation = \"nobody\"
[plans]
orgs_per_account = 0
[plans.catalog.team]
seats = 2
";

/// The `POST /v1/orgs` body of a genesis naming `founder` as founder of
/// `org`, signed with `signer`'s key.
fn founding(
    harness: &Harness,
    org: Id,
    founder: &common::Member,
    signer: &common::Member,
) -> CreateOrg {
    CreateOrg {
        genesis: genesis(
            org,
            "Paid",
            founder.record.clone(),
            Settings::default(),
            harness.now(),
            &signer.client.key,
        )
        .unwrap(),
    }
}

async fn org_creation(member: &common::Member) -> Option<OrgCreation> {
    let me: Me = member.client.get("/v1/me").await.ok();
    me.org_creation
}

#[tokio::test]
async fn a_paid_subscription_founds_one_organization_and_pays_for_it() {
    let harness = start_with_plans(CLOSED).await;
    let alice = harness.member("alice").await;
    assert_eq!(org_creation(&alice).await, Some(OrgCreation::Forbidden));
    alice
        .client
        .post(
            "/v1/orgs",
            &founding(&harness, Id::random(), &alice, &alice),
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    for name in ["subscription.created", "subscription.activated"] {
        delivered(&harness, &bought_by(name, alice.user())).await;
    }
    assert_eq!(org_creation(&alice).await, Some(OrgCreation::Allowed));
    // Neither `[orgs]` nor `orgs_per_account` holds back a paid founding.
    let org = harness.org(&alice, Settings::default()).await;
    let stored = harness
        .state
        .db
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, Some(org));
    let record = harness.state.db.plan(org).await.unwrap().unwrap();
    assert_eq!(record.plan, "team");
    assert_eq!(record.status, Status::Active);
    assert_eq!(record.seats, seats("subscription.created"));
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    assert!(events.iter().any(|event| event.action == "plan.set"));

    // The subscription pays for that organization only.
    assert_eq!(org_creation(&alice).await, Some(OrgCreation::Forbidden));
    alice
        .client
        .post(
            "/v1/orgs",
            &founding(&harness, Id::random(), &alice, &alice),
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn two_concurrent_foundings_share_no_subscription() {
    let harness = start_with_plans(CLOSED).await;
    let alice = harness.member("alice").await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    let first = founding(&harness, Id::random(), &alice, &alice);
    let second = founding(&harness, Id::random(), &alice, &alice);
    let (first, second) = tokio::join!(
        alice.client.post("/v1/orgs", &first),
        alice.client.post("/v1/orgs", &second)
    );
    let mut statuses = [first.status, second.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::CREATED, StatusCode::FORBIDDEN]);
    assert_eq!(harness.state.db.orgs().await.unwrap().len(), 1);
}

#[tokio::test]
async fn a_refused_founding_releases_the_subscription_it_claimed() {
    let harness = start_with_plans(CLOSED).await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    // A readable genesis naming bob, which the founding refuses after the
    // subscription was claimed for its organization.
    alice
        .client
        .post("/v1/orgs", &founding(&harness, Id::random(), &bob, &alice))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let stored = harness
        .state
        .db
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert!(stored.may_found(), "{stored:?}");
    let org = harness.org(&alice, Settings::default()).await;
    assert!(harness.state.db.plan(org).await.unwrap().is_some());
}

#[tokio::test]
async fn a_notification_never_detaches_a_claimed_subscription() {
    let harness = start().await;
    let alice = harness.member("alice").await;
    delivered(&harness, &bought_by("subscription.created", alice.user())).await;
    let unclaimed = harness
        .state
        .db
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    let org = Id::random();
    assert!(
        harness
            .state
            .db
            .claim_subscription(&unclaimed, org)
            .await
            .unwrap()
    );
    // A second claim of the copy read before the first fails.
    assert!(
        !harness
            .state
            .db
            .claim_subscription(&unclaimed, Id::random())
            .await
            .unwrap()
    );
    // A write of that copy, as a notification folded in meanwhile would
    // store it, leaves the claim in place.
    assert!(
        !harness
            .state
            .db
            .put_subscription(&unclaimed, Some(&unclaimed.stamp), None)
            .await
            .unwrap()
    );
    let stored = harness
        .state
        .db
        .subscription("paddle", &SUBSCRIPTION)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, Some(org));
    assert!(
        harness
            .state
            .db
            .release_subscription(&stored)
            .await
            .unwrap()
    );
    assert!(
        harness
            .state
            .db
            .subscription("paddle", &SUBSCRIPTION)
            .await
            .unwrap()
            .unwrap()
            .may_found()
    );
}

fn checkout() -> String {
    format!(
        "[billing.paddle.checkout]\nclient_token = \"test_not_a_real_client_token\"\nprice = \"{}\"\n",
        *PRICE
    )
}

async fn get_page(harness: &Harness, path: &str) -> reqwest::Response {
    harness
        .http
        .get(format!("{}{path}", harness.url))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn the_checkout_page_opens_paddle_for_a_known_account() {
    let harness = start_with_billing(CLOSED, &checkout()).await;
    let info: pasejo_protocol::api::ServerInfo =
        get_page(&harness, "/v1/server").await.json().await.unwrap();
    assert!(info.checkout);
    let alice = harness.member("alice").await;

    let page = get_page(&harness, &format!("/checkout?account={}", alice.user())).await;
    assert_eq!(page.status(), StatusCode::OK);
    let headers = page.headers().clone();
    assert_eq!(
        headers["content-security-policy"],
        pasejo_server_core::pages::CHECKOUT_CSP
    );
    assert_eq!(headers["referrer-policy"], "strict-origin");
    let body = page.text().await.unwrap();
    for attribute in [
        "src=\"/console/js/checkout-main.js\"".to_owned(),
        "data-provider=\"paddle\"".to_owned(),
        "data-token=\"test_not_a_real_client_token\"".to_owned(),
        "data-sandbox=\"true\"".to_owned(),
        format!("data-price=\"{}\"", *PRICE),
        format!("data-account=\"{}\"", alice.user()),
        format!("data-custom-key=\"{ACCOUNT_KEY}\""),
    ] {
        assert!(body.contains(&attribute), "{attribute} missing from {body}");
    }

    for (path, status) in [
        ("/checkout".to_owned(), StatusCode::BAD_REQUEST),
        (
            "/checkout?account=nonsense".to_owned(),
            StatusCode::BAD_REQUEST,
        ),
        (
            format!("/checkout?account={}", Id::random()),
            StatusCode::NOT_FOUND,
        ),
    ] {
        assert_eq!(get_page(&harness, &path).await.status(), status, "{path}");
    }
}

#[tokio::test]
async fn a_server_without_a_checkout_sells_nothing() {
    let harness = start().await;
    let info: pasejo_protocol::api::ServerInfo =
        get_page(&harness, "/v1/server").await.json().await.unwrap();
    assert!(!info.checkout);
    let alice = harness.member("alice").await;
    let page = get_page(&harness, &format!("/checkout?account={}", alice.user())).await;
    assert_eq!(page.status(), StatusCode::NOT_FOUND);
}

const API_KEY: &str = "pdl_sdbx_apikey_01testtesttesttesttesttestte_portalkeyfortests";

/// A request the Paddle stand-in received: path, `Authorization` header and
/// body.
type Received = (String, Option<String>, Value);

/// A stand-in for Paddle's API that answers portal session requests with
/// the fixture, or with `status` when it is not `201`.
struct PaddleApi {
    url: String,
    received: Arc<Mutex<Vec<Received>>>,
    status: Arc<AtomicU16>,
}

impl PaddleApi {
    async fn start() -> Self {
        let received = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(201));
        let answer = fixture("api.portal-session")["answer"].clone();
        let app = axum::Router::new().route(
            "/customers/{customer}/portal-sessions",
            axum::routing::post({
                let received = received.clone();
                let status = status.clone();
                move |uri: axum::http::Uri,
                      headers: axum::http::HeaderMap,
                      axum::Json(body): axum::Json<Value>| {
                    let received = received.clone();
                    let status = status.clone();
                    let answer = answer.clone();
                    async move {
                        received.lock().unwrap().push((
                            uri.path().to_owned(),
                            headers
                                .get("authorization")
                                .map(|value| value.to_str().unwrap().to_owned()),
                            body,
                        ));
                        let status =
                            axum::http::StatusCode::from_u16(status.load(Ordering::SeqCst))
                                .unwrap();
                        (status, axum::Json(answer))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            received,
            status,
        }
    }

    fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// A server whose Paddle API is `api`, keeping the key file until it read
/// it.
async fn start_with_portal(plans: &str, api: &PaddleApi) -> Harness {
    let keys = tempfile::tempdir().unwrap();
    let key_file = keys.path().join("paddle-api.key");
    std::fs::write(&key_file, format!("{API_KEY}\n")).unwrap();
    let harness = start_with_billing(
        plans,
        &format!(
            "[billing.paddle.api]\nurl = \"{}\"\nkey_file = \"{}\"\n",
            api.url,
            key_file.display()
        ),
    )
    .await;
    drop(keys);
    harness
}

/// An organization `founder` founded and the fixtures' subscription pays for.
async fn billed_org(harness: &Harness, founder: &common::Member) -> Id {
    delivered(harness, &bought_by("subscription.created", founder.user())).await;
    let org = harness.org(founder, Settings::default()).await;
    attach(&harness.state, org, "paddle", &SUBSCRIPTION)
        .await
        .unwrap();
    org
}

fn portal_path(org: Id) -> String {
    format!("/v1/orgs/{org}/billing/portal")
}

#[tokio::test]
async fn an_admin_opens_the_customer_portal_of_the_subscription_paying_for_the_organization() {
    let api = PaddleApi::start().await;
    let harness = start_with_portal(CATALOG, &api).await;
    let info: pasejo_protocol::api::ServerInfo =
        get_page(&harness, "/v1/server").await.json().await.unwrap();
    assert!(info.billing_portal);
    let alice = harness.member("alice").await;
    let org = billed_org(&harness, &alice).await;

    let portal: BillingPortal = alice.client.post_empty(&portal_path(org)).await.ok();
    let urls = &fixture("api.portal-session")["answer"]["data"]["urls"];
    assert_eq!(portal.overview, text(urls, "/general/overview"));
    let links = portal.subscription.unwrap();
    let expected = &urls["subscriptions"][0];
    assert_eq!(links.cancel, text(expected, "/cancel_subscription"));
    assert_eq!(
        links.update_payment_method,
        text(expected, "/update_subscription_payment_method")
    );
    assert_eq!(links.view, text(expected, "/view_subscription"));

    let customer = text(&notification("subscription.created"), "/data/customer_id");
    assert_eq!(
        api.received(),
        vec![(
            format!("/customers/{customer}/portal-sessions"),
            Some(format!("Bearer {API_KEY}")),
            json!({ "subscription_ids": [*SUBSCRIPTION] }),
        )]
    );
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    let event = events
        .iter()
        .find(|event| event.action == "billing.portal")
        .unwrap();
    assert_eq!(event.detail, Some(format!("paddle {}", *SUBSCRIPTION)));
    // The links sign the customer in, so the chain never holds them.
    assert!(
        events
            .iter()
            .all(|event| { !event.detail.as_deref().unwrap_or_default().contains("://") })
    );
}

#[tokio::test]
async fn only_admins_open_the_customer_portal() {
    let api = PaddleApi::start().await;
    let harness = start_with_portal(CATALOG, &api).await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = billed_org(&harness, &alice).await;
    // One bought seat would admit nobody besides the founder.
    delivered(&harness, &bought_by("subscription.updated", alice.user())).await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;

    bob.client
        .post_empty(&portal_path(org))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let mallory = harness.member("mallory").await;
    let refused = mallory.client.post_empty(&portal_path(org)).await;
    assert!(refused.status.is_client_error(), "{}", refused.text());
    assert_eq!(api.received(), Vec::new());
}

#[tokio::test]
async fn an_organization_no_subscription_pays_for_has_no_customer_portal() {
    let api = PaddleApi::start().await;
    let harness = start_with_portal(CATALOG, &api).await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    // Another account's subscription pays for no organization.
    let bob = harness.member("bob").await;
    delivered(&harness, &bought_by("subscription.created", bob.user())).await;
    alice
        .client
        .post_empty(&portal_path(org))
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    assert_eq!(api.received(), Vec::new());
}

#[tokio::test]
async fn a_server_without_the_paddle_api_opens_no_customer_portal() {
    let harness = start().await;
    let info: pasejo_protocol::api::ServerInfo =
        get_page(&harness, "/v1/server").await.json().await.unwrap();
    assert!(!info.billing_portal);
    let alice = harness.member("alice").await;
    let org = billed_org(&harness, &alice).await;
    alice
        .client
        .post_empty(&portal_path(org))
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn a_failing_paddle_answers_unavailable_and_records_nothing() {
    let api = PaddleApi::start().await;
    let harness = start_with_portal(CATALOG, &api).await;
    let alice = harness.member("alice").await;
    let org = billed_org(&harness, &alice).await;
    for status in [500, 403, 200] {
        api.status.store(status, Ordering::SeqCst);
        alice
            .client
            .post_empty(&portal_path(org))
            .await
            .expect(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    }
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    assert!(events.iter().all(|event| event.action != "billing.portal"));
}

#[tokio::test]
async fn a_lapsed_and_a_disabled_organization_still_reach_the_customer_portal() {
    let api = PaddleApi::start().await;
    let harness = start_with_portal(CATALOG, &api).await;
    let alice = harness.member("alice").await;
    let org = billed_org(&harness, &alice).await;
    // The operator marks it lapsed now, so the lapse clock starts today.
    set_plan(&harness.state, org, None, Some(Status::Lapsed))
        .await
        .unwrap();
    assert_eq!(
        standing(&harness.state, org).await.unwrap().phase,
        Phase::Lapsed
    );
    alice
        .client
        .post_empty(&portal_path(org))
        .await
        .ok::<BillingPortal>();

    // Eight days later; the record is moved back rather than the clock, so
    // the session outlives the lapse.
    let mut record = harness.state.db.plan(org).await.unwrap().unwrap();
    record.lapsed_at = record.lapsed_at.map(|at| at - 8 * 86_400_000);
    harness.state.db.put_plan(org, &record).await.unwrap();
    assert_eq!(
        standing(&harness.state, org).await.unwrap().phase,
        Phase::Disabled
    );
    alice
        .client
        .post_empty(&portal_path(org))
        .await
        .ok::<BillingPortal>();
    // Anything but the export and the portal stays refused.
    alice
        .client
        .get(&format!("/v1/orgs/{org}/audit"))
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_disabled");
    assert_eq!(api.received().len(), 2);
}
