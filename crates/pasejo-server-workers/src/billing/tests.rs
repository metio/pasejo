// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use pasejo_server_core::plans::Status;

use super::*;
use crate::directory::tests::{migrated, open};
use crate::memory::{Memory, ready};
use crate::sql::{Connection, Row, Value};

const SECRET: &str = "pdl_ntfset_test_secret";
const PRICE: &str = "pri_01gsz8x8sawmvhz1pv30nge1ke";
const SUBSCRIPTION: &str = "sub_01hv8x29kz0t586xy6zn1a62ny";
/// When the notifications below are signed and received: within the
/// tolerance of the signatures, and later than every fixture's event.
const SECONDS: u64 = 1_800_000_000;
const NOW: Millis = SECONDS * 1_000;

fn config(api: bool) -> PaddleConfig {
    PaddleConfig::from_values(
        Some(SECRET.to_owned()),
        Some(&format!(r#"{{"{PRICE}":"team"}}"#)),
        api.then(|| "https://paddle.invalid/".to_owned()),
        api.then(|| "pdl_apikey_test".to_owned()),
    )
    .unwrap()
    .unwrap()
}

fn fixture(name: &str) -> serde_json::Value {
    let text = match name {
        "subscription.created" => include_str!(
            "../../../pasejo-server-core/tests/fixtures/paddle/subscription.created.json"
        ),
        "subscription.canceled" => include_str!(
            "../../../pasejo-server-core/tests/fixtures/paddle/subscription.canceled.json"
        ),
        "transaction.completed" => include_str!(
            "../../../pasejo-server-core/tests/fixtures/paddle/transaction.completed.json"
        ),
        "api.subscription" => {
            include_str!("../../../pasejo-server-core/tests/fixtures/paddle/api.subscription.json")
        }
        _ => unreachable!("no fixture {name}"),
    };
    serde_json::from_str(text).unwrap()
}

/// The notification of fixture `name`, bought by `account` when given.
fn notification(name: &str, account: Option<Id>) -> Vec<u8> {
    let mut body = fixture(name)["notification"].clone();
    if let Some(account) = account {
        body["data"]["custom_data"] = serde_json::json!({ "pasejo_account": account });
    }
    serde_json::to_vec(&body).unwrap()
}

fn signed(body: &[u8]) -> String {
    paddle::sign(SECRET.as_bytes(), SECONDS, body)
}

fn deliver<C: AsyncConnection>(
    directory: &DirectoryDatabase<C>,
    pusher: &Pushes,
    body: &[u8],
) -> ApiResult<Received> {
    let notification = read(&config(false), Some(&signed(body)), body, NOW)?;
    ready(receive(directory, pusher, "paddle", notification))
}

#[derive(Default)]
struct Pushes {
    pushed: RefCell<Vec<(Id, PlanRecord)>>,
    fail: bool,
}

impl Pusher for Pushes {
    async fn push(&self, org: Id, record: &PlanRecord) -> anyhow::Result<()> {
        if self.fail {
            anyhow::bail!("the object is unreachable");
        }
        self.pushed.borrow_mut().push((org, record.clone()));
        Ok(())
    }
}

/// Paddle's API, answering from the fixture with `status` and
/// `updated_at` as given, or failing.
struct Api {
    answer: Option<(String, String)>,
    asked: RefCell<Vec<String>>,
}

impl Api {
    fn answering(status: &str, updated_at: &str) -> Self {
        Self {
            answer: Some((status.to_owned(), updated_at.to_owned())),
            asked: RefCell::default(),
        }
    }
}

impl PaddleApi for Api {
    async fn subscription(&self, id: &str) -> anyhow::Result<Vec<u8>> {
        self.asked.borrow_mut().push(id.to_owned());
        let Some((status, updated_at)) = &self.answer else {
            anyhow::bail!("Paddle answered 500");
        };
        let mut answer = fixture("api.subscription")["answer"].clone();
        answer["data"]["status"] = serde_json::json!(status);
        answer["data"]["updated_at"] = serde_json::json!(updated_at);
        Ok(serde_json::to_vec(&answer).unwrap())
    }
}

/// A directory holding the fixture's subscription, bought by `account`
/// and attached to `org`.
fn attached(account: Id, org: Id) -> (DirectoryDatabase<Memory>, Pushes) {
    let directory = open();
    let pushes = Pushes::default();
    deliver(
        &directory,
        &pushes,
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    found(&directory, &pushes, account, org).unwrap().unwrap();
    (directory, pushes)
}

/// Founds `org` by `account` on an open service as the front does: claims
/// a subscription, then settles the plan record once the genesis is stored.
fn found<C: AsyncConnection>(
    directory: &DirectoryDatabase<C>,
    pushes: &Pushes,
    account: Id,
    org: Id,
) -> ApiResult<Option<PlanRecord>> {
    ready(async {
        let claim = claim_founding(directory, account, org, Admission::Open, false).await?;
        settle_founded(directory, pushes, &claim, org).await
    })
}

/// D1 behind its network hop: every statement waits for the executor once
/// before it runs, so concurrent requests interleave between statements as
/// they do in workerd.
struct Yielding(Memory);

impl AsyncConnection for Yielding {
    async fn exec(&self, sql: &str, params: Vec<Value>) -> anyhow::Result<Vec<Row>> {
        YieldOnce(false).await;
        Connection::exec(&self.0, sql, params)
    }
}

struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            context.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

/// A directory holding the fixture's subscription bought by `account` and
/// attached to no organization, whose statements interleave.
fn yielding(account: Id) -> DirectoryDatabase<Yielding> {
    let directory = DirectoryDatabase::new(Yielding(migrated()));
    deliver(
        &directory,
        &Pushes::default(),
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    directory
}

#[test]
fn billing_needs_a_secret_and_well_formed_settings() {
    assert!(
        PaddleConfig::from_values(None, None, None, None)
            .unwrap()
            .is_none()
    );
    assert!(
        PaddleConfig::from_values(Some(" ".into()), None, None, None)
            .unwrap()
            .is_none()
    );
    assert!(PaddleConfig::from_values(Some(SECRET.into()), Some("[]"), None, None).is_err());
    assert!(
        PaddleConfig::from_values(Some(SECRET.into()), None, Some("https://x".into()), None)
            .is_err()
    );
    assert!(config(false).api().is_none());
    assert_eq!(config(true).api().unwrap().url, "https://paddle.invalid");
    assert_eq!(provider_of("/v1/billing/paddle"), Some("paddle"));
    for path in ["/v1/billing/", "/v1/billing/paddle/x", "/v1/orgs"] {
        assert_eq!(provider_of(path), None, "{path}");
    }
    assert!(api_safe(SUBSCRIPTION));
    for id in ["", "sub/../x", "sub_1?x=1", "sub 1"] {
        assert!(!api_safe(id), "{id}");
    }
}

#[test]
fn a_notification_without_a_valid_signature_stores_nothing() {
    let directory = open();
    let body = notification("subscription.created", None);
    let config = config(false);
    for header in [
        None,
        Some("ts=1;h1=00"),
        Some(signed(b"another body").as_str()),
    ] {
        assert_eq!(
            read(&config, header, &body, NOW).unwrap_err().code,
            ErrorCode::Unauthorized
        );
    }
    let late = read(&config, Some(&signed(&body)), &body, NOW + 60_000);
    assert_eq!(late.unwrap_err().code, ErrorCode::Unauthorized);
    assert_eq!(
        ready(directory.subscription("paddle", SUBSCRIPTION)).unwrap(),
        None
    );
}

#[test]
fn a_buyer_founds_with_its_subscription_and_the_plan_follows_the_notifications() {
    let directory = open();
    let pushes = Pushes::default();
    let (account, org) = (Id::random(), Id::random());
    assert_eq!(
        deliver(
            &directory,
            &pushes,
            &notification("transaction.completed", None)
        )
        .unwrap(),
        Received::Ignored
    );
    let may_found =
        |admission| ready(may_found_by_subscription(&directory, account, admission)).unwrap();
    assert!(!may_found(Admission::Open));

    let created = notification("subscription.created", Some(account));
    let Received::Stored(stored) = deliver(&directory, &pushes, &created).unwrap() else {
        panic!("the subscription was not stored");
    };
    assert_eq!((stored.account, stored.org), (Some(account), None));
    assert_eq!(
        deliver(&directory, &pushes, &created).unwrap(),
        Received::Stale
    );
    assert!(pushes.pushed.borrow().is_empty());
    assert!(may_found(Admission::Open));
    assert!(!may_found(Admission::InviteOnly));

    let plan = found(&directory, &pushes, account, org).unwrap().unwrap();
    assert_eq!(
        (plan.plan.as_str(), plan.status, plan.seats),
        ("team", Status::Active, Some(10))
    );
    assert_eq!(*pushes.pushed.borrow(), vec![(org, plan.clone())]);
    assert_eq!(ready(directory.org_plan(org)).unwrap(), Some(plan));
    assert!(!may_found(Admission::Open));
    assert_eq!(
        found(&directory, &pushes, account, Id::random())
            .unwrap_err()
            .code,
        ErrorCode::Forbidden
    );

    let canceled = notification("subscription.canceled", None);
    deliver(&directory, &pushes, &canceled).unwrap();
    let (pushed_org, lapsed) = pushes.pushed.borrow().last().cloned().unwrap();
    assert_eq!((pushed_org, lapsed.status), (org, Status::Lapsed));
    assert_eq!(ready(directory.org_plan(org)).unwrap(), Some(lapsed));
    let kept = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert_eq!((kept.account, kept.org), (Some(account), Some(org)));
}

#[test]
fn a_failed_push_still_stores_the_notification() {
    let (account, org) = (Id::random(), Id::random());
    let (directory, _) = attached(account, org);
    let failing = Pushes {
        fail: true,
        ..Pushes::default()
    };
    let canceled = notification("subscription.canceled", None);
    assert!(matches!(
        deliver(&directory, &failing, &canceled).unwrap(),
        Received::Stored(_)
    ));
    assert_eq!(
        ready(directory.org_plan(org)).unwrap().unwrap().status,
        Status::Lapsed
    );
}

#[test]
fn the_reconciliation_folds_in_what_paddle_answers_and_pushes_every_plan_daily() {
    let (account, org) = (Id::random(), Id::random());
    let (directory, _) = attached(account, org);
    let config = config(true);
    let pushes = Pushes::default();
    let api = Api::answering("past_due", "2024-05-12T10:19:26.014Z");
    let run =
        |api: &Api, now| ready(reconcile_due(&directory, &config, api, &pushes, now, 10)).unwrap();

    let report = run(&api, NOW);
    assert_eq!((report.checked, report.changed), (1, 1), "{report:?}");
    assert!(report.failed.is_empty());
    assert_eq!(*api.asked.borrow(), vec![SUBSCRIPTION.to_owned()]);
    let (pushed_org, record) = pushes.pushed.borrow().last().cloned().unwrap();
    assert_eq!((pushed_org, record.status), (org, Status::PastDue));
    assert_eq!(
        ready(directory.org_plan(org)).unwrap(),
        Some(record.clone())
    );

    assert_eq!(run(&api, NOW + 1_000).checked, 0);
    let report = run(&api, NOW + RECONCILE_EVERY + 1);
    assert_eq!((report.checked, report.changed), (1, 0));
    assert_eq!(pushes.pushed.borrow().len(), 2);
    assert_eq!(pushes.pushed.borrow().last().unwrap().1, record);

    let failing = Api {
        answer: None,
        asked: RefCell::default(),
    };
    let report = run(&failing, NOW + 2 * RECONCILE_EVERY + 2);
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(run(&failing, NOW + 2 * RECONCILE_EVERY + 3).checked, 0);
}

#[test]
fn the_reconciliation_rewrites_a_plan_record_older_than_its_subscription() {
    let (account, org) = (Id::random(), Id::random());
    let (directory, _) = attached(account, org);
    let stored = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    let canceled = Subscription {
        status: pasejo_server_core::billing::SubscriptionStatus::Canceled,
        stamp: pasejo_server_core::billing::EventStamp {
            occurred_at: stored.stamp.occurred_at + 1_000_000,
            event: "evt_later".to_owned(),
        },
        ..stored.clone()
    };
    // The subscription is stored but the plan record is not, as when the
    // directory's second write fails.
    assert!(ready(directory.put_subscription(&canceled, Some(&stored.stamp), None)).unwrap());
    assert_eq!(
        ready(directory.org_plan(org)).unwrap().unwrap().status,
        Status::Active
    );
    let pushes = Pushes::default();
    let api = Api::answering("canceled", "2024-04-12T10:18:48.831Z");
    let report = ready(reconcile_due(
        &directory,
        &config(true),
        &api,
        &pushes,
        NOW,
        10,
    ))
    .unwrap();
    assert_eq!((report.checked, report.changed), (1, 0), "{report:?}");
    let record = ready(directory.org_plan(org)).unwrap().unwrap();
    assert_eq!(record.status, Status::Lapsed);
    assert_eq!(*pushes.pushed.borrow(), vec![(org, record)]);
}

#[test]
fn of_two_concurrent_foundings_on_one_subscription_only_one_claims_it() {
    let account = Id::random();
    let directory = yielding(account);
    let (first, second) = (Id::random(), Id::random());
    let (a, b) = ready(futures::future::join(
        claim_founding(&directory, account, first, Admission::Open, false),
        claim_founding(&directory, account, second, Admission::Open, false),
    ));
    let (winner, loser) = match (a, b) {
        (Ok(Claim::Claimed(claimed)), Err(refused)) => {
            assert_eq!(claimed.org, Some(first));
            (first, refused)
        }
        (Err(refused), Ok(Claim::Claimed(claimed))) => {
            assert_eq!(claimed.org, Some(second));
            (second, refused)
        }
        other => panic!("both or neither foundings claimed the subscription: {other:?}"),
    };
    assert_eq!(loser.code, ErrorCode::Forbidden);
    let stored = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, Some(winner));
}

#[test]
fn a_notification_racing_a_claim_keeps_the_subscription_attached() {
    let account = Id::random();
    let directory = yielding(account);
    let org = Id::random();
    let pushes = Pushes::default();
    let canceled = notification("subscription.canceled", None);
    let (claim, received) = ready(futures::future::join(
        claim_founding(&directory, account, org, Admission::Open, false),
        async {
            let notification = read(&config(false), Some(&signed(&canceled)), &canceled, NOW)?;
            receive(&directory, &pushes, "paddle", notification).await
        },
    ));
    let stored = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert!(matches!(received.unwrap(), Received::Stored(_)));
    match claim {
        Ok(Claim::Claimed(_)) => assert_eq!(stored.org, Some(org)),
        // The cancellation landed first, so nothing was free to claim.
        Err(refused) => {
            assert_eq!(refused.code, ErrorCode::Forbidden);
            assert_eq!(stored.org, None);
        }
        other => panic!("unexpected claim {other:?}"),
    }
    assert_eq!(
        stored.status,
        pasejo_server_core::billing::SubscriptionStatus::Canceled
    );
}

#[test]
fn a_stale_update_never_detaches_a_claimed_subscription() {
    let account = Id::random();
    let directory = open();
    deliver(
        &directory,
        &Pushes::default(),
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    let unclaimed = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert!(ready(directory.claim_subscription(&unclaimed, Id::random())).unwrap());
    assert!(!ready(directory.claim_subscription(&unclaimed, Id::random())).unwrap());
    let later = Subscription {
        stamp: pasejo_server_core::billing::EventStamp {
            occurred_at: unclaimed.stamp.occurred_at + 1,
            event: "evt_later".to_owned(),
        },
        ..unclaimed.clone()
    };
    assert!(!ready(directory.put_subscription(&later, Some(&unclaimed.stamp), None)).unwrap());
}

#[test]
fn a_refused_founding_releases_its_claim_and_a_repeated_one_keeps_it() {
    let account = Id::random();
    let directory = open();
    let pushes = Pushes::default();
    deliver(
        &directory,
        &pushes,
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    let org = Id::random();
    let claim = |org| {
        ready(claim_founding(
            &directory,
            account,
            org,
            Admission::Open,
            false,
        ))
    };

    let refused = claim(org).unwrap();
    assert!(matches!(refused, Claim::Claimed(_)));
    ready(release_claim(&directory, &refused)).unwrap();
    assert!(
        ready(may_found_by_subscription(
            &directory,
            account,
            Admission::Open
        ))
        .unwrap()
    );

    let first = claim(org).unwrap();
    let Claim::Claimed(claimed) = &first else {
        panic!("not claimed: {first:?}");
    };
    let repeated = claim(org).unwrap();
    assert_eq!(repeated, Claim::Held(claimed.clone()));
    ready(release_claim(&directory, &repeated)).unwrap();
    let plan = ready(settle_founded(&directory, &pushes, &repeated, org))
        .unwrap()
        .unwrap();
    assert_eq!(ready(directory.org_plan(org)).unwrap(), Some(plan));
    let stored = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert_eq!(stored.org, Some(org));
}

#[test]
fn a_granted_account_founds_without_a_subscription_and_others_need_one() {
    let account = Id::random();
    let directory = open();
    let claim = |admission, granted| {
        ready(claim_founding(
            &directory,
            account,
            Id::random(),
            admission,
            granted,
        ))
    };
    assert_eq!(claim(Admission::InviteOnly, true).unwrap(), Claim::Unpaid);
    assert_eq!(claim(Admission::Open, true).unwrap(), Claim::Unpaid);
    for admission in [Admission::Open, Admission::InviteOnly] {
        assert_eq!(
            claim(admission, false).unwrap_err().code,
            ErrorCode::Forbidden
        );
    }
    deliver(
        &directory,
        &Pushes::default(),
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    assert_eq!(
        claim(Admission::InviteOnly, false).unwrap_err().code,
        ErrorCode::Forbidden
    );
    assert!(matches!(
        claim(Admission::InviteOnly, true).unwrap(),
        Claim::Claimed(_)
    ));
}

/// The object may hold a genesis whose directory row was never written, so
/// the repeat has to reach it whatever the account may do by now.
#[test]
fn a_held_subscription_admits_the_repeat_of_its_founding_alone() {
    let account = Id::random();
    let directory = open();
    deliver(
        &directory,
        &Pushes::default(),
        &notification("subscription.created", Some(account)),
    )
    .unwrap();
    let org = Id::random();
    let claim = |org, admission| ready(claim_founding(&directory, account, org, admission, false));
    assert!(matches!(
        claim(org, Admission::Open).unwrap(),
        Claim::Claimed(_)
    ));
    let repeats = || {
        for admission in [Admission::Open, Admission::InviteOnly] {
            assert!(matches!(claim(org, admission).unwrap(), Claim::Held(_)));
            assert_eq!(
                claim(Id::random(), admission).unwrap_err().code,
                ErrorCode::Forbidden
            );
        }
    };
    repeats();
    deliver(
        &directory,
        &Pushes::default(),
        &notification("subscription.canceled", Some(account)),
    )
    .unwrap();
    let stored = ready(directory.subscription("paddle", SUBSCRIPTION))
        .unwrap()
        .unwrap();
    assert!(!stored.may_found());
    repeats();
}
