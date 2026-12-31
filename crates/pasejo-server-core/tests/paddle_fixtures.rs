// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Paddle fixtures under `tests/fixtures/paddle`: what they may hold,
//! and how recordings of a Paddle sandbox become fixtures.
//!
//! [`redact`] is the only way from a raw answer to a fixture, and every
//! fixture has to be its own redaction, so a field outside the allowlist
//! fails here whoever wrote the file.
//!
//! `PASEJO_PADDLE_RECORDINGS=<dir>` rewrites the fixtures from raw answers
//! of Paddle's sandbox API before checking them. The directory stays outside
//! the repository and holds every page of `GET /notifications` as
//! `notifications-*.json`, the answer of `GET /subscriptions/{id}` as
//! `api.subscription.json` and the answer of
//! `POST /customers/{id}/portal-sessions` as `api.portal-session.json`. The
//! recorded run needs three subscriptions:
//!
//! - The main one: a declined card, then a paid checkout of one seat, a change
//!   to 20 seats (now both API answers are saved), a pause, a resumption and a
//!   cancellation.
//! - One bought with a trial.
//! - One whose renewal fails. Without it, the two `past_due` fixtures stay as
//!   they are.
//!
//! `subscription.imported` comes from a migration to Paddle and never from
//! a checkout, so it is always a documentation sample.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use pasejo_server_core::billing::paddle::ACCOUNT_KEY;
use serde_json::{Map, Value, json};
use url::Url;

/// The event the main subscription is recognized by.
const CANCELED: &str = "subscription.canceled";
const IMPORTED: &str = "subscription.imported";
/// The events of the main subscription, in the order the run causes them.
const MAIN: [&str; 6] = [
    "subscription.created",
    "subscription.activated",
    "subscription.updated",
    "subscription.paused",
    "subscription.resumed",
    CANCELED,
];
const COMPLETED: &str = "transaction.completed";
const TRIALING: &str = "subscription.trialing";
const PAYMENT_FAILED: &str = "transaction.payment_failed";
const PAST_DUE: [&str; 2] = ["subscription.past_due", "transaction.past_due"];
const API_SUBSCRIPTION: &str = "api.subscription";
const API_PORTAL: &str = "api.portal-session";

/// The account every redacted payload names in its custom data.
const ACCOUNT: &str = "00000000000000000000000000000001";
const PORTAL_PATH: &str = "/cpl_placeholder";
const PORTAL_TOKEN: &str = "pga_placeholder";

type Checked<T> = Result<T, String>;

/// What a fixture keeps of a value.
enum Keep {
    /// A number, a boolean, `null` or an identifier-like string; an object
    /// becomes `null`.
    Scalar,
    /// The named fields of an object.
    Fields(Vec<(&'static str, Self)>),
    /// Every element of an array.
    Each(Box<Self>),
    /// Custom data, reduced to the account under a fixed identifier.
    Account,
    /// A link into the customer portal without what signs a customer in.
    PortalLink,
}

fn scalars(names: &'static str) -> Vec<(&'static str, Keep)> {
    names
        .split_whitespace()
        .map(|name| (name, Keep::Scalar))
        .collect()
}

fn fields<const N: usize>(names: &'static str, nested: [(&'static str, Keep); N]) -> Keep {
    let mut kept = scalars(names);
    kept.extend(nested);
    Keep::Fields(kept)
}

fn each(keep: Keep) -> Keep {
    Keep::Each(Box::new(keep))
}

fn subscription() -> Keep {
    let period = || fields("starts_at ends_at", []);
    let cycle = || fields("interval frequency", []);
    let price = fields(
        "id product_id type status tax_mode custom_data import_meta",
        [
            ("billing_cycle", cycle()),
            (
                "trial_period",
                fields("interval frequency requires_payment_method", []),
            ),
            ("unit_price", fields("amount currency_code", [])),
            ("quantity", fields("minimum maximum", [])),
        ],
    );
    let item = fields(
        "status quantity recurring created_at updated_at next_billed_at previously_billed_at",
        [
            ("trial_dates", period()),
            ("price", price),
            ("product", fields("id type status tax_category", [])),
        ],
    );
    let consent = fields(
        "id requirement status created_at granted_at voided_at",
        [("consent_period", period())],
    );
    fields(
        "id status customer_id address_id business_id transaction_id currency_code created_at \
         updated_at started_at first_billed_at next_billed_at paused_at canceled_at discount \
         collection_mode billing_details scheduled_change",
        [
            ("current_billing_period", period()),
            ("billing_cycle", cycle()),
            ("custom_data", Keep::Account),
            ("import_meta", fields("external_id imported_from", [])),
            ("consent_requirements", each(consent)),
            ("items", each(item)),
        ],
    )
}

fn transaction() -> Keep {
    fields(
        "id origin status billed_at address_id created_at invoice_id updated_at revised_at \
         business_id customer_id discount_id currency_code billing_period invoice_number \
         billing_details collection_mode subscription_id",
        [("custom_data", Keep::Account)],
    )
}

fn portal_session() -> Keep {
    let links = Keep::Fields(vec![
        ("id", Keep::Scalar),
        ("cancel_subscription", Keep::PortalLink),
        ("update_subscription_payment_method", Keep::PortalLink),
        ("view_subscription", Keep::PortalLink),
    ]);
    let general = Keep::Fields(vec![("overview", Keep::PortalLink)]);
    let urls = Keep::Fields(vec![("general", general), ("subscriptions", each(links))]);
    fields("id customer_id created_at", [("urls", urls)])
}

/// What the fixture `name` keeps of its notification or answer.
fn kept(name: &str) -> Keep {
    let answer = |data| Keep::Fields(vec![("data", data), ("meta", fields("request_id", []))]);
    match name {
        API_SUBSCRIPTION => answer(subscription()),
        API_PORTAL => answer(portal_session()),
        event => fields(
            "event_id event_type occurred_at notification_id",
            [(
                "data",
                if event.starts_with("transaction.") {
                    transaction()
                } else {
                    subscription()
                },
            )],
        ),
    }
}

/// Whether `text` reads as an identifier, a time, an enumeration or an
/// amount. Names, addresses and links hold characters outside this set.
fn is_plain(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.:+-".contains(&byte))
}

/// `value` reduced to what `keep` allows, adding the paths left out to
/// `dropped`.
///
/// Errors name the path and never the value, since a value that is refused
/// may be personal data.
fn redact(
    value: &Value,
    keep: &Keep,
    path: &str,
    dropped: &mut BTreeSet<String>,
) -> Checked<Value> {
    match (keep, value) {
        (_, Value::Null) => Ok(Value::Null),
        (Keep::Scalar, Value::Object(_)) => {
            dropped.insert(path.to_owned());
            Ok(Value::Null)
        }
        (Keep::Scalar, Value::Bool(_) | Value::Number(_)) => Ok(value.clone()),
        (Keep::Scalar, Value::String(text)) if is_plain(text) => Ok(value.clone()),
        (Keep::Fields(fields), Value::Object(object)) => {
            let mut kept = Map::new();
            for (name, value) in object {
                let path = format!("{path}.{name}");
                match fields.iter().find(|(field, _)| field == name) {
                    Some((_, keep)) => {
                        kept.insert(name.clone(), redact(value, keep, &path, dropped)?);
                    }
                    None => {
                        dropped.insert(path);
                    }
                }
            }
            Ok(Value::Object(kept))
        }
        (Keep::Each(keep), Value::Array(values)) => values
            .iter()
            .map(|value| redact(value, keep, &format!("{path}[]"), dropped))
            .collect(),
        (Keep::Account, Value::Object(object)) => {
            let mut kept = Map::new();
            for name in object.keys() {
                if name == ACCOUNT_KEY {
                    kept.insert(name.clone(), ACCOUNT.into());
                } else {
                    dropped.insert(format!("{path}.{name}"));
                }
            }
            Ok(Value::Object(kept))
        }
        (Keep::PortalLink, Value::String(link)) => portal_link(link, path, dropped).map(Into::into),
        _ => Err(format!("{path} holds a value a fixture must not carry")),
    }
}

fn portal_link(link: &str, path: &str, dropped: &mut BTreeSet<String>) -> Checked<String> {
    let refused = || format!("{path} holds a link a fixture must not carry");
    let url = Url::parse(link).map_err(|_| refused())?;
    let host = url
        .host_str()
        .filter(|host| host.ends_with(".paddle.com"))
        .ok_or_else(refused)?;
    let mut query = Vec::new();
    for (name, value) in url.query_pairs() {
        match name.as_ref() {
            "action" | "subscription_id" if is_plain(&value) => {
                query.push(format!("{name}={value}"));
            }
            "action" | "subscription_id" => return Err(refused()),
            "token" => query.push(format!("token={PORTAL_TOKEN}")),
            _ => {
                dropped.insert(format!("{path}?{name}"));
            }
        }
    }
    let query = if query.is_empty() {
        String::new()
    } else {
        format!("?{}", query.join("&"))
    };
    Ok(format!("{}://{host}{PORTAL_PATH}{query}", url.scheme()))
}

/// The key a fixture holds its payload under.
fn payload_key(name: &str) -> &'static str {
    if name.starts_with("api.") {
        "answer"
    } else {
        "notification"
    }
}

fn text<'a>(value: &'a Value, pointer: &str) -> Checked<&'a str> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("a payload has no {pointer}"))
}

/// The subscription a notification is about.
fn subject(notification: &Value) -> Option<&str> {
    let data = &notification["data"];
    match notification["event_type"].as_str()? {
        kind if kind.starts_with("transaction.") => data["subscription_id"].as_str(),
        _ => data["id"].as_str(),
    }
}

fn ensure(holds: bool, otherwise: &str) -> Checked<()> {
    if holds {
        Ok(())
    } else {
        Err(otherwise.to_owned())
    }
}

/// The payloads of the raw `pages` of `GET /notifications` the fixtures
/// need, by fixture name.
fn select(pages: &[Value]) -> Checked<BTreeMap<String, Value>> {
    // An event reaches every notification destination under one identifier.
    let mut events = BTreeMap::new();
    for element in pages.iter().filter_map(|page| page["data"].as_array()) {
        for notification in element.iter().filter(|one| one["origin"] == "event") {
            let payload = &notification["payload"];
            let order = (text(payload, "/occurred_at")?, text(payload, "/event_id")?);
            events.insert(order, payload);
        }
    }
    let of = |kind: &str| -> Vec<&Value> {
        events
            .values()
            .copied()
            .filter(|event| event["event_type"] == kind)
            .collect()
    };
    let one = |kind: &str, found: Vec<&Value>, scenario: &str| match found[..] {
        [event] => Ok(event.clone()),
        _ => Err(format!(
            "{scenario}: {} {kind} events instead of one",
            found.len()
        )),
    };

    let canceled = one(CANCELED, of(CANCELED), "the cancellation")?;
    let main = subject(&canceled);
    let of_main = |kind: &str| -> Vec<&Value> {
        of(kind)
            .into_iter()
            .filter(|event| subject(event) == main)
            .collect()
    };
    let mut selected = BTreeMap::new();
    for kind in MAIN.into_iter().filter(|kind| *kind != MAIN[2]) {
        let event = one(kind, of_main(kind), "the main subscription")?;
        selected.insert(kind.to_owned(), event);
    }
    let paused = text(&selected[MAIN[3]], "/occurred_at")?.to_owned();
    // Paddle may report the pause itself as an update too.
    let updated = of_main(MAIN[2])
        .into_iter()
        .rfind(|event| {
            event["occurred_at"].as_str() < Some(&paused) && event["data"]["status"] == "active"
        })
        .ok_or("the main subscription: no update before the pause")?;
    selected.insert(MAIN[2].to_owned(), updated.clone());
    let completed = of_main(COMPLETED);
    let completed = completed
        .first()
        .ok_or("the main subscription: no completed transaction")?;
    selected.insert(COMPLETED.to_owned(), (*completed).clone());
    selected.insert(
        TRIALING.to_owned(),
        one(TRIALING, of(TRIALING), "the trial")?,
    );
    let failed = of(PAYMENT_FAILED);
    let failed = failed
        .first()
        .ok_or("the declined card: no failed payment")?;
    selected.insert(PAYMENT_FAILED.to_owned(), (*failed).clone());
    for kind in PAST_DUE {
        // Paddle retries a failed renewal, so one subscription may repeat.
        if let Some(event) = of(kind).first() {
            selected.insert(kind.to_owned(), (*event).clone());
        }
    }
    Ok(selected)
}

/// Checks that `recordings`, payloads by fixture name, are of one run and
/// hold what the test suites rely on.
fn check_run(recordings: &BTreeMap<String, Value>) -> Checked<()> {
    ensure(
        !recordings.contains_key(IMPORTED),
        "no checkout produces subscription.imported",
    )?;
    let get = |name: &str| {
        recordings
            .get(name)
            .ok_or_else(|| format!("{name} is not of the recorded run"))
    };
    for (name, payload) in recordings {
        if !name.starts_with("api.") {
            ensure(
                payload["event_type"] == **name,
                &format!("{name} holds another event"),
            )?;
        }
    }
    let created = get(MAIN[0])?;
    let main = subject(created);
    let mut before = "";
    for kind in MAIN {
        let event = get(kind)?;
        ensure(
            subject(event) == main,
            &format!("{kind} is of another subscription"),
        )?;
        let occurred_at = text(event, "/occurred_at")?;
        ensure(before <= occurred_at, &format!("{kind} occurred too early"))?;
        before = occurred_at;
    }
    let sold = |data: &Value, seats: u64| {
        data["items"]
            .as_array()
            .is_some_and(|items| items.len() == 1 && items[0]["quantity"] == seats)
    };
    ensure(
        sold(&created["data"], 1),
        "the checkout did not sell one seat",
    )?;
    ensure(
        created["data"]["custom_data"][ACCOUNT_KEY].is_string(),
        "the checkout named no account",
    )?;
    ensure(
        sold(&get(MAIN[2])?["data"], 20),
        "the update before the pause did not set 20 seats",
    )?;
    let answer = &get(API_SUBSCRIPTION)?["data"];
    ensure(
        answer["id"].as_str() == main && answer["status"] == "active" && sold(answer, 20),
        "api.subscription is not the main subscription with 20 seats",
    )?;
    ensure(
        get(API_PORTAL)?["data"]["urls"]["subscriptions"]
            .as_array()
            .is_some_and(|links| links.iter().any(|link| link["id"].as_str() == main)),
        "api.portal-session has no links into the main subscription",
    )?;
    ensure(
        subject(get(COMPLETED)?) == main,
        "transaction.completed is of another subscription",
    )?;
    ensure(
        subject(get(TRIALING)?) != main,
        "the trial is the main subscription",
    )?;
    get(PAYMENT_FAILED)?;
    let failing: BTreeSet<_> = PAST_DUE
        .iter()
        .filter_map(|kind| recordings.get(*kind))
        .map(subject)
        .collect();
    ensure(
        failing.len() <= 1 && !failing.contains(&main),
        "the past_due events are not of one failing subscription",
    )
}

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/paddle")
}

fn read(path: &Path) -> Value {
    let text = std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    // A parse error names a position only, no content.
    serde_json::from_slice(&text).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The `.json` files in `directory` by name without extension.
fn json_files(directory: &Path) -> BTreeMap<String, Value> {
    std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .map(|path| {
            let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
            (name, read(&path))
        })
        .collect()
}

/// The fixtures the raw answers in `raw` give, by name; nothing is written
/// unless all of them can be.
fn record(raw: &BTreeMap<String, Value>) -> Checked<BTreeMap<String, Value>> {
    let pages: Vec<Value> = raw
        .iter()
        .filter(|(name, _)| name.starts_with("notifications-"))
        .map(|(_, page)| page.clone())
        .collect();
    let mut selected = select(&pages)?;
    for name in [API_SUBSCRIPTION, API_PORTAL] {
        let answer = raw
            .get(name)
            .ok_or_else(|| format!("{name}.json is missing"))?;
        selected.insert(name.to_owned(), answer.clone());
    }
    let mut dropped = BTreeSet::new();
    let mut redacted = BTreeMap::new();
    for (name, payload) in &selected {
        redacted.insert(
            name.clone(),
            redact(payload, &kept(name), name, &mut dropped)?,
        );
    }
    check_run(&redacted)?;
    for path in dropped {
        println!("left out: {path}");
    }
    for kind in PAST_DUE
        .iter()
        .filter(|kind| !redacted.contains_key(**kind))
    {
        println!("not recorded, the committed file stays: {kind}");
    }
    redacted
        .into_iter()
        .map(|(name, payload)| {
            let (source, time) = match name.as_str() {
                API_SUBSCRIPTION => ("GET /subscriptions/{subscription_id}", "/data/updated_at"),
                API_PORTAL => ("POST /customers/{customer_id}/portal-sessions", "/data/created_at"),
                _ => ("GET /notifications", "/occurred_at"),
            };
            let recorded = text(&payload, time)?
                .get(..10)
                .ok_or_else(|| format!("{name} has no date"))?
                .to_owned();
            let fixture = json!({
                "source": format!("{source} of Paddle's sandbox API"),
                "recorded": recorded,
                "note": "Recorded from a Paddle sandbox account and reduced by tests/paddle_fixtures.rs: fields outside its allowlist are left out, and the account and what a portal link signs in with are placeholders.",
                payload_key(&name): payload,
            });
            Ok((name, fixture))
        })
        .collect()
}

/// The committed fixtures, rewritten first when recordings are given.
static FIXTURES: LazyLock<BTreeMap<String, Value>> = LazyLock::new(|| {
    if let Some(raw) = std::env::var_os("PASEJO_PADDLE_RECORDINGS") {
        let fixtures =
            record(&json_files(Path::new(&raw))).unwrap_or_else(|error| panic!("{error}"));
        for (name, fixture) in fixtures {
            let text = serde_json::to_string_pretty(&fixture).unwrap() + "\n";
            std::fs::write(directory().join(format!("{name}.json")), text).unwrap();
        }
    }
    json_files(&directory())
});

#[test]
fn every_fixture_is_its_own_redaction() {
    let mut names: BTreeSet<&str> = MAIN.into_iter().chain(PAST_DUE).collect();
    names.extend([
        IMPORTED,
        COMPLETED,
        TRIALING,
        PAYMENT_FAILED,
        API_SUBSCRIPTION,
        API_PORTAL,
    ]);
    let committed: BTreeSet<&str> = FIXTURES.keys().map(String::as_str).collect();
    assert_eq!(committed, names);
    for (name, fixture) in &*FIXTURES {
        let payload = &fixture[payload_key(name)];
        let mut dropped = BTreeSet::new();
        let redacted = redact(payload, &kept(name), name, &mut dropped).unwrap();
        assert!(dropped.is_empty(), "{name} holds {dropped:?}");
        assert!(redacted == *payload, "{name} holds what a fixture must not");

        let date = if fixture.get("recorded").is_some() {
            "recorded"
        } else {
            "retrieved"
        };
        let keys: BTreeSet<&str> = fixture
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            BTreeSet::from(["source", date, "note", payload_key(name)]),
            "{name}"
        );
        let day = fixture[date].as_str().unwrap();
        assert!(
            pasejo_server_core::time::parse_rfc3339_micros(&format!("{day}T00:00:00Z")).is_some(),
            "{name}: {day}"
        );
    }
}

#[test]
fn the_committed_recordings_are_the_ones_the_tests_need() {
    let recordings: BTreeMap<String, Value> = FIXTURES
        .iter()
        .filter(|(_, fixture)| fixture.get("recorded").is_some())
        .map(|(name, fixture)| (name.clone(), fixture[payload_key(name)].clone()))
        .collect();
    if !recordings.is_empty() {
        check_run(&recordings).unwrap();
    }
}

#[test]
fn the_redaction_drops_what_a_payload_must_not_carry() {
    let mut dropped = BTreeSet::new();
    let mut reduced = |name: &str, payload: &Value| {
        redact(payload, &kept(name), name, &mut dropped).map(|value| value.to_string())
    };
    let transaction = json!({
        "event_id": "evt_1",
        "data": {
            "id": "txn_1",
            "billing_details": { "additional_information": "Ada Lovelace" },
            "custom_data": { ACCOUNT_KEY: "5ecre7", "email": "ada@example.org" },
            "checkout": { "url": "https://example.org/checkout?_ptxn=txn_1" },
            "payments": [{ "method_details": {
                "card": { "last4": "4242", "cardholder_name": "Ada Lovelace" },
            }}],
            "a_field_paddle_adds": "surprise",
        },
    });
    assert_eq!(
        reduced(COMPLETED, &transaction).unwrap(),
        json!({
            "event_id": "evt_1",
            "data": {
                "id": "txn_1",
                "billing_details": null,
                "custom_data": { ACCOUNT_KEY: ACCOUNT },
            },
        })
        .to_string()
    );
    let subscription = json!({ "data": {
        "id": "sub_1",
        "management_urls": { "cancel": "https://buyer-portal.paddle.com/x?token=pga_live" },
        "items": [{ "quantity": 1, "price": { "id": "pri_1", "name": "Ada's plan" } }],
    }});
    assert_eq!(
        reduced(API_SUBSCRIPTION, &subscription).unwrap(),
        json!({ "data": {
            "id": "sub_1",
            "items": [{ "quantity": 1, "price": { "id": "pri_1" } }],
        }})
        .to_string()
    );
    let portal = |link: &str| json!({ "data": { "urls": { "general": { "overview": link } } } });
    assert_eq!(
        reduced(
            API_PORTAL,
            &portal("https://sandbox-customer-portal.paddle.com/cpl_1/in?token=pga_live&action=overview&email=ada%40example.org")
        )
        .unwrap(),
        portal("https://sandbox-customer-portal.paddle.com/cpl_placeholder?token=pga_placeholder&action=overview")
            .to_string()
    );
    for path in [
        "transaction.completed.data.payments",
        "transaction.completed.data.checkout",
        "transaction.completed.data.billing_details",
        "transaction.completed.data.custom_data.email",
        "transaction.completed.data.a_field_paddle_adds",
        "api.subscription.data.management_urls",
        "api.subscription.data.items[].price.name",
        "api.portal-session.data.urls.general.overview?email",
    ] {
        assert!(dropped.contains(path), "{path} missing from {dropped:?}");
    }
}

#[test]
fn personal_data_in_a_kept_field_is_refused_without_repeating_it() {
    let refused = |name: &str, payload: &Value| {
        redact(payload, &kept(name), name, &mut BTreeSet::new()).unwrap_err()
    };
    for value in [
        json!("Ada Lovelace"),
        json!("ada@example.org"),
        json!("https://example.org/ada"),
        json!(["Ada"]),
    ] {
        let error = refused(COMPLETED, &json!({ "data": { "status": value } }));
        assert_eq!(
            error,
            "transaction.completed.data.status holds a value a fixture must not carry"
        );
    }
    for link in [
        "https://example.org/ada",
        "https://customer-portal.paddle.com/cpl_1?action=Ada%20Lovelace",
        "Ada Lovelace",
    ] {
        let error = refused(
            API_PORTAL,
            &json!({ "data": { "urls": { "general": { "overview": link } } } }),
        );
        assert!(!error.contains("Ada") && !error.contains("ada"), "{error}");
    }
}

/// The raw answers of a made-up run without a failed renewal.
fn made_up_run() -> BTreeMap<String, Value> {
    let event = |minute: u32, kind: &str, id: &str, status: &str, seats: u64| {
        let data = if kind.starts_with("transaction.") {
            json!({ "id": "txn_1", "subscription_id": id, "status": status })
        } else {
            json!({
                "id": id,
                "status": status,
                "custom_data": { ACCOUNT_KEY: "5ecre7" },
                "items": [{ "quantity": seats, "price": { "id": "pri_1" } }],
            })
        };
        json!({ "origin": "event", "payload": {
            "event_id": format!("evt_{minute}"),
            "event_type": kind,
            "occurred_at": format!("2030-01-01T10:{minute:02}:00.000000Z"),
            "data": data,
        }})
    };
    let mut replay = event(18, CANCELED, "sub_main", "canceled", 20);
    replay["origin"] = "replay".into();
    // Paddle lists the newest first.
    let first = json!({ "data": [
        replay,
        event(17, CANCELED, "sub_main", "canceled", 20),
        event(16, TRIALING, "sub_trial", "trialing", 1),
        event(15, MAIN[4], "sub_main", "active", 20),
        event(14, MAIN[3], "sub_main", "paused", 20),
        event(13, MAIN[2], "sub_main", "paused", 20),
        event(12, MAIN[2], "sub_main", "active", 20),
    ]});
    let mut declined = event(10, PAYMENT_FAILED, "sub_main", "ready", 0);
    declined["payload"]["data"]["subscription_id"] = Value::Null;
    let mut second = json!({ "data": [
        event(12, MAIN[2], "sub_main", "active", 20),
        event(11, COMPLETED, "sub_main", "completed", 0),
        event(11, MAIN[1], "sub_main", "active", 1),
        event(11, MAIN[0], "sub_main", "active", 1),
        declined,
    ]});
    for (index, one) in second["data"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .enumerate()
    {
        if one["payload"]["event_id"] == "evt_11" {
            one["payload"]["event_id"] = format!("evt_11{}", 9 - index).into();
        }
    }
    let answer = json!({ "data": {
        "id": "sub_main",
        "status": "active",
        "updated_at": "2030-01-01T10:12:00Z",
        "items": [{ "quantity": 20, "price": { "id": "pri_1" } }],
    }});
    let portal = json!({ "data": {
        "created_at": "2030-01-01T10:12:30Z",
        "urls": { "subscriptions": [{ "id": "sub_main" }] },
    }});
    BTreeMap::from([
        ("notifications-1".to_owned(), first),
        ("notifications-2".to_owned(), second),
        (API_SUBSCRIPTION.to_owned(), answer),
        (API_PORTAL.to_owned(), portal),
    ])
}

#[test]
fn a_run_becomes_fixtures_and_a_gap_names_its_scenario() {
    let fixtures = record(&made_up_run()).unwrap();
    assert_eq!(fixtures.len(), 11);
    for kind in PAST_DUE {
        assert!(!fixtures.contains_key(kind), "{kind}");
    }
    // Neither the update the pause caused nor the replay is taken.
    assert_eq!(fixtures[MAIN[2]]["notification"]["event_id"], "evt_12");
    assert_eq!(fixtures[CANCELED]["notification"]["event_id"], "evt_17");
    assert_eq!(fixtures[API_PORTAL]["recorded"], "2030-01-01");

    for (kind, scenario) in [
        (CANCELED, "the cancellation"),
        (TRIALING, "the trial"),
        (PAYMENT_FAILED, "the declined card"),
        (MAIN[2], "the main subscription"),
        (COMPLETED, "the main subscription"),
    ] {
        let mut run = made_up_run();
        for page in ["notifications-1", "notifications-2"] {
            run.get_mut(page).unwrap()["data"]
                .as_array_mut()
                .unwrap()
                .retain(|one| one["payload"]["event_type"] != kind);
        }
        let error = record(&run).unwrap_err();
        assert!(error.starts_with(scenario), "{kind}: {error}");
    }
    let mut run = made_up_run();
    run.get_mut(API_SUBSCRIPTION).unwrap()["data"]["id"] = "sub_trial".into();
    assert!(record(&run).unwrap_err().contains(API_SUBSCRIPTION));
}
