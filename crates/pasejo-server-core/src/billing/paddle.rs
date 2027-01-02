// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paddle Billing's notifications: the `Paddle-Signature` check and the
//! subscription events.
//!
//! Paddle signs every notification with the secret key of its notification
//! destination. The `Paddle-Signature` header reads
//! `ts=<unix seconds>;h1=<hex HMAC-SHA256>`, separated by `;` with `=`
//! between key and value; the HMAC covers the `ts` value, a colon and the
//! raw body, and more than one `h1` appears while Paddle rotates the
//! secret. Paddle's SDKs refuse a timestamp more than five seconds old.
//! (<https://developer.paddle.com/webhooks/signature-verification>, read
//! 2026-12-02.)
//!
//! Every subscription event carries the whole subscription entity, with a
//! `status` of `active`, `canceled`, `past_due`, `paused` or `trialing`,
//! and Paddle advises ordering events by `occurred_at` and skipping repeats
//! by `event_id`
//! (<https://developer.paddle.com/webhooks/about/how-webhooks-work>,
//! <https://developer.paddle.com/webhooks/about/respond-to-webhooks>, read
//! 2026-12-02). Custom data a checkout carries is copied to the subscription
//! it creates
//! (<https://developer.paddle.com/build/transactions/custom-data>, read
//! 2026-12-02); a checkout names the buying account there under
//! [`ACCOUNT_KEY`].
//!
//! Paddle's API answers `GET /subscriptions/{subscription_id}` with the
//! same entity under `data`, authenticated by `Authorization: Bearer
//! <API key>`
//! (<https://developer.paddle.com/api-reference/subscriptions/get-subscription>,
//! <https://developer.paddle.com/api-reference/about/authentication>, read
//! 2026-12-06); [`Paddle::entity`] reads it for the daily reconciliation.
//!
//! `POST /customers/{customer_id}/portal-sessions` with `subscription_ids`
//! answers a customer portal session: `data.urls.general.overview`, and per
//! subscription `view_subscription`, `update_subscription_payment_method`
//! and `cancel_subscription` under `data.urls.subscriptions`. The links
//! carry a temporary token that signs the customer in, so they are not
//! stored
//! (<https://developer.paddle.com/api-reference/customer-portals/create-customer-portal-session>,
//! read 2026-12-12); [`portal_request`] and [`portal`] build the request
//! and read the answer.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use pasejo_protocol::api::{BillingPortal, ErrorCode, SubscriptionLinks};
use pasejo_protocol::{Id, Millis};
use serde::Deserialize;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::{EventStamp, Notification, Provider, SubscriptionEvent, SubscriptionStatus};
use crate::error::{ApiError, ApiResult};
use crate::time::parse_rfc3339_micros;

/// The header carrying the signature, in the lower case `HeaderMap` looks
/// names up by; Paddle spells it `Paddle-Signature`.
pub const SIGNATURE_HEADER: &str = "paddle-signature";

/// How far the signature's timestamp may be from the server's clock, as in
/// Paddle's SDKs.
pub const DEFAULT_TOLERANCE: Millis = 5_000;

/// The key of the subscription's custom data that names the account that
/// bought it.
pub const ACCOUNT_KEY: &str = "pasejo_account";

/// The events whose data is a subscription entity.
pub const SUBSCRIPTION_EVENTS: &[&str] = &[
    "subscription.created",
    "subscription.imported",
    "subscription.trialing",
    "subscription.activated",
    "subscription.updated",
    "subscription.past_due",
    "subscription.paused",
    "subscription.resumed",
    "subscription.canceled",
];

/// Why a signature was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SignatureError {
    #[error("the Paddle-Signature header is malformed")]
    Malformed,
    #[error("the Paddle-Signature timestamp is outside the tolerance")]
    Stale,
    #[error("no Paddle-Signature h1 matches the body")]
    Mismatch,
}

/// The parts of a `Paddle-Signature` header: the timestamp as written, and
/// every `h1`.
#[derive(Debug, PartialEq, Eq)]
struct Signature<'a> {
    ts: &'a str,
    seconds: u64,
    h1: Vec<[u8; 32]>,
}

fn parse_header(header: &str) -> Result<Signature<'_>, SignatureError> {
    let mut ts = None;
    let mut h1 = Vec::new();
    for part in header.split(';') {
        let (key, value) = part
            .trim()
            .split_once('=')
            .ok_or(SignatureError::Malformed)?;
        match key {
            "ts" if ts.is_none() => {
                if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(SignatureError::Malformed);
                }
                let seconds = value.parse().map_err(|_| SignatureError::Malformed)?;
                ts = Some((value, seconds));
            }
            "ts" => return Err(SignatureError::Malformed),
            "h1" => h1.push(decode_hex(value).ok_or(SignatureError::Malformed)?),
            // Signature schemes Paddle may add later carry other keys.
            _ => {}
        }
    }
    let (ts, seconds) = ts.ok_or(SignatureError::Malformed)?;
    if h1.is_empty() {
        return Err(SignatureError::Malformed);
    }
    Ok(Signature { ts, seconds, h1 })
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    let (pairs, []) = text.as_bytes().as_chunks::<2>() else {
        return None;
    };
    if pairs.len() != 32 {
        return None;
    }
    let mut out = [0; 32];
    for (byte, pair) in out.iter_mut().zip(pairs) {
        let high = char::from(pair[0]).to_digit(16)?;
        let low = char::from(pair[1]).to_digit(16)?;
        *byte = u8::try_from(high * 16 + low).ok()?;
    }
    Some(out)
}

/// Checks `header`, a `Paddle-Signature` value, against the raw `body`
/// under the destination's `secret`, accepting a timestamp at most
/// `tolerance` away from `now`.
///
/// Each `h1` is compared in constant time; one match suffices, because
/// Paddle sends one per secret while it rotates them. A timestamp in the
/// future is held to the same tolerance as one in the past, so neither a
/// replay nor a clock running ahead passes.
///
/// # Errors
///
/// Fails with the reason the signature was refused.
pub fn verify(
    secret: &[u8],
    header: &str,
    body: &[u8],
    now: Millis,
    tolerance: Millis,
) -> Result<(), SignatureError> {
    let signature = parse_header(header)?;
    let signed_at = signature
        .seconds
        .checked_mul(1_000)
        .ok_or(SignatureError::Stale)?;
    if now.abs_diff(signed_at) > tolerance {
        return Err(SignatureError::Stale);
    }
    let mut mac =
        <Hmac<Sha256> as Mac>::new_from_slice(secret).map_err(|_| SignatureError::Mismatch)?;
    mac.update(signature.ts.as_bytes());
    mac.update(b":");
    mac.update(body);
    if signature
        .h1
        .iter()
        .any(|h1| mac.clone().verify_slice(h1).is_ok())
    {
        Ok(())
    } else {
        Err(SignatureError::Mismatch)
    }
}

/// The `Paddle-Signature` value for `body` signed at `seconds` under
/// `secret`, as Paddle computes it.
#[must_use]
pub fn sign(secret: &[u8], seconds: u64, body: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    mac.update(seconds.to_string().as_bytes());
    mac.update(b":");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    let mut h1 = String::with_capacity(64);
    for byte in digest {
        h1.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        h1.push(char::from_digit(u32::from(byte & 15), 16).unwrap_or('0'));
    }
    format!("ts={seconds};h1={h1}")
}

#[derive(Deserialize)]
struct Envelope {
    event_id: String,
    event_type: String,
    occurred_at: String,
    data: serde_json::Value,
}

#[derive(Deserialize)]
struct Answer {
    data: serde_json::Value,
}

#[derive(Deserialize)]
struct SubscriptionData {
    id: String,
    status: String,
    customer_id: String,
    #[serde(default)]
    items: Vec<Item>,
    #[serde(default)]
    custom_data: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Deserialize)]
struct Item {
    #[serde(default)]
    status: Option<String>,
    quantity: u64,
    price: Price,
}

#[derive(Deserialize)]
struct Price {
    id: String,
}

/// Paddle Billing as a payment provider.
pub struct Paddle {
    secret: Zeroizing<Vec<u8>>,
    tolerance: Millis,
    /// Paddle price identifiers by the catalog plan they stand for.
    prices: BTreeMap<String, String>,
}

impl Paddle {
    /// A provider checking signatures with the destination's `secret`
    /// within `tolerance`, mapping Paddle price identifiers to catalog plans
    /// through `prices`.
    #[must_use]
    pub fn new(secret: Vec<u8>, tolerance: Millis, prices: BTreeMap<String, String>) -> Self {
        Self {
            secret: Zeroizing::new(secret),
            tolerance,
            prices,
        }
    }

    /// Reads a notification whose signature was checked.
    ///
    /// # Errors
    ///
    /// Fails with `bad_request` for a body that is not a Paddle
    /// notification, or a subscription event whose entity lacks a field
    /// read here or names an unknown status.
    pub fn parse(&self, body: &[u8]) -> ApiResult<Notification> {
        let envelope: Envelope = serde_json::from_slice(body).map_err(|error| {
            ApiError::bad_request(format!("not a Paddle notification: {error}"))
        })?;
        let occurred_at = parse_rfc3339_micros(&envelope.occurred_at)
            .ok_or_else(|| ApiError::bad_request("occurred_at is not an RFC 3339 time"))?;
        if !SUBSCRIPTION_EVENTS.contains(&envelope.event_type.as_str()) {
            return Ok(Notification::Ignored {
                event: envelope.event_id,
                kind: envelope.event_type,
            });
        }
        let data = subscription_data(envelope.data)?;
        self.event(
            data,
            EventStamp {
                occurred_at,
                event: envelope.event_id,
            },
        )
        .map(Notification::Subscription)
    }

    /// Reads the subscription entity of Paddle's answer to
    /// `GET /subscriptions/{subscription_id}`, stamped with the entity's
    /// `updated_at` and an event identifier derived from it.
    ///
    /// The stamp orders the answer among the notifications: one Paddle
    /// sent for a later change is newer and wins, and a repeated answer is
    /// a repeat. The derived identifier sorts before Paddle's `evt_`
    /// identifiers, so a notification that occurred at the same instant
    /// keeps its state.
    ///
    /// # Errors
    ///
    /// Fails with `bad_request` for an answer that is not a subscription,
    /// lacks a field read here, or names an unknown status.
    pub fn entity(&self, body: &[u8]) -> ApiResult<SubscriptionEvent> {
        let answer: Answer = serde_json::from_slice(body)
            .map_err(|error| ApiError::bad_request(format!("not a Paddle answer: {error}")))?;
        let updated_at = answer
            .data
            .get("updated_at")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ApiError::bad_request("the subscription has no updated_at"))?
            .to_owned();
        let occurred_at = parse_rfc3339_micros(&updated_at)
            .ok_or_else(|| ApiError::bad_request("updated_at is not an RFC 3339 time"))?;
        let data = subscription_data(answer.data)?;
        self.event(
            data,
            EventStamp {
                occurred_at,
                event: format!("api:{updated_at}"),
            },
        )
    }

    fn event(&self, data: SubscriptionData, stamp: EventStamp) -> ApiResult<SubscriptionEvent> {
        let status = SubscriptionStatus::parse(&data.status).ok_or_else(|| {
            ApiError::bad_request(format!("unknown subscription status {}", data.status))
        })?;
        let (plan, seats) = self.plan(&data.items);
        Ok(SubscriptionEvent {
            stamp,
            subscription: data.id,
            customer: data.customer_id,
            account: account(data.custom_data.as_ref()),
            status,
            plan,
            seats,
        })
    }

    /// The plan and seats `items` stand for: the first item still billed
    /// whose price maps to a plan, else the first item still billed under
    /// its price identifier, which no catalog names.
    fn plan(&self, items: &[Item]) -> (String, Option<u64>) {
        let billed = || {
            items
                .iter()
                .filter(|item| item.status.as_deref() != Some("inactive"))
        };
        billed()
            .find_map(|item| {
                self.prices
                    .get(&item.price.id)
                    .map(|plan| (plan.clone(), Some(item.quantity)))
            })
            .or_else(|| {
                billed()
                    .next()
                    .map(|item| (item.price.id.clone(), Some(item.quantity)))
            })
            .unwrap_or_default()
    }
}

fn subscription_data(value: serde_json::Value) -> ApiResult<SubscriptionData> {
    serde_json::from_value(value)
        .map_err(|error| ApiError::bad_request(format!("not a Paddle subscription: {error}")))
}

/// The account the custom data names; anything else names none.
fn account(custom_data: Option<&serde_json::Map<String, serde_json::Value>>) -> Option<Id> {
    custom_data?.get(ACCOUNT_KEY)?.as_str()?.parse().ok()
}

/// Whether `id` may stand in a path of Paddle's API: Paddle's identifiers
/// are a prefix, an underscore and lower-case letters and digits.
#[must_use]
pub fn is_identifier(id: &str) -> bool {
    id.split_once('_').is_some_and(|(prefix, rest)| {
        !prefix.is_empty()
            && !rest.is_empty()
            && prefix.bytes().all(|byte| byte.is_ascii_lowercase())
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    })
}

/// The path of `POST /customers/{customer_id}/portal-sessions` for
/// `customer`, or `None` when `customer` is no Paddle identifier.
#[must_use]
pub fn portal_path(customer: &str) -> Option<String> {
    is_identifier(customer).then(|| format!("/customers/{customer}/portal-sessions"))
}

/// The body of a portal session request asking for deep links into
/// `subscription`.
#[must_use]
pub fn portal_request(subscription: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "subscription_ids": [subscription] }))
        .unwrap_or_else(|_| unreachable!("a JSON value serializes"))
}

#[derive(Deserialize)]
struct PortalAnswer {
    data: PortalData,
}

#[derive(Deserialize)]
struct PortalData {
    urls: PortalUrls,
}

#[derive(Deserialize)]
struct PortalUrls {
    general: PortalGeneral,
    #[serde(default)]
    subscriptions: Vec<PortalSubscription>,
}

#[derive(Deserialize)]
struct PortalGeneral {
    overview: String,
}

#[derive(Deserialize)]
struct PortalSubscription {
    id: String,
    cancel_subscription: String,
    update_subscription_payment_method: String,
    view_subscription: String,
}

fn portal_link(url: String) -> ApiResult<String> {
    if url.starts_with("https://") {
        Ok(url)
    } else {
        Err(ApiError::new(
            ErrorCode::Unavailable,
            "Paddle answered a portal link that is not https",
        ))
    }
}

/// Reads Paddle's answer to a portal session request: the overview link
/// and the deep links of `subscription`.
///
/// Every link must be `https`, because a client opens it as it is.
///
/// # Errors
///
/// Fails with `unavailable` for an answer that is not a portal session or
/// carries a link that is not `https`.
pub fn portal(body: &[u8], subscription: &str) -> ApiResult<BillingPortal> {
    let answer: PortalAnswer = serde_json::from_slice(body).map_err(|error| {
        // serde quotes a string in the wrong place, which may be a link
        // that signs the customer in.
        ApiError::new(
            ErrorCode::Unavailable,
            format!(
                "Paddle answered no portal session (line {}, column {})",
                error.line(),
                error.column()
            ),
        )
    })?;
    let urls = answer.data.urls;
    let subscription = urls
        .subscriptions
        .into_iter()
        .find(|links| links.id == subscription)
        .map(|links| {
            Ok::<_, ApiError>(SubscriptionLinks {
                view: portal_link(links.view_subscription)?,
                update_payment_method: portal_link(links.update_subscription_payment_method)?,
                cancel: portal_link(links.cancel_subscription)?,
            })
        })
        .transpose()?;
    Ok(BillingPortal {
        overview: portal_link(urls.general.overview)?,
        subscription,
    })
}

impl Provider for Paddle {
    fn name(&self) -> &'static str {
        "paddle"
    }

    fn read(&self, headers: &HeaderMap, body: &[u8], now: Millis) -> ApiResult<Notification> {
        let header = headers
            .get(SIGNATURE_HEADER)
            .ok_or_else(|| ApiError::unauthorized("the Paddle-Signature header is missing"))?
            .to_str()
            .map_err(|_| ApiError::unauthorized(SignatureError::Malformed.to_string()))?;
        verify(&self.secret, header, body, now, self.tolerance)
            .map_err(|error| ApiError::unauthorized(error.to_string()))?;
        self.parse(body)
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use pasejo_protocol::api::ErrorCode;

    use super::*;

    /// The example secret key of a notification destination in
    /// <https://developer.paddle.com/webhooks/signature-verification>.
    const SECRET: &[u8] = b"pdl_ntfset_01gkpjp8bkm3tm53kdgkx6sms7_6h3qd3uFSi9YCD3OLYAShQI90XTI5vEI";
    /// The example timestamp of the same page.
    const TS: u64 = 1_671_552_777;
    const BODY: &[u8] = br#"{"event_id":"evt_01hv8x2acma2gz7he8kg2s0hna"}"#;
    /// `hmac.new(SECRET, b"1671552777:" + BODY, hashlib.sha256).hexdigest()`
    /// computed with Python's `hmac` module, independently of the code
    /// under test.
    const H1: &str = "ae45c4d02b0729ca21d679c460991a3526c2ce7c9bb4ee41723577e7a8103607";

    const NOW: Millis = TS * 1_000;

    fn fixture(name: &str) -> Vec<u8> {
        let text = match name {
            "subscription.created" => {
                include_str!("../../tests/fixtures/paddle/subscription.created.json")
            }
            "subscription.activated" => {
                include_str!("../../tests/fixtures/paddle/subscription.activated.json")
            }
            "subscription.updated" => {
                include_str!("../../tests/fixtures/paddle/subscription.updated.json")
            }
            "subscription.past_due" => {
                include_str!("../../tests/fixtures/paddle/subscription.past_due.json")
            }
            "subscription.paused" => {
                include_str!("../../tests/fixtures/paddle/subscription.paused.json")
            }
            "subscription.resumed" => {
                include_str!("../../tests/fixtures/paddle/subscription.resumed.json")
            }
            "subscription.canceled" => {
                include_str!("../../tests/fixtures/paddle/subscription.canceled.json")
            }
            "subscription.trialing" => {
                include_str!("../../tests/fixtures/paddle/subscription.trialing.json")
            }
            "subscription.imported" => {
                include_str!("../../tests/fixtures/paddle/subscription.imported.json")
            }
            "transaction.completed" => {
                include_str!("../../tests/fixtures/paddle/transaction.completed.json")
            }
            "transaction.past_due" => {
                include_str!("../../tests/fixtures/paddle/transaction.past_due.json")
            }
            "transaction.payment_failed" => {
                include_str!("../../tests/fixtures/paddle/transaction.payment_failed.json")
            }
            _ => unreachable!("no fixture {name}"),
        };
        let fixture: serde_json::Value = serde_json::from_str(text).unwrap();
        serde_json::to_vec(&fixture["notification"]).unwrap()
    }

    fn paddle() -> Paddle {
        Paddle::new(
            SECRET.to_vec(),
            DEFAULT_TOLERANCE,
            BTreeMap::from([(
                "pri_01gsz8x8sawmvhz1pv30nge1ke".to_owned(),
                "team".to_owned(),
            )]),
        )
    }

    fn subscription(notification: Notification) -> SubscriptionEvent {
        match notification {
            Notification::Subscription(event) => event,
            Notification::Ignored { kind, .. } => panic!("{kind} was ignored"),
        }
    }

    #[test]
    fn a_signature_computed_independently_verifies() {
        let header = format!("ts={TS};h1={H1}");
        assert_eq!(sign(SECRET, TS, BODY), header);
        assert_eq!(
            verify(SECRET, &header, BODY, NOW, DEFAULT_TOLERANCE),
            Ok(())
        );
    }

    #[test]
    fn a_changed_body_secret_or_timestamp_does_not_verify() {
        let header = format!("ts={TS};h1={H1}");
        let mut body = BODY.to_vec();
        body.push(b' ');
        assert_eq!(
            verify(SECRET, &header, &body, NOW, DEFAULT_TOLERANCE),
            Err(SignatureError::Mismatch)
        );
        assert_eq!(
            verify(b"pdl_ntfset_other", &header, BODY, NOW, DEFAULT_TOLERANCE),
            Err(SignatureError::Mismatch)
        );
        let moved = format!("ts={};h1={H1}", TS + 1);
        assert_eq!(
            verify(SECRET, &moved, BODY, NOW, DEFAULT_TOLERANCE),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn the_timestamp_must_be_within_the_tolerance_either_way() {
        let header = sign(SECRET, TS, BODY);
        for now in [NOW - DEFAULT_TOLERANCE, NOW, NOW + DEFAULT_TOLERANCE] {
            assert_eq!(
                verify(SECRET, &header, BODY, now, DEFAULT_TOLERANCE),
                Ok(())
            );
        }
        for now in [
            NOW - DEFAULT_TOLERANCE - 1,
            NOW + DEFAULT_TOLERANCE + 1,
            0,
            Millis::MAX,
        ] {
            assert_eq!(
                verify(SECRET, &header, BODY, now, DEFAULT_TOLERANCE),
                Err(SignatureError::Stale)
            );
        }
        let far = format!("ts={};h1={H1}", u64::MAX);
        assert_eq!(
            verify(SECRET, &far, BODY, NOW, DEFAULT_TOLERANCE),
            Err(SignatureError::Stale)
        );
    }

    #[test]
    fn any_h1_may_match_while_secrets_rotate() {
        let other = "00".repeat(32);
        for header in [
            format!("ts={TS};h1={other};h1={H1}"),
            format!("ts={TS};h1={H1};h1={other}"),
            format!("h1={H1}; ts={TS}"),
            format!("ts={TS};h1={H1};v2=future"),
        ] {
            assert_eq!(
                verify(SECRET, &header, BODY, NOW, DEFAULT_TOLERANCE),
                Ok(()),
                "{header}"
            );
        }
        assert_eq!(
            verify(
                SECRET,
                &format!("ts={TS};h1={other}"),
                BODY,
                NOW,
                DEFAULT_TOLERANCE
            ),
            Err(SignatureError::Mismatch)
        );
    }

    #[test]
    fn malformed_headers_are_refused() {
        let short = &H1[..62];
        let upper = H1.to_uppercase();
        for header in [
            String::new(),
            format!("ts={TS}"),
            format!("h1={H1}"),
            format!("ts={TS};h1="),
            format!("ts={TS};h1={short}"),
            format!("ts={TS};h1={}zz", &H1[..62]),
            format!("ts={TS},h1={H1}"),
            format!("ts=+{TS};h1={H1}"),
            format!("ts={TS}.0;h1={H1}"),
            format!("ts={TS};ts={TS};h1={H1}"),
            format!("ts={TS};h1"),
        ] {
            assert_eq!(
                verify(SECRET, &header, BODY, NOW, DEFAULT_TOLERANCE),
                Err(SignatureError::Malformed),
                "{header}"
            );
        }
        // Hexadecimal digits in upper case decode to the same bytes.
        assert_eq!(
            verify(
                SECRET,
                &format!("ts={TS};h1={upper}"),
                BODY,
                NOW,
                DEFAULT_TOLERANCE
            ),
            Ok(())
        );
    }

    #[test]
    fn the_provider_refuses_requests_without_a_valid_signature() {
        let paddle = paddle();
        let body = fixture("subscription.created");
        let mut headers = HeaderMap::new();
        let refused = paddle.read(&headers, &body, NOW).unwrap_err();
        assert_eq!(refused.code, ErrorCode::Unauthorized);
        headers.insert(
            "Paddle-Signature",
            HeaderValue::from_str(&sign(SECRET, TS - 6, &body)).unwrap(),
        );
        assert_eq!(
            paddle.read(&headers, &body, NOW).unwrap_err().code,
            ErrorCode::Unauthorized
        );
        headers.insert(
            "Paddle-Signature",
            HeaderValue::from_str(&sign(SECRET, TS, &body)).unwrap(),
        );
        assert!(paddle.read(&headers, &body, NOW).is_ok());
    }

    #[test]
    fn the_documented_subscription_events_read_as_subscriptions() {
        let paddle = paddle();
        for (name, status) in [
            ("subscription.created", SubscriptionStatus::Active),
            ("subscription.imported", SubscriptionStatus::Active),
            ("subscription.activated", SubscriptionStatus::Active),
            ("subscription.updated", SubscriptionStatus::Active),
            ("subscription.resumed", SubscriptionStatus::Active),
            ("subscription.past_due", SubscriptionStatus::PastDue),
            ("subscription.paused", SubscriptionStatus::Paused),
            ("subscription.canceled", SubscriptionStatus::Canceled),
            ("subscription.trialing", SubscriptionStatus::Trialing),
        ] {
            let event = subscription(paddle.parse(&fixture(name)).unwrap());
            assert_eq!(event.status, status, "{name}");
            assert_eq!(
                event.subscription, "sub_01hv8x29kz0t586xy6zn1a62ny",
                "{name}"
            );
            assert_eq!(event.customer, "ctm_01hv6y1jedq4p1n0yqn5ba3ky4", "{name}");
            assert!(event.stamp.event.starts_with("evt_"), "{name}");
            assert_eq!(event.account, None, "{name}");
        }
        let created = subscription(paddle.parse(&fixture("subscription.created")).unwrap());
        assert_eq!(created.plan, "team");
        assert_eq!(created.seats, Some(10));
        assert_eq!(created.stamp.occurred_at, 1_712_917_129_621_022);
        let updated = subscription(paddle.parse(&fixture("subscription.updated")).unwrap());
        assert_eq!(updated.seats, Some(20));
    }

    #[test]
    fn transaction_events_are_acknowledged_and_ignored() {
        let paddle = paddle();
        for name in [
            "transaction.completed",
            "transaction.past_due",
            "transaction.payment_failed",
        ] {
            match paddle.parse(&fixture(name)).unwrap() {
                Notification::Ignored { kind, event } => {
                    assert_eq!(kind, name);
                    assert!(event.starts_with("evt_"));
                }
                Notification::Subscription(_) => panic!("{name} read as a subscription"),
            }
        }
    }

    fn edited(name: &str, edit: impl FnOnce(&mut serde_json::Value)) -> Vec<u8> {
        let mut notification: serde_json::Value = serde_json::from_slice(&fixture(name)).unwrap();
        edit(&mut notification);
        serde_json::to_vec(&notification).unwrap()
    }

    #[test]
    fn the_checkouts_custom_data_names_the_account() {
        let account = Id::random();
        let body = edited("subscription.created", |notification| {
            notification["data"]["custom_data"] =
                serde_json::json!({ ACCOUNT_KEY: account.to_string(), "other": 1 });
        });
        assert_eq!(
            subscription(paddle().parse(&body).unwrap()).account,
            Some(account)
        );
        for value in [serde_json::json!(7), serde_json::json!("not an id")] {
            let body = edited("subscription.created", |notification| {
                notification["data"]["custom_data"] = serde_json::json!({ ACCOUNT_KEY: value });
            });
            assert_eq!(subscription(paddle().parse(&body).unwrap()).account, None);
        }
    }

    #[test]
    fn an_unmapped_price_keeps_its_identifier_and_inactive_items_do_not_count() {
        let paddle = Paddle::new(SECRET.to_vec(), DEFAULT_TOLERANCE, BTreeMap::new());
        let event = subscription(paddle.parse(&fixture("subscription.created")).unwrap());
        assert_eq!(event.plan, "pri_01gsz8x8sawmvhz1pv30nge1ke");
        let body = edited("subscription.created", |notification| {
            notification["data"]["items"][0]["status"] = "inactive".into();
        });
        let event = subscription(self::paddle().parse(&body).unwrap());
        assert_eq!(event.plan, "pri_01h1vjfevh5etwq3rb416a23h2");
        assert_eq!(event.seats, Some(1));
        let body = edited("subscription.created", |notification| {
            notification["data"]["items"] = serde_json::json!([]);
        });
        let event = subscription(self::paddle().parse(&body).unwrap());
        assert_eq!((event.plan.as_str(), event.seats), ("", None));
    }

    #[test]
    fn signed_bodies_paddle_does_not_describe_are_bad_requests() {
        let paddle = paddle();
        let bodies = [
            b"not json".to_vec(),
            edited("subscription.created", |notification| {
                notification["occurred_at"] = "yesterday".into();
            }),
            edited("subscription.created", |notification| {
                notification["data"]["status"] = "expired".into();
            }),
            edited("subscription.created", |notification| {
                notification["data"]
                    .as_object_mut()
                    .unwrap()
                    .remove("customer_id");
            }),
        ];
        for body in bodies {
            assert_eq!(paddle.parse(&body).unwrap_err().code, ErrorCode::BadRequest);
        }
    }

    #[test]
    fn an_answer_of_the_api_reads_as_the_subscription_stamped_by_its_update() {
        let text = include_str!("../../tests/fixtures/paddle/api.subscription.json");
        let recorded: serde_json::Value = serde_json::from_str(text).unwrap();
        let answer = serde_json::to_vec(&recorded["answer"]).unwrap();
        let event = paddle().entity(&answer).unwrap();
        let notified = subscription(paddle().parse(&fixture("subscription.updated")).unwrap());
        assert_eq!(event.stamp.event, "api:2024-04-12T10:49:38.771Z");
        assert_eq!(event.stamp.occurred_at, 1_712_918_978_771_000);
        assert!(event.stamp < notified.stamp);
        assert_eq!(
            SubscriptionEvent {
                stamp: notified.stamp.clone(),
                ..event
            },
            notified
        );
        for broken in [
            br#"{"meta":{}}"#.to_vec(),
            br#"{"data":{"id":"sub_1"}}"#.to_vec(),
            br#"{"data":{"id":"sub_1","updated_at":"yesterday"}}"#.to_vec(),
        ] {
            assert_eq!(
                paddle().entity(&broken).unwrap_err().code,
                ErrorCode::BadRequest
            );
        }
    }

    fn portal_answer() -> Vec<u8> {
        let text = include_str!("../../tests/fixtures/paddle/api.portal-session.json");
        let recorded: serde_json::Value = serde_json::from_str(text).unwrap();
        serde_json::to_vec(&recorded["answer"]).unwrap()
    }

    #[test]
    fn a_portal_session_answers_the_overview_and_the_subscriptions_links() {
        let portal = portal(&portal_answer(), "sub_01hv8x29kz0t586xy6zn1a62ny").unwrap();
        assert!(portal.overview.contains("action=overview"));
        let links = portal.subscription.unwrap();
        assert!(links.view.contains("action=view_subscription"));
        assert!(
            links
                .update_payment_method
                .contains("action=update_subscription_payment_method")
        );
        assert!(links.cancel.contains("action=cancel_subscription"));
    }

    #[test]
    fn a_portal_session_without_the_subscription_answers_the_overview_only() {
        let portal = portal(&portal_answer(), "sub_01other").unwrap();
        assert!(portal.subscription.is_none());
        let bare = br#"{"data":{"urls":{"general":{"overview":"https://customer-portal.paddle.com/cpl_1"}}}}"#;
        assert_eq!(
            super::portal(bare, "sub_1").unwrap(),
            BillingPortal {
                overview: "https://customer-portal.paddle.com/cpl_1".to_owned(),
                subscription: None,
            }
        );
    }

    #[test]
    fn a_portal_link_that_is_not_https_or_an_answer_without_links_is_refused() {
        let text = String::from_utf8(portal_answer()).unwrap();
        for broken in [
            text.replacen(
                "https://customer-portal.paddle.com/cpl_01j7zbyqs3vah3c4fd2xb5bwg7?action=overview",
                "javascript:alert(1)//?action=overview",
                1,
            ),
            text.replacen(
                "https://customer-portal.paddle.com/cpl_01j7zbyqs3vah3c4fd2xb5bwg7?action=cancel",
                "http://customer-portal.paddle.com/cpl_01j7zbyqs3vah3c4fd2xb5bwg7?action=cancel",
                1,
            ),
            r#"{"data":{}}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert_eq!(
                portal(broken.as_bytes(), "sub_01hv8x29kz0t586xy6zn1a62ny")
                    .unwrap_err()
                    .code,
                ErrorCode::Unavailable,
                "{broken}"
            );
        }
    }

    #[test]
    fn a_misplaced_portal_link_stays_out_of_the_refusal() {
        let link = "https://customer-portal.paddle.com/cpl_1?token=pga_secret";
        let body = format!(r#"{{"data":{{"urls":{{"general":"{link}"}}}}}}"#);
        let error = portal(body.as_bytes(), "sub_1").unwrap_err();
        assert_eq!(error.code, ErrorCode::Unavailable);
        assert!(!format!("{error:?}").contains("pga_secret"), "{error:?}");
        assert!(error.message.contains("line 1, column"), "{error:?}");
    }

    #[test]
    fn a_portal_request_names_the_customer_and_the_subscription() {
        assert_eq!(
            portal_path("ctm_01hv6y1jedq4p1n0yqn5ba3ky4").as_deref(),
            Some("/customers/ctm_01hv6y1jedq4p1n0yqn5ba3ky4/portal-sessions")
        );
        for unsafe_id in [
            "",
            "ctm_",
            "_abc",
            "ctm_../x",
            "ctm_ABC",
            "ctm_1?x=1",
            "ctm",
        ] {
            assert_eq!(portal_path(unsafe_id), None, "{unsafe_id}");
        }
        let body: serde_json::Value =
            serde_json::from_slice(&portal_request("sub_01hv8x29kz0t586xy6zn1a62ny")).unwrap();
        assert_eq!(
            body,
            serde_json::json!({"subscription_ids": ["sub_01hv8x29kz0t586xy6zn1a62ny"]})
        );
    }
}
