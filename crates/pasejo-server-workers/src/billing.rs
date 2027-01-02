// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Subscriptions bought from Paddle, folded into the directory and pushed
//! to the organizations they pay for.
//!
//! Paddle notifies `POST /v1/billing/paddle`. The front checks the
//! notification's signature with the destination's secret
//! (`PADDLE_WEBHOOK_SECRET`), folds it into the subscription the D1
//! directory keeps ([`receive`], the self-hosted server's rules from
//! [`pasejo_server_core::billing::reconcile`]) and, when the subscription
//! pays for an organization, stores the plan record it gives that
//! organization in the directory and pushes it to the organization's
//! object ([`PLAN_PATH`]), which keeps the newest record it was given.
//! Without the secret, every billing path answers `not_found`.
//!
//! A checkout names the buying account in its custom data. When founding
//! is open to buyers ([`Admission::Open`]), an account holding a paid
//! subscription that pays for no organization may found one, and the
//! subscription is attached to the organization before its genesis is
//! stored ([`claim_founding`]), so two foundings never share one.
//!
//! Notifications can be lost, and a push or the directory's second write
//! can fail after the subscription was stored. Every hour the cron trigger
//! therefore asks Paddle's API (`PADDLE_API_URL`, `PADDLE_API_KEY`) about
//! the subscriptions the reconciliation last checked more than a day ago,
//! at most [`RECONCILE_BATCH`] per run ([`reconcile_due`]): Paddle's answer
//! is folded in like a notification, a plan record older than its
//! subscription is written again, and the record is pushed again.

use std::collections::BTreeMap;

use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::billing::paddle::{self, Paddle};
use pasejo_server_core::billing::{Notification, Subscription, Update, reconcile};
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::founding::Admission;
use pasejo_server_core::plans::PlanRecord;
use pasejo_server_core::storage::billing::BillingStorage;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::DirectoryDatabase;
use crate::sql::AsyncConnection;

/// The prefix of the providers' notification routes.
pub const PREFIX: &str = "/v1/billing/";

/// The organization object's internal route the front pushes a plan
/// record to, with a [`PlanPush`] body.
pub const PLAN_PATH: &str = "/_pasejo/plan";

/// How long after its last check the reconciliation asks the provider
/// about a subscription again.
pub const RECONCILE_EVERY: Millis = 24 * 60 * 60 * 1_000;

/// How many subscriptions one hourly run reconciles.
///
/// Each costs at most two subrequests (Paddle's API and the organization's
/// object) beside the watchdog's [`crate::maintenance::WATCHDOG_BATCH`], within
/// the 10,000 a Worker on the Paid plan may make per invocation; at 24 runs a
/// day the daily check covers 4,800 subscriptions.
pub const RECONCILE_BATCH: u64 = 200;

/// How often a notification is folded in again when another notification
/// about the same subscription was stored in between.
const ATTEMPTS: usize = 3;

/// Paddle's settings, from the Worker's secrets and variables.
pub struct PaddleConfig {
    secret: Zeroizing<Vec<u8>>,
    prices: BTreeMap<String, String>,
    api: Option<PaddleApiConfig>,
}

/// Where Paddle's API is and the key that reads subscriptions there.
pub struct PaddleApiConfig {
    pub url: String,
    pub key: Zeroizing<String>,
}

impl PaddleConfig {
    /// Paddle's settings from the notification destination's `secret`, the
    /// `prices` variable (a JSON object mapping Paddle price identifiers to
    /// catalog plans) and the API's `url` and `key`; `None` without a
    /// secret, so billing stays off.
    ///
    /// # Errors
    ///
    /// Fails when `prices` is not such an object, or when only one of
    /// `url` and `key` is set.
    pub fn from_values(
        secret: Option<String>,
        prices: Option<&str>,
        url: Option<String>,
        key: Option<String>,
    ) -> anyhow::Result<Option<Self>> {
        let Some(secret) = secret.filter(|secret| !secret.trim().is_empty()) else {
            return Ok(None);
        };
        let prices = match prices {
            Some(text) if !text.trim().is_empty() => {
                serde_json::from_str(text).map_err(|error| {
                    anyhow::anyhow!("PADDLE_PRICES is not a JSON object of strings: {error}")
                })?
            }
            _ => BTreeMap::new(),
        };
        let api = match (url, key) {
            (Some(url), Some(key)) => Some(PaddleApiConfig {
                url: url.trim_end_matches('/').to_owned(),
                key: Zeroizing::new(key),
            }),
            (None, None) => None,
            _ => anyhow::bail!("PADDLE_API_URL and PADDLE_API_KEY are set together or not at all"),
        };
        Ok(Some(Self {
            secret: Zeroizing::new(secret.trim().as_bytes().to_vec()),
            prices,
            api,
        }))
    }

    fn provider(&self) -> Paddle {
        Paddle::new(
            self.secret.to_vec(),
            paddle::DEFAULT_TOLERANCE,
            self.prices.clone(),
        )
    }

    /// The API settings, when the reconciliation may ask Paddle.
    #[must_use]
    pub const fn api(&self) -> Option<&PaddleApiConfig> {
        self.api.as_ref()
    }
}

/// The provider a notification path names.
#[must_use]
pub fn provider_of(path: &str) -> Option<&str> {
    path.strip_prefix(PREFIX)
        .filter(|name| !name.is_empty() && !name.contains('/'))
}

/// Checks the `Paddle-Signature` header over `body` at `now` and reads the
/// notification.
///
/// # Errors
///
/// Fails with `unauthorized` for a missing, malformed, stale or wrong
/// signature and with `bad_request` for a signed body Paddle's format does
/// not describe.
pub fn read(
    config: &PaddleConfig,
    signature: Option<&str>,
    body: &[u8],
    now: Millis,
) -> ApiResult<Notification> {
    let header = signature
        .ok_or_else(|| ApiError::unauthorized("the Paddle-Signature header is missing"))?;
    paddle::verify(&config.secret, header, body, now, paddle::DEFAULT_TOLERANCE)
        .map_err(|error| ApiError::unauthorized(error.to_string()))?;
    config.provider().parse(body)
}

/// The body of a push to [`PLAN_PATH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanPush {
    pub org: Id,
    pub record: PlanRecord,
}

/// Delivers plan records to organization objects.
#[allow(async_fn_in_trait)]
pub trait Pusher {
    /// Pushes `record` to the object of `org`.
    async fn push(&self, org: Id, record: &PlanRecord) -> anyhow::Result<()>;
}

/// Reads subscriptions from Paddle's API.
#[allow(async_fn_in_trait)]
pub trait PaddleApi {
    /// The body of Paddle's answer to `GET /subscriptions/{id}`.
    async fn subscription(&self, id: &str) -> anyhow::Result<Vec<u8>>;
}

/// Whether `id` may stand in an API path: Paddle's identifiers are a
/// prefix, an underscore and letters and digits.
#[must_use]
pub fn api_safe(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// What the front did with a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// The event does not concern plan records.
    Ignored,
    /// The event is a repeat, or a newer one was already stored.
    Stale,
    /// The subscription's new state was stored, with its organization's
    /// plan record when it pays for one.
    Stored(Subscription),
}

/// Folds a verified `notification` from `provider` into the stored
/// subscription.
///
/// When the subscription pays for an organization, its plan record is
/// stored too and `pusher` delivers it. A failed push is left to the
/// reconciliation and does not fail the notification, which is stored.
///
/// # Errors
///
/// Fails with `conflict` when other notifications about the subscription
/// kept arriving in between, and when the directory does; Paddle then
/// delivers the notification again.
pub async fn receive<C: AsyncConnection, P: Pusher>(
    directory: &DirectoryDatabase<C>,
    pusher: &P,
    provider: &str,
    notification: Notification,
) -> ApiResult<Received> {
    let event = match notification {
        Notification::Ignored { .. } => return Ok(Received::Ignored),
        Notification::Subscription(event) => event,
    };
    for _ in 0..ATTEMPTS {
        let stored = directory
            .subscription(provider, &event.subscription)
            .await?;
        let current = match stored.as_ref().and_then(|stored| stored.org) {
            Some(org) => directory.org_plan(org).await?,
            None => None,
        };
        let Some(Update { subscription, plan }) =
            reconcile(provider, stored.as_ref(), current.as_ref(), event.clone())
        else {
            return Ok(Received::Stale);
        };
        let replaces = stored.as_ref().map(|stored| &stored.stamp);
        if directory
            .put_subscription(&subscription, replaces, plan.as_ref())
            .await?
        {
            if let (Some(org), Some(plan)) = (subscription.org, &plan) {
                push(pusher, org, plan).await;
            }
            return Ok(Received::Stored(subscription));
        }
    }
    Err(ApiError::new(
        ErrorCode::Conflict,
        "the subscription changed while the notification was stored",
    ))
}

/// Whether `account` holds a subscription that entitles it to found an
/// organization under `admission`.
///
/// # Errors
///
/// Fails when the directory does.
pub async fn may_found_by_subscription<D: BillingStorage>(
    directory: &D,
    account: Id,
    admission: Admission,
) -> ApiResult<bool> {
    if admission != Admission::Open {
        return Ok(false);
    }
    Ok(directory
        .subscriptions_of(account)
        .await?
        .iter()
        .any(Subscription::may_found))
}

/// The subscription a founding holds while its organization is founded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// This founding attached the subscription to the organization; a
    /// founding the organization's object refuses releases it again.
    Claimed(Subscription),
    /// An earlier attempt of the same founding attached the subscription,
    /// and it stays attached whatever this attempt's outcome.
    Held(Subscription),
    /// The account founds by the operator's grant and holds no subscription
    /// free to pay for the organization.
    Unpaid,
}

/// Attaches a subscription of `account` to `org` before `org`'s genesis is
/// stored, so two foundings never share one subscription.
///
/// A subscription already attached to `org` is held again whatever the
/// admission, the grant and the subscription's status are by now, so a
/// repeated founding reaches the organization's object and can complete a
/// failed directory write. Otherwise the oldest subscription that pays for no
/// organization yet is claimed in one conditional write
/// ([`BillingStorage::claim_subscription`]); when a concurrent founding
/// or a notification wins that write, the subscriptions are read again.
/// An account founding by the operator's grant (`granted`) claims a free
/// subscription too, and founds without one when it holds none; under
/// [`Admission::Open`] a claimed subscription alone admits a founding.
/// Every account [`crate::serving::may_found`] calls allowed is admitted.
///
/// # Errors
///
/// Fails with `forbidden` for an account without a grant when founding is
/// by invitation, or when none of its subscriptions is free to pay for
/// `org`, which is the answer the losing one of two concurrent foundings on
/// one subscription gets, and when the directory fails.
pub async fn claim_founding<C: AsyncConnection>(
    directory: &DirectoryDatabase<C>,
    account: Id,
    org: Id,
    admission: Admission,
    granted: bool,
) -> ApiResult<Claim> {
    for _ in 0..ATTEMPTS {
        let subscriptions = directory.subscriptions_of(account).await?;
        if let Some(held) = subscriptions
            .iter()
            .find(|subscription| subscription.org == Some(org))
        {
            return Ok(Claim::Held(held.clone()));
        }
        if !granted && admission != Admission::Open {
            return Err(ApiError::forbidden("you may not create organizations"));
        }
        let Some(free) = subscriptions.into_iter().find(Subscription::may_found) else {
            break;
        };
        if directory.claim_subscription(&free, org).await? {
            return Ok(Claim::Claimed(Subscription {
                org: Some(org),
                ..free
            }));
        }
    }
    if granted {
        Ok(Claim::Unpaid)
    } else {
        Err(ApiError::forbidden(
            "no paid subscription of yours is free to pay for another organization",
        ))
    }
}

/// Releases the subscription a founding claimed, after the organization's
/// object refused to store the genesis; a held subscription stays.
///
/// # Errors
///
/// Fails with `conflict` when notifications about the subscription kept
/// arriving in between, and when the directory does.
pub async fn release_claim<C: AsyncConnection>(
    directory: &DirectoryDatabase<C>,
    claim: &Claim,
) -> ApiResult<()> {
    let Claim::Claimed(claimed) = claim else {
        return Ok(());
    };
    for _ in 0..ATTEMPTS {
        let Some(stored) = directory
            .subscription(&claimed.provider, &claimed.id)
            .await?
        else {
            return Ok(());
        };
        if stored.org != claimed.org || directory.release_subscription(&stored).await? {
            return Ok(());
        }
    }
    Err(ApiError::new(
        ErrorCode::Conflict,
        "the subscription changed while its claim was released",
    ))
}

/// Writes and pushes the plan record `claim` gives `org` once `org`'s
/// genesis is stored.
///
/// Answers that record, or `None` for a founding by the operator's grant
/// without a subscription.
///
/// The subscription is read again, so a notification folded in since the
/// claim sets the record. Should the write or the push fail, the daily
/// reconciliation writes and pushes the record of every attached
/// subscription again.
///
/// # Errors
///
/// Fails when the directory does.
pub async fn settle_founded<C: AsyncConnection, P: Pusher>(
    directory: &DirectoryDatabase<C>,
    pusher: &P,
    claim: &Claim,
    org: Id,
) -> ApiResult<Option<PlanRecord>> {
    let (Claim::Claimed(claimed) | Claim::Held(claimed)) = claim else {
        return Ok(None);
    };
    let stored = directory
        .subscription(&claimed.provider, &claimed.id)
        .await?
        .filter(|stored| stored.org == Some(org))
        .unwrap_or_else(|| claimed.clone());
    let current = directory.org_plan(org).await?;
    let record = stored.plan_record(current.as_ref());
    directory.put_org_plan(org, &record).await?;
    push(pusher, org, &record).await;
    Ok(Some(record))
}

/// What one reconciliation run did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Reconciled {
    /// Subscriptions asked about.
    pub checked: u64,
    /// Subscriptions whose state Paddle's answer changed.
    pub changed: u64,
    /// Subscriptions that could not be reconciled, with the reason; each
    /// is asked about again a day later.
    pub failed: Vec<(String, String)>,
}

/// Reconciles up to `batch` Paddle subscriptions last checked more than
/// [`RECONCILE_EVERY`] before `now` against Paddle's API.
///
/// # Errors
///
/// Fails when the directory cannot list the subscriptions due; a failure
/// for one subscription is reported in [`Reconciled::failed`].
pub async fn reconcile_due<C: AsyncConnection, A: PaddleApi, P: Pusher>(
    directory: &DirectoryDatabase<C>,
    config: &PaddleConfig,
    api: &A,
    pusher: &P,
    now: Millis,
    batch: u64,
) -> ApiResult<Reconciled> {
    let provider = config.provider();
    let mut report = Reconciled::default();
    let due = directory
        .subscriptions_due(now.saturating_sub(RECONCILE_EVERY), batch)
        .await?;
    for subscription in due {
        report.checked += 1;
        match reconcile_one(directory, &provider, api, pusher, &subscription).await {
            Ok(changed) => report.changed += u64::from(changed),
            Err(error) => report.failed.push((subscription.id.clone(), error)),
        }
        if let Err(error) = directory
            .mark_checked(&subscription.provider, &subscription.id, now)
            .await
        {
            report
                .failed
                .push((subscription.id.clone(), ApiError::from(error).message));
        }
    }
    Ok(report)
}

async fn reconcile_one<C: AsyncConnection, A: PaddleApi, P: Pusher>(
    directory: &DirectoryDatabase<C>,
    provider: &Paddle,
    api: &A,
    pusher: &P,
    subscription: &Subscription,
) -> Result<bool, String> {
    if subscription.provider != "paddle" || !api_safe(&subscription.id) {
        return Err("not a Paddle subscription identifier".to_owned());
    }
    let body = api
        .subscription(&subscription.id)
        .await
        .map_err(|error| format!("{error:#}"))?;
    let event = provider.entity(&body).map_err(|error| error.message)?;
    if event.subscription != subscription.id {
        return Err(format!("Paddle answered about {}", event.subscription));
    }
    let received = receive(
        directory,
        &NoPush,
        &subscription.provider,
        Notification::Subscription(event),
    )
    .await
    .map_err(|error| error.message)?;
    let current = match received {
        Received::Stored(stored) => stored,
        Received::Ignored | Received::Stale => subscription.clone(),
    };
    let changed = current != *subscription;
    let Some(org) = current.org else {
        return Ok(changed);
    };
    let stored = directory
        .org_plan(org)
        .await
        .map_err(|error| ApiError::from(error).message)?;
    let record = match stored {
        Some(record) if record.updated >= current.stamp.millis() => record,
        stored => {
            let record = current.plan_record(stored.as_ref());
            directory
                .put_org_plan(org, &record)
                .await
                .map_err(|error| ApiError::from(error).message)?;
            record
        }
    };
    pusher
        .push(org, &record)
        .await
        .map_err(|error| format!("cannot push the plan record: {error:#}"))?;
    Ok(changed)
}

/// Pushes nothing: the reconciliation pushes every attached
/// subscription's record itself, once.
struct NoPush;

impl Pusher for NoPush {
    async fn push(&self, _org: Id, _record: &PlanRecord) -> anyhow::Result<()> {
        Ok(())
    }
}

async fn push<P: Pusher>(pusher: &P, org: Id, record: &PlanRecord) {
    if let Err(error) = pusher.push(org, record).await {
        report_unpushed(org, &error);
    }
}

/// Reports a push that failed; the reconciliation pushes the record again.
#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    allow(clippy::missing_const_for_fn)
)]
fn report_unpushed(org: Id, error: &anyhow::Error) {
    #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
    worker::console_error!("cannot push the plan record of {org}: {error:#}");
    #[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
    let _ = (org, error);
}

#[cfg(test)]
mod tests;
