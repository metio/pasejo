// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notifications from payment providers, and subscriptions attached to the
//! organizations they pay for.
//!
//! The configured providers are the only ones served: a server without
//! `[billing]` answers `not_found` on every billing path and runs no
//! provider's code.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use pasejo_protocol::Id;
use pasejo_protocol::api::{BillingPortal, ErrorCode};
use pasejo_protocol::log::Role;
use pasejo_server_core::billing::paddle::{self, ACCOUNT_KEY, Paddle};
use pasejo_server_core::billing::{Notification, Provider, Subscription, Update, reconcile};
use pasejo_server_core::plans::PlanRecord;
use pasejo_server_core::storage::Directory;
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::plans::PlanStorage;
use zeroize::Zeroizing;

use crate::audit::{self, Event};
use crate::auth::{Authed, OrgAccess};
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::html;
use crate::state::{AppState, RequestCtx, parse_id};

/// How often a notification is folded in again when another notification
/// about the same subscription was stored in between.
const ATTEMPTS: usize = 3;

/// The configured payment providers.
#[derive(Default)]
pub struct Providers(Vec<Box<dyn Provider + Send + Sync>>);

impl Providers {
    /// The providers `config` configures, with their secrets read.
    ///
    /// # Errors
    ///
    /// Fails when a secret file cannot be read or is empty.
    pub fn from_config(config: &Config) -> anyhow::Result<Self> {
        let mut providers: Vec<Box<dyn Provider + Send + Sync>> = Vec::new();
        if let Some(paddle) = &config.billing.paddle {
            let secret = std::fs::read(&paddle.secret_file).map_err(|error| {
                anyhow::anyhow!(
                    "cannot read billing.paddle.secret_file {}: {error}",
                    paddle.secret_file.display()
                )
            })?;
            let secret = secret.trim_ascii().to_vec();
            if secret.is_empty() {
                anyhow::bail!(
                    "billing.paddle.secret_file {} is empty",
                    paddle.secret_file.display()
                );
            }
            providers.push(Box::new(Paddle::new(
                secret,
                paddle.tolerance_seconds.saturating_mul(1_000),
                paddle.prices.clone(),
            )));
        }
        Ok(Self(providers))
    }

    fn get(&self, name: &str) -> Option<&(dyn Provider + Send + Sync)> {
        self.0
            .iter()
            .find(|provider| provider.name() == name)
            .map(AsRef::as_ref)
    }
}

/// What the server did with a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    /// The event does not concern plan records.
    Ignored,
    /// The event is a repeat, or a newer one was already stored.
    Stale,
    /// The subscription's new state was stored, with its organization's plan
    /// record when it pays for one.
    Stored(Subscription),
}

/// `POST /v1/billing/{provider}`: a provider's notification.
///
/// Answers `200` once the notification is stored or found stale, so the
/// provider stops retrying it, and refuses a request whose signature does
/// not verify.
pub async fn notify(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    Path(provider): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<StatusCode> {
    let provider = state
        .billing
        .get(&provider)
        .ok_or_else(|| ApiError::not_found("no such payment provider"))?;
    let notification = provider.read(&headers, &body, state.now())?;
    receive(&state, Some(&ctx), provider.name(), notification).await?;
    Ok(StatusCode::OK)
}

/// Folds a verified `notification` from `provider` into the stored
/// subscription and its organization's plan record.
///
/// # Errors
///
/// Fails with `conflict` when other notifications about the subscription
/// kept arriving in between, and when the database does; the provider then
/// delivers the notification again.
pub async fn receive(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    provider: &str,
    notification: Notification,
) -> ApiResult<Received> {
    let event = match notification {
        Notification::Ignored { .. } => return Ok(Received::Ignored),
        Notification::Subscription(event) => event,
    };
    for _ in 0..ATTEMPTS {
        let stored = state.db.subscription(provider, &event.subscription).await?;
        let current_plan = match stored.as_ref().and_then(|stored| stored.org) {
            Some(org) => state.db.plan(org).await?,
            None => None,
        };
        let Some(Update { subscription, plan }) = reconcile(
            provider,
            stored.as_ref(),
            current_plan.as_ref(),
            event.clone(),
        ) else {
            return Ok(Received::Stale);
        };
        let replaces = stored.as_ref().map(|stored| &stored.stamp);
        if state
            .db
            .put_subscription(&subscription, replaces, plan.as_ref())
            .await?
        {
            record(state, ctx, &subscription, plan.as_ref()).await?;
            return Ok(Received::Stored(subscription));
        }
    }
    Err(ApiError::new(
        ErrorCode::Conflict,
        "the subscription changed while the notification was stored",
    ))
}

/// Audits a stored subscription: in its organization's chain as `plan.set`
/// when it set a plan record, else in the server's chain.
async fn record(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    subscription: &Subscription,
    plan: Option<&PlanRecord>,
) -> ApiResult<()> {
    let event = match (subscription.org, plan) {
        (Some(org), Some(plan)) => Event::ok("plan.set").org(org).detail(format!(
            "{} {} {} {} {}",
            plan.plan,
            plan.status.as_str(),
            subscription.provider,
            subscription.id,
            subscription.stamp.event
        )),
        _ => Event::ok("billing.subscription").detail(format!(
            "{} {} {} {}",
            subscription.provider,
            subscription.id,
            subscription.status.as_str(),
            subscription.stamp.event
        )),
    };
    audit::record(state, ctx, event).await?;
    Ok(())
}

/// Attaches the subscription `id` of `provider` to `org`, which then holds
/// the plan record the subscription gives it.
///
/// # Errors
///
/// Fails with `unknown_org`, with `not_found` for a subscription the server
/// has not been notified about, with `conflict` when it pays for another
/// organization or changed meanwhile, or when the database does.
pub async fn attach(state: &AppState, org: Id, provider: &str, id: &str) -> ApiResult<PlanRecord> {
    if !state.db.org_exists(org).await? {
        return Err(ApiError::new(ErrorCode::UnknownOrg, "unknown organization"));
    }
    let stored = state
        .db
        .subscription(provider, id)
        .await?
        .ok_or_else(|| ApiError::not_found("no such subscription"))?;
    let current = state.db.plan(org).await?;
    let (attached, plan) = stored.attach(org, current.as_ref())?;
    if !state
        .db
        .put_subscription(&attached, Some(&stored.stamp), Some(&plan))
        .await?
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the subscription changed meanwhile",
        ));
    }
    record(state, None, &attached, Some(&plan)).await?;
    Ok(plan)
}

/// The subscription a founding holds while its organization is founded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Claim {
    /// This founding attached the subscription to the organization; a
    /// founding that fails releases it again.
    Claimed(Subscription),
    /// An earlier attempt of the same founding attached the subscription,
    /// and it stays attached whatever this attempt's outcome.
    Held(Subscription),
}

impl Claim {
    const fn subscription(&self) -> &Subscription {
        match self {
            Self::Claimed(subscription) | Self::Held(subscription) => subscription,
        }
    }
}

/// Attaches a subscription of `account` to `org` before `org`'s genesis is
/// stored, so two foundings never share one subscription.
///
/// A subscription already attached to `org` is held again, so a repeated
/// founding keeps it. Otherwise the oldest subscription that pays for no
/// organization yet is claimed in one conditional write; when a concurrent
/// founding or a notification wins that write, the subscriptions are read
/// again. Answers `None` when the account holds no subscription free to pay
/// for `org`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn claim_founding(state: &AppState, account: Id, org: Id) -> ApiResult<Option<Claim>> {
    for _ in 0..ATTEMPTS {
        let mut subscriptions = state.db.subscriptions_of(account).await?;
        if let Some(held) = subscriptions
            .iter()
            .find(|subscription| subscription.org == Some(org))
        {
            return Ok(Some(Claim::Held(held.clone())));
        }
        subscriptions.sort_by(|a, b| a.stamp.cmp(&b.stamp));
        let Some(free) = subscriptions.into_iter().find(Subscription::may_found) else {
            return Ok(None);
        };
        if state.db.claim_subscription(&free, org).await? {
            return Ok(Some(Claim::Claimed(Subscription {
                org: Some(org),
                ..free
            })));
        }
    }
    Ok(None)
}

/// Releases the subscription a founding claimed, after the founding
/// failed; a held subscription stays.
///
/// # Errors
///
/// Fails with `conflict` when notifications about the subscription kept
/// arriving in between, and when the database does.
pub async fn release_claim(state: &AppState, claim: &Claim) -> ApiResult<()> {
    let Claim::Claimed(claimed) = claim else {
        return Ok(());
    };
    for _ in 0..ATTEMPTS {
        let Some(stored) = state
            .db
            .subscription(&claimed.provider, &claimed.id)
            .await?
        else {
            return Ok(());
        };
        if stored.org != claimed.org || state.db.release_subscription(&stored).await? {
            return Ok(());
        }
    }
    Err(ApiError::new(
        ErrorCode::Conflict,
        "the subscription changed while its claim was released",
    ))
}

/// Writes the plan record `claim` gives `org` once `org`'s genesis is
/// stored, and records it in `org`'s audit chain.
///
/// The subscription is read again, so a notification folded in since the
/// claim sets the record.
///
/// # Errors
///
/// Fails when the database does.
pub async fn settle_founded(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    claim: &Claim,
    org: Id,
) -> ApiResult<PlanRecord> {
    let claimed = claim.subscription();
    let stored = state
        .db
        .subscription(&claimed.provider, &claimed.id)
        .await?
        .filter(|stored| stored.org == Some(org))
        .unwrap_or_else(|| claimed.clone());
    let current = state.db.plan(org).await?;
    let plan = stored.plan_record(current.as_ref());
    state.db.put_plan(org, &plan).await?;
    record(state, ctx, &stored, Some(&plan)).await?;
    Ok(plan)
}

/// `GET /checkout?account=…`: the page that opens Paddle's checkout for
/// `account`, whose identifier the checkout's custom data carries, so the
/// subscription it starts lets that account found an organization.
///
/// The page needs no session: paying for an account is all it does. It
/// answers `404` on a server that sells nothing and for an account the
/// server does not know.
pub async fn checkout(
    State(state): State<AppState>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(checkout) = state.config.billing.checkout() else {
        return html::message(
            StatusCode::NOT_FOUND,
            "Not found",
            "This server sells nothing.",
        );
    };
    let Some(Ok(account)) = query.get("account").map(|account| account.parse::<Id>()) else {
        return html::message(
            StatusCode::BAD_REQUEST,
            "Checkout",
            "The link names no account.",
        );
    };
    match crate::users::summary(&state, account).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            return html::message(
                StatusCode::NOT_FOUND,
                "Checkout",
                "There is no such account.",
            );
        }
        Err(error) => return error.into_response(),
    }
    html::checkout_page(&[
        ("data-provider", "paddle".to_owned()),
        ("data-token", checkout.client_token.clone()),
        ("data-sandbox", checkout.sandbox().to_string()),
        ("data-price", checkout.price.clone()),
        ("data-account", account.to_string()),
        ("data-custom-key", ACCOUNT_KEY.to_owned()),
    ])
}

/// Paddle's API with the key the server opens customer portal sessions
/// with.
pub struct PaddlePortal {
    url: String,
    key: Zeroizing<String>,
    http: reqwest::Client,
}

impl PaddlePortal {
    /// The portal `config` configures, with its key read, calling Paddle
    /// through `http`; `None` when `[billing.paddle.api]` is absent.
    ///
    /// # Errors
    ///
    /// Fails when the key file cannot be read or is empty.
    pub fn from_config(config: &Config, http: reqwest::Client) -> anyhow::Result<Option<Self>> {
        let Some(api) = config.billing.paddle_api() else {
            return Ok(None);
        };
        let key = Zeroizing::new(std::fs::read_to_string(&api.key_file).map_err(|error| {
            anyhow::anyhow!(
                "cannot read billing.paddle.api.key_file {}: {error}",
                api.key_file.display()
            )
        })?);
        let key = Zeroizing::new(key.trim().to_owned());
        if key.is_empty() {
            anyhow::bail!(
                "billing.paddle.api.key_file {} is empty",
                api.key_file.display()
            );
        }
        Ok(Some(Self {
            url: api.url.trim_end_matches('/').to_owned(),
            key,
            http,
        }))
    }

    /// Opens a portal session for `customer` with deep links into
    /// `subscription`.
    ///
    /// # Errors
    ///
    /// Fails with `unavailable` when Paddle cannot be reached, answers
    /// anything but `201`, or answers no portal session, and with
    /// `internal` for a customer identifier that may not stand in a path.
    async fn session(&self, customer: &str, subscription: &str) -> ApiResult<BillingPortal> {
        let path = paddle::portal_path(customer).ok_or_else(|| {
            ApiError::new(
                ErrorCode::Internal,
                "the subscription names no Paddle customer",
            )
        })?;
        let unavailable =
            |error: String| ApiError::new(ErrorCode::Unavailable, format!("Paddle: {error}"));
        let response = self
            .http
            .post(format!("{}{path}", self.url))
            .bearer_auth(self.key.as_str())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(paddle::portal_request(subscription))
            .send()
            .await
            .map_err(|error| unavailable(error.without_url().to_string()))?;
        if response.status() != reqwest::StatusCode::CREATED {
            return Err(unavailable(format!("answered {}", response.status())));
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| unavailable(error.without_url().to_string()))?;
        paddle::portal(&body, subscription)
    }
}

/// `POST /v1/orgs/{org}/billing/portal`: links into Paddle's customer
/// portal for the newest subscription that pays for the organization, for
/// its admins.
///
/// The links sign the customer in and expire soon, so they are answered
/// once and kept nowhere; the audit event names the subscription only.
/// Answers `not_found` on a server without `[billing.paddle.api]` and for
/// an organization no Paddle subscription pays for.
///
/// # Errors
///
/// Fails as [`OrgAccess::load`] does, with `forbidden` for anyone but an
/// admin, and as the session request does.
pub async fn portal(
    State(state): State<AppState>,
    Path(org): Path<String>,
    authed: Authed,
) -> ApiResult<Json<BillingPortal>> {
    let org = parse_id(&org)?;
    OrgAccess::load(&state, &authed, org)
        .await?
        .require(&[Role::Admin])?;
    let api = state
        .paddle_portal
        .as_ref()
        .ok_or_else(|| ApiError::not_found("this server opens no billing portal"))?;
    let subscription = state
        .db
        .subscriptions_for(org)
        .await?
        .into_iter()
        .rfind(|subscription| subscription.provider == "paddle")
        .ok_or_else(|| ApiError::not_found("no subscription pays for this organization"))?;
    let portal = api
        .session(&subscription.customer, &subscription.id)
        .await?;
    audit::record(
        &state,
        Some(&authed.ctx),
        Event::ok("billing.portal")
            .org(org)
            .detail(format!("{} {}", subscription.provider, subscription.id)),
    )
    .await?;
    Ok(Json(portal))
}
