// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Notifications from payment providers, and subscriptions attached to the
//! organizations they pay for.
//!
//! The configured providers are the only ones served: a server without
//! `[billing]` answers `not_found` on every billing path and runs no
//! provider's code.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Extension, Path, State};
use axum::http::{HeaderMap, StatusCode};
use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;
use pasejo_server_core::billing::paddle::Paddle;
use pasejo_server_core::billing::{Notification, Provider, Reconciled, Subscription, reconcile};
use pasejo_server_core::plans::PlanRecord;
use pasejo_server_core::storage::Directory;
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::plans::PlanStorage;

use crate::audit::{self, Event};
use crate::config::Config;
use crate::error::{ApiError, ApiResult};
use crate::state::{AppState, RequestCtx};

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
        let (subscription, plan) = match reconcile(
            provider,
            stored.as_ref(),
            current_plan.as_ref(),
            event.clone(),
        ) {
            Reconciled::Stale => return Ok(Received::Stale),
            Reconciled::Updated { subscription, plan } => (subscription, plan),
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
