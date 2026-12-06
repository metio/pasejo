// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Paddle's notifications, the plan pushes and the reconciliation, over
//! workerd (see [`crate::billing`]).

use anyhow::anyhow;
use pasejo_protocol::Id;
use pasejo_server_core::api::Reply;
use pasejo_server_core::error::ApiError;
use pasejo_server_core::plans::PlanRecord;
use worker::{
    Env, Fetch, Headers, Method, Request, RequestInit, RequestRedirect, Response, Result,
    console_error, console_log,
};

use super::sql::D1;
use super::{call, failed, now, organizations, read_body, respond};
use crate::billing::{
    self, PaddleApi, PaddleApiConfig, PaddleConfig, PlanPush, Pusher, RECONCILE_BATCH,
};
use crate::{DirectoryDatabase, routing};

/// The secret of Paddle's notification destination; unset, billing is off.
const WEBHOOK_SECRET: &str = "PADDLE_WEBHOOK_SECRET";
/// Paddle price identifiers by catalog plan, as a JSON object.
const PRICES: &str = "PADDLE_PRICES";
/// The base URL of Paddle's API, for the reconciliation.
const API_URL: &str = "PADDLE_API_URL";
/// The API key the reconciliation reads subscriptions with.
const API_KEY: &str = "PADDLE_API_KEY";

/// Paddle's settings, or `None` when billing is off or misconfigured; a
/// misconfiguration is logged.
pub fn config(env: &Env) -> Option<PaddleConfig> {
    let secret = |name| env.secret(name).ok().map(|value| value.to_string());
    let var = |name| env.var(name).ok().map(|value| value.to_string());
    match PaddleConfig::from_values(
        secret(WEBHOOK_SECRET),
        var(PRICES).as_deref(),
        var(API_URL),
        secret(API_KEY),
    ) {
        Ok(config) => config,
        Err(error) => {
            console_error!("billing is off: {error:#}");
            None
        }
    }
}

/// `POST /v1/billing/{provider}`: a provider's notification. Answers `200`
/// once it is stored or found stale, so the provider stops retrying it.
pub async fn notify(mut request: Request, env: &Env) -> Result<Response> {
    let path = request.path();
    let Some(config) = billing::provider_of(&path)
        .filter(|provider| *provider == "paddle")
        .and_then(|_| config(env))
    else {
        return respond(Reply::error(ApiError::not_found(
            "no such payment provider",
        )));
    };
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let header = request
        .headers()
        .get(pasejo_server_core::billing::paddle::SIGNATURE_HEADER)?;
    let notification = match billing::read(&config, header.as_deref(), &body, now()) {
        Ok(notification) => notification,
        Err(error) => return respond(Reply::error(error)),
    };
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    respond(
        match billing::receive(&directory, &Objects(env), "paddle", notification).await {
            Ok(_) => Reply::json(200, &serde_json::json!({})),
            Err(error) => Reply::error(error),
        },
    )
}

/// Pushes plan records to organization objects.
pub struct Objects<'a>(pub &'a Env);

impl Pusher for Objects<'_> {
    async fn push(&self, org: Id, record: &PlanRecord) -> anyhow::Result<()> {
        let namespace = organizations(self.0).map_err(|error| anyhow!("{error}"))?;
        let stub = namespace
            .id_from_name(&org.to_string())
            .and_then(|id| id.get_stub())
            .map_err(|error| anyhow!("{error}"))?;
        let answer = call(
            &stub,
            billing::PLAN_PATH,
            &PlanPush {
                org,
                record: record.clone(),
            },
        )
        .await
        .map_err(|error| anyhow!("{error}"))?;
        if answer.status_code() != 200 {
            anyhow::bail!("the object answered {}", answer.status_code());
        }
        Ok(())
    }
}

/// Paddle's API over `fetch`, without following redirects.
struct Api<'a>(&'a PaddleApiConfig);

impl PaddleApi for Api<'_> {
    async fn subscription(&self, id: &str) -> anyhow::Result<Vec<u8>> {
        if !billing::api_safe(id) {
            anyhow::bail!("not a Paddle subscription identifier");
        }
        let headers = Headers::new();
        headers
            .set("authorization", &format!("Bearer {}", self.0.key.as_str()))
            .map_err(|error| anyhow!("{error}"))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Get)
            .with_headers(headers)
            .with_redirect(RequestRedirect::Manual);
        let request = Request::new_with_init(&format!("{}/subscriptions/{id}", self.0.url), &init)
            .map_err(|error| anyhow!("{error}"))?;
        let mut response = Fetch::Request(request)
            .send()
            .await
            .map_err(|error| anyhow!("{error}"))?;
        if response.status_code() != 200 {
            anyhow::bail!("Paddle answered {}", response.status_code());
        }
        response.bytes().await.map_err(|error| anyhow!("{error}"))
    }
}

/// One hourly run of the reconciliation, when billing and Paddle's API are
/// configured.
pub async fn reconcile(env: &Env) -> Result<()> {
    let Some(config) = config(env) else {
        return Ok(());
    };
    let Some(api) = config.api() else {
        console_log!("billing: no {API_URL} and {API_KEY}, subscriptions are not reconciled");
        return Ok(());
    };
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    let report = billing::reconcile_due(
        &directory,
        &config,
        &Api(api),
        &Objects(env),
        now(),
        RECONCILE_BATCH,
    )
    .await
    .map_err(|error| failed(error.message))?;
    for (subscription, reason) in &report.failed {
        console_error!("billing: cannot reconcile {subscription}: {reason}");
    }
    if report.checked > 0 {
        console_log!(
            "billing: reconciled {} subscriptions, {} changed, {} failed",
            report.checked,
            report.changed,
            report.failed.len()
        );
    }
    Ok(())
}
