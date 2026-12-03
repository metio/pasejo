// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Worker and its Durable Objects.
//!
//! The front Worker routes each request: `/v1/orgs/{org}/…` to the
//! organization's object in the `eu` jurisdiction, everything else to
//! itself. Each object opens its storage when workerd constructs it, which
//! migrates the object's schema before its first request.
//!
//! Each object keeps one alarm set to the next time its schedule wants it
//! (see [`crate::maintenance`]). Every request an object receives checks the
//! alarm and re-arms it when it stopped, and the cron trigger sends the same
//! check to a page of organizations per run, so an organization nobody uses
//! is reached as well. Account objects have no directory to page through;
//! their own requests keep them armed.
//!
//! An organization whose admins configured a webhook gets its audit events
//! posted to it from its object's alarm, signed as the self-hosted server
//! signs them.
//!
//! API requests run the handlers the self-hosted server runs (see
//! [`crate::serving`]): the front answers `GET /v1/server` and `/healthz`
//! itself, authenticates an organization request at the account object its
//! session token names and forwards it with the resolved actor to the
//! organization's object. Routes the shared handlers do not serve yet
//! answer `unavailable`.

mod abuse;
mod analytics;
mod sql;
mod webhook;

use js_sys::{Function, Reflect, Uint8Array};
use pasejo_protocol::encoding::{Fixed, sha256};
use pasejo_protocol::request::{NONCE_HEADER, PROOF_HEADER, TIMESTAMP_HEADER, token_from_header};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::analytics::{Metric, Recorder};
use pasejo_server_core::api::Reply;
use pasejo_server_core::auth::token_account;
use pasejo_server_core::clock::Clock;
use pasejo_server_core::error::ApiError;
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::maintenance::{Report, WATCHDOG_GRACE, Watch, watch};
use pasejo_server_core::policy::OperatorTable;
use wasm_bindgen::{JsCast, JsValue};
use worker::{
    DurableObject, Env, Headers, Method, ObjectNamespace, Request, RequestInit, Response,
    ResponseBody, ResponseBuilder, Result, ScheduleContext, ScheduledEvent, State, Storage, Url,
    console_error, durable_object, event,
};

use self::analytics::Analytics;
use self::sql::{D1, ObjectSql};
use crate::maintenance::{Settings, WATCHDOG_BATCH, next_cursor};
use crate::routing::{self, Route};
use crate::serving::{
    ACTOR_HEADER, AUTHENTICATE_PATH, Authenticated, Check, Forwarded, ForwardedRequest, LogCache,
    ObjectContext, client_address, hosted_server_info,
};
use crate::{AccountDatabase, DirectoryDatabase, OrganizationDatabase};

/// The secret holding the server's master key, base64url of 32 bytes.
const MASTER_KEY: &str = "MASTER_KEY";

/// The variable naming the checkpoint interval in seconds.
const CHECKPOINT_INTERVAL: &str = "CHECKPOINT_INTERVAL_SECONDS";

/// The variable naming how many days audit events are kept.
const RETENTION_DAYS: &str = "AUDIT_RETENTION_DAYS";

/// The host of the watchdog's requests to objects; a stub's `fetch` needs
/// an absolute URL, and the object reads only its path.
const INTERNAL_ORIGIN: &str = "https://objects.internal";

/// A reply as a response, with the headers the self-hosted server adds to
/// every response.
fn respond(reply: Reply) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "no-store")?;
    headers.set("x-content-type-options", "nosniff")?;
    headers.set(
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    )?;
    Ok(ResponseBuilder::new()
        .with_status(reply.status)
        .with_headers(headers)
        .body(ResponseBody::Body(reply.body)))
}

fn unavailable() -> Result<Response> {
    respond(crate::serving::unavailable())
}

fn failed(error: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(format!("{error:#}"))
}

/// The time, from `Date.now()`.
fn now() -> Millis {
    Clock::default().now()
}

/// `namespace` restricted to [`routing::JURISDICTION`].
fn restricted(namespace: &ObjectNamespace) -> Result<ObjectNamespace> {
    let restrict = Reflect::get(namespace.as_ref(), &JsValue::from_str("jurisdiction"))?
        .dyn_into::<Function>()?;
    Ok(restrict
        .call1(
            namespace.as_ref(),
            &JsValue::from_str(routing::JURISDICTION),
        )?
        .unchecked_into())
}

/// The organization namespace restricted to [`routing::JURISDICTION`].
fn organizations(env: &Env) -> Result<ObjectNamespace> {
    restricted(&env.durable_object(routing::ORGANIZATIONS)?)
}

/// The maintenance settings from the Worker's variables. A value that does
/// not parse is logged and replaced by the default, which keeps every
/// audit event.
fn settings(env: &Env) -> Settings {
    let var = |name| env.var(name).ok().map(|value| value.to_string());
    Settings::from_vars(
        var(CHECKPOINT_INTERVAL).as_deref(),
        var(RETENTION_DAYS).as_deref(),
    )
    .unwrap_or_else(|error| {
        console_error!("maintenance settings ignored: {error:#}");
        Settings::default()
    })
}

/// The keys derived from the master key, or `None` when the secret is
/// missing or malformed.
fn server_keys(env: &Env) -> Option<ServerKeys> {
    let secret = env.secret(MASTER_KEY).ok()?;
    match ServerKeys::parse(&secret.to_string()) {
        Ok(keys) => Some(keys),
        Err(error) => {
            console_error!("{MASTER_KEY} ignored: {error:#}");
            None
        }
    }
}

/// Sets the object's alarm to `next`, or deletes it when nothing is due.
async fn arm(storage: &Storage, next: Option<Millis>, now: Millis) -> Result<()> {
    match next {
        Some(at) => {
            let offset = i64::try_from(at.saturating_sub(now)).unwrap_or(i64::MAX);
            storage.set_alarm(offset).await
        }
        None => storage.delete_alarm().await,
    }
}

/// Re-arms the object's alarm when [`watch`] says it stopped. Answers
/// whether it did.
async fn keep_armed(storage: &Storage, wanted: Option<Millis>, now: Millis) -> Result<bool> {
    let alarm = storage
        .get_alarm()
        .await?
        .and_then(|time| Millis::try_from(time).ok());
    match watch(alarm, wanted, now, WATCHDOG_GRACE) {
        Watch::Armed => Ok(false),
        Watch::Rearm(at) => {
            arm(storage, Some(at), now).await?;
            Ok(true)
        }
    }
}

/// Logs the failed tasks of an alarm and counts the alarm.
fn report(env: &Env, kind: &str, report: &Report) {
    let mut failed = 0;
    for (task, error) in report.failures() {
        failed += 1;
        console_error!("{kind} alarm: {task:?} failed: {error}");
    }
    Analytics::from_env(env).record(None, Metric::Alarm { failed });
}

/// The answer of an object to the watchdog's check.
fn watched(rearmed: bool) -> Result<Response> {
    Response::from_json(&serde_json::json!({ "rearmed": rearmed }))
}

/// The account namespace restricted to [`routing::JURISDICTION`].
fn accounts(env: &Env) -> Result<ObjectNamespace> {
    restricted(&env.durable_object(routing::ACCOUNTS)?)
}

/// The path and query of `url`, as a client signs them.
fn path_and_query(url: &Url) -> String {
    url.query().map_or_else(
        || url.path().to_owned(),
        |query| format!("{}?{query}", url.path()),
    )
}

/// A request to an object, with an optional body.
fn object_request(
    url: &str,
    method: Method,
    headers: Headers,
    body: Option<&[u8]>,
) -> Result<Request> {
    let mut init = RequestInit::new();
    init.with_method(method).with_headers(headers);
    if let Some(body) = body {
        init.with_body(Some(Uint8Array::from(body).into()));
    }
    Request::new_with_init(url, &init)
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: worker::Context) -> Result<Response> {
    match routing::route(&request.path()) {
        Route::Organization(org) => forward(request, &env, org).await,
        Route::Front => front(&request, &env),
    }
}

/// The requests the front answers itself.
fn front(request: &Request, env: &Env) -> Result<Response> {
    match (request.method(), request.path().as_str()) {
        (Method::Get, "/healthz") => Response::ok("ok"),
        (Method::Get, "/v1/server") => server_keys(env).map_or_else(unavailable, |keys| {
            respond(Reply::json(200, &hosted_server_info(&keys)))
        }),
        _ => unavailable(),
    }
}

/// Authenticates an organization request at the account object its token
/// names and forwards it to the organization's object with the actor.
async fn forward(mut request: Request, env: &Env, org: Id) -> Result<Response> {
    let body = request.bytes().await?;
    let header = |name: &str| request.headers().get(name).ok().flatten();
    let Some(token) = header("authorization")
        .as_deref()
        .and_then(token_from_header)
        .map(ToOwned::to_owned)
    else {
        return respond(Reply::error(ApiError::unauthorized(
            "missing session token",
        )));
    };
    let Some(account) = token_account(&token) else {
        return respond(Reply::error(ApiError::unauthorized("unknown session")));
    };
    let url = request.url()?;
    let method = request.method();
    let check = Check {
        token_sha256: Fixed(sha256(token.as_bytes())),
        method: method.to_string(),
        path_and_query: path_and_query(&url),
        timestamp: header(TIMESTAMP_HEADER).unwrap_or_default(),
        nonce: header(NONCE_HEADER).unwrap_or_default(),
        proof: header(PROOF_HEADER).unwrap_or_default(),
        body_sha256: Fixed(sha256(&body)),
    };
    let ip = client_address(header("cf-connecting-ip").as_deref());
    let user_agent = header("user-agent").map(|agent| agent.chars().take(256).collect());
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    let mut answer = accounts(env)?
        .id_from_name(&account.to_string())?
        .get_stub()?
        .fetch_with_request(object_request(
            &format!("{INTERNAL_ORIGIN}{AUTHENTICATE_PATH}"),
            Method::Post,
            headers,
            Some(&serde_json::to_vec(&check).map_err(failed)?),
        )?)
        .await?;
    if answer.status_code() != 200 {
        return Ok(answer);
    }
    let authenticated: Authenticated = answer.json().await?;
    let actor = Forwarded {
        authenticated,
        ip,
        user_agent,
    };
    let headers = Headers::new();
    headers.set(ACTOR_HEADER, &actor.encode().map_err(failed)?)?;
    organizations(env)?
        .id_from_name(&org.to_string())?
        .get_stub()?
        .fetch_with_request(object_request(
            url.as_str(),
            method,
            headers,
            (!body.is_empty()).then_some(body.as_slice()),
        )?)
        .await
}

/// The cron trigger: sends the watchdog's check to the next page of
/// organizations and remembers where the next run continues.
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _context: ScheduleContext) {
    if let Err(error) = watchdog(&env).await {
        console_error!("watchdog: {error:#}");
    }
}

async fn watchdog(env: &Env) -> Result<()> {
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    let cursor = directory.watchdog_cursor().await.map_err(failed)?;
    let page = directory
        .orgs_after(cursor, WATCHDOG_BATCH)
        .await
        .map_err(failed)?;
    let namespace = organizations(env)?;
    let url = format!("{INTERNAL_ORIGIN}{}", routing::WATCHDOG_PATH);
    for org in &page {
        let checked = match namespace
            .id_from_name(&org.to_string())
            .and_then(|id| id.get_stub())
        {
            Ok(stub) => stub.fetch_with_str(&url).await.map(|_| ()),
            Err(error) => Err(error),
        };
        if let Err(error) = checked {
            console_error!("watchdog: organization {org}: {error}");
        }
    }
    directory
        .set_watchdog_cursor(next_cursor(&page, WATCHDOG_BATCH))
        .await
        .map_err(failed)
}

/// One organization's object.
#[durable_object]
pub struct Organization {
    state: State,
    env: Env,
    storage: OrganizationDatabase<ObjectSql>,
    logs: LogCache,
    operator: OperatorTable,
}

impl DurableObject for Organization {
    fn new(state: State, env: Env) -> Self {
        let storage = OrganizationDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the organization's storage: {error:#}"));
        Self {
            state,
            env,
            storage,
            logs: LogCache::default(),
            operator: OperatorTable::new(),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let now = now();
        let keys = server_keys(&self.env);
        let wanted = self
            .storage
            .wanted_alarm(&settings(&self.env), keys.is_some(), now)
            .map_err(failed)?;
        let rearmed = keep_armed(&self.state.storage(), wanted, now).await?;
        if request.path() == routing::WATCHDOG_PATH {
            return watched(rearmed);
        }
        // Refusals are sealed into the organization's chain, which needs
        // the keys; and only the front sends requests with an actor.
        let Some(keys) = keys else {
            return unavailable();
        };
        let Some(actor) = request
            .headers()
            .get(ACTOR_HEADER)?
            .and_then(|value| Forwarded::decode(&value).ok())
        else {
            return unavailable();
        };
        let url = request.url()?;
        let method = request.method().to_string();
        let body = request.bytes().await?;
        let reply = self
            .storage
            .serve(
                ObjectContext {
                    logs: &self.logs,
                    keys: &keys,
                    operator: &self.operator,
                    now,
                },
                ForwardedRequest {
                    method: &method,
                    path: url.path(),
                    query: url.query(),
                    body: &body,
                    actor: &actor,
                },
            )
            .await;
        respond(reply)
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let keys = server_keys(&self.env);
        if keys.is_none() {
            console_error!(
                "organization alarm: no {MASTER_KEY}, no checkpoints written or webhooks delivered"
            );
        }
        let (ran, next) = self
            .storage
            .alarm(&settings(&self.env), keys.as_ref(), &webhook::Fetcher, now)
            .await
            .map_err(failed)?;
        report(&self.env, "organization", &ran);
        arm(&self.state.storage(), next, now).await?;
        Response::empty()
    }
}

/// One account's object.
#[durable_object]
pub struct Account {
    state: State,
    env: Env,
    storage: AccountDatabase<ObjectSql>,
}

impl DurableObject for Account {
    fn new(state: State, env: Env) -> Self {
        let storage = AccountDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the account's storage: {error:#}"));
        Self {
            state,
            env,
            storage,
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let now = now();
        let wanted = self.storage.wanted_alarm(now).map_err(failed)?;
        keep_armed(&self.state.storage(), wanted, now).await?;
        if request.method() != Method::Post || request.path() != AUTHENTICATE_PATH {
            return unavailable();
        }
        let Ok(check) = request.json::<Check>().await else {
            return respond(Reply::error(ApiError::bad_request("malformed check")));
        };
        respond(Reply::from_result(
            self.storage.authenticate(&check, now).await,
        ))
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let (ran, next) = self.storage.alarm(now).await.map_err(failed)?;
        report(&self.env, "account", &ran);
        arm(&self.state.storage(), next, now).await?;
        Response::empty()
    }
}
