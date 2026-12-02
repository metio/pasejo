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
//! With `AUDIT_WEBHOOK_URL` and the `AUDIT_WEBHOOK_SECRET` secret set, each
//! organization object posts its audit events to that webhook from its
//! alarm, signed as the self-hosted server signs them.
//!
//! The server's handlers do not run here yet, so every API route answers
//! `unavailable`. The request a route will hand an object, carrying the
//! actor the account object resolved, is not defined yet either.

mod abuse;
mod analytics;
mod sql;
mod webhook;

use ed25519_dalek::SigningKey;
use js_sys::{Function, Reflect};
use pasejo_protocol::Millis;
use pasejo_protocol::api::{ErrorBody, ErrorCode};
use pasejo_server_core::analytics::{Metric, Recorder};
use pasejo_server_core::clock::Clock;
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::maintenance::{Report, WATCHDOG_GRACE, Watch, watch};
use wasm_bindgen::{JsCast, JsValue};
use worker::{
    DurableObject, Env, ObjectNamespace, Request, Response, Result, ScheduleContext,
    ScheduledEvent, State, Storage, console_error, durable_object, event,
};

use self::analytics::Analytics;
use self::sql::{D1, ObjectSql};
use crate::maintenance::{Settings, WATCHDOG_BATCH, next_cursor};
use crate::routing::{self, Route};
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

fn unavailable() -> Result<Response> {
    let body = ErrorBody {
        code: ErrorCode::Unavailable,
        message: "this deployment does not serve the request yet".to_owned(),
        current_version: None,
        policy: None,
    };
    Ok(Response::from_json(&body)?.with_status(ErrorCode::Unavailable.status()))
}

fn failed(error: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(format!("{error:#}"))
}

/// The time, from `Date.now()`.
fn now() -> Millis {
    Clock::default().now()
}

/// The organization namespace restricted to [`routing::JURISDICTION`].
fn organizations(env: &Env) -> Result<ObjectNamespace> {
    let namespace = env.durable_object(routing::ORGANIZATIONS)?;
    let restrict = Reflect::get(namespace.as_ref(), &JsValue::from_str("jurisdiction"))?
        .dyn_into::<Function>()?;
    Ok(restrict
        .call1(
            namespace.as_ref(),
            &JsValue::from_str(routing::JURISDICTION),
        )?
        .unchecked_into())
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

/// The checkpoint key derived from the master key, or `None` when the
/// secret is missing or malformed.
fn checkpoint_key(env: &Env) -> Option<SigningKey> {
    let secret = env.secret(MASTER_KEY).ok()?;
    match ServerKeys::parse(&secret.to_string()) {
        Ok(keys) => Some(keys.checkpoint),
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

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: worker::Context) -> Result<Response> {
    match routing::route(&request.path()) {
        Route::Organization(org) => {
            organizations(&env)?
                .id_from_name(&org.to_string())?
                .get_stub()?
                .fetch_with_request(request)
                .await
        }
        Route::Front => unavailable(),
    }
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
}

impl DurableObject for Organization {
    fn new(state: State, env: Env) -> Self {
        let storage = OrganizationDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the organization's storage: {error:#}"));
        Self {
            state,
            env,
            storage,
        }
    }

    async fn fetch(&self, request: Request) -> Result<Response> {
        let now = now();
        let wanted = self
            .storage
            .wanted_alarm(
                &settings(&self.env),
                checkpoint_key(&self.env).is_some(),
                webhook::webhook(&self.env).is_some(),
                now,
            )
            .map_err(failed)?;
        let rearmed = keep_armed(&self.state.storage(), wanted, now).await?;
        if request.path() == routing::WATCHDOG_PATH {
            return watched(rearmed);
        }
        unavailable()
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let key = checkpoint_key(&self.env);
        if key.is_none() {
            console_error!("organization alarm: no {MASTER_KEY}, no checkpoints written");
        }
        let webhook = webhook::webhook(&self.env);
        let (ran, next) = self
            .storage
            .alarm(&settings(&self.env), key.as_ref(), webhook.as_ref(), now)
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

    async fn fetch(&self, _request: Request) -> Result<Response> {
        let now = now();
        let wanted = self.storage.wanted_alarm(now).map_err(failed)?;
        keep_armed(&self.state.storage(), wanted, now).await?;
        unavailable()
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let (ran, next) = self.storage.alarm(now).await.map_err(failed)?;
        report(&self.env, "account", &ran);
        arm(&self.state.storage(), next, now).await?;
        Response::empty()
    }
}
