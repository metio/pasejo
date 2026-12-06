// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Snapshots in R2 and the operator's routes, over workerd.
//!
//! The organization alarm writes the nightly snapshot through [`R2`],
//! sealed under the `SNAPSHOT_KEY` secret, at the `SNAPSHOT_TIME` of day.
//! The front answers `/_operator/orgs/{org}/…` (see [`crate::operator`])
//! once Cloudflare Access and the operator's token both admit the request,
//! and drives the organization's object through its internal paths. A
//! point-in-time recovery, and the undo of one, take three calls to the
//! object: it arranges the restore of a bookmark for its next start, it
//! restarts with `ctx.abort()`, and the restarted object, now holding the
//! restored storage, records `org.restore` in the organization's chain.

use std::cell::RefCell;

use js_sys::{Function, Promise, Reflect};
use pasejo_protocol::crypto::Key;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::Reply;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use worker::{Env, Fetch, Request, Response, Result, Stub, Url, console_error};

use super::sql::D1;
use super::{Organization, call, failed, now, organizations, respond, server_keys};
use crate::DirectoryDatabase;
use crate::access::{self, AccessConfig, Keys, Verdict};
use crate::operator::{
    self, Call, PointInTime, RECOVERY_BOOKMARK_PATH, RECOVERY_RECORD_PATH, RECOVERY_RESTART_PATH,
    RECOVERY_SCHEDULE_PATH, RecordRecovery, RestoreBookmark, RestoreReport, RestoreSnapshot,
    SNAPSHOT_RESTORE_PATH, SNAPSHOT_TAKE_PATH, Scheduled,
};
use crate::routing;
use crate::snapshot::{
    self, Bucket, DEFAULT_TIME_OF_DAY, Restored, bookmark_detail, check_point_in_time,
    delete_snapshots, is_bookmark, list_restored, parse_key, parse_time_of_day,
    point_in_time_detail, restore_from_bucket, snapshot_days, write_snapshot,
};

/// The binding of the snapshot bucket.
pub const SNAPSHOTS: &str = "SNAPSHOTS";

/// The snapshot bucket, an R2 binding.
pub struct R2(worker::Bucket);

impl R2 {
    /// The bucket bound as [`SNAPSHOTS`], if the Worker has one.
    pub fn from_env(env: &Env) -> Option<Self> {
        env.bucket(SNAPSHOTS).ok().map(Self)
    }
}

impl Bucket for R2 {
    async fn put(&self, key: &str, body: Vec<u8>) -> anyhow::Result<()> {
        self.0
            .put(key, body)
            .execute()
            .await
            .map(drop)
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    async fn get(&self, key: &str) -> anyhow::Result<Option<Vec<u8>>> {
        let Some(object) = self
            .0
            .get(key)
            .execute()
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?
        else {
            return Ok(None);
        };
        let Some(body) = object.body() else {
            return Ok(None);
        };
        Ok(Some(
            body.bytes()
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?,
        ))
    }

    async fn list(&self, prefix: &str) -> anyhow::Result<Vec<String>> {
        let mut keys = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut listing = self.0.list().prefix(prefix);
            if let Some(cursor) = cursor.take() {
                listing = listing.cursor(cursor);
            }
            let page = listing
                .execute()
                .await
                .map_err(|error| anyhow::anyhow!("{error}"))?;
            keys.extend(page.objects().iter().map(worker::Object::key));
            match (page.truncated(), page.cursor()) {
                (true, Some(next)) => cursor = Some(next),
                _ => break,
            }
        }
        keys.sort();
        Ok(keys)
    }

    async fn delete(&self, keys: &[String]) -> anyhow::Result<()> {
        self.0
            .delete_multiple(keys.to_vec())
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
}

/// A JSON reply to the operator.
fn reply(status: u16, body: &impl Serialize) -> Result<Response> {
    respond(Reply::json(status, body))
}

fn refused(status: u16, message: impl std::fmt::Display) -> Result<Response> {
    reply(status, &json!({ "error": message.to_string() }))
}

/// Calls the organization object's internal `path` and reads its JSON
/// answer, or the error it answered.
async fn ask<T: DeserializeOwned>(
    stub: &Stub,
    path: &str,
    body: &impl Serialize,
) -> Result<std::result::Result<T, String>> {
    let mut answer = call(stub, path, body).await?;
    if answer.status_code() == 200 {
        Ok(Ok(answer.json::<T>().await?))
    } else {
        Ok(Err(answer.text().await.unwrap_or_default()))
    }
}

/// The snapshot key from the `SNAPSHOT_KEY` secret; a malformed one is
/// logged and treated as missing.
pub fn snapshot_key(env: &Env) -> Option<Key> {
    let text = env.secret(snapshot::KEY).ok()?.to_string();
    parse_key(&text)
        .inspect_err(|error| console_error!("{}: {error:#}", snapshot::KEY))
        .ok()
}

/// The time of day snapshots are written at, from `SNAPSHOT_TIME`; a
/// malformed value is logged and the default used.
pub fn time_of_day(env: &Env) -> Millis {
    env.var(snapshot::TIME)
        .ok()
        .map_or(DEFAULT_TIME_OF_DAY, |text| {
            parse_time_of_day(&text.to_string())
                .inspect_err(|error| console_error!("{error:#}"))
                .unwrap_or(DEFAULT_TIME_OF_DAY)
        })
}

/// Whether the Worker writes snapshots: it needs the bucket and the key.
pub fn configured(env: &Env) -> bool {
    R2::from_env(env).is_some() && snapshot_key(env).is_some()
}

thread_local! {
    /// The Access key set this isolate fetched last.
    static ACCESS_KEYS: RefCell<Option<Keys>> = const { RefCell::new(None) };
}

async fn fetch_access_keys(config: &AccessConfig, now: Millis) -> Result<Keys> {
    let mut answer = Fetch::Url(Url::parse(&config.certs_url())?).send().await?;
    if answer.status_code() != 200 {
        return Err(failed(format!(
            "the Access key set answered {}",
            answer.status_code()
        )));
    }
    Keys::parse(&answer.bytes().await?, now).map_err(failed)
}

/// The cached Access key set, fetched when missing or stale.
async fn cached_access_keys(config: &AccessConfig, now: Millis) -> Result<Keys> {
    if let Some(keys) = ACCESS_KEYS.with_borrow(|keys| keys.clone().filter(|keys| keys.fresh(now)))
    {
        return Ok(keys);
    }
    refetch_access_keys(config, now).await
}

/// Fetches the Access key set and caches it.
async fn refetch_access_keys(config: &AccessConfig, now: Millis) -> Result<Keys> {
    let keys = fetch_access_keys(config, now).await?;
    ACCESS_KEYS.set(Some(keys.clone()));
    Ok(keys)
}

/// Whether Cloudflare Access admitted the request: its JWT verifies under
/// the team's key set, which is fetched when missing, stale, or lacking the
/// token's key.
async fn admitted_by_access(env: &Env, request: &Request) -> Result<bool> {
    let var = |name| env.var(name).ok().map(|value| value.to_string());
    let Some(config) = AccessConfig::from_vars(
        var(access::TEAM_DOMAIN).as_deref(),
        var(access::AUDIENCE).as_deref(),
    ) else {
        return Ok(false);
    };
    let Some(jwt) = request.headers().get(access::JWT_HEADER)? else {
        return Ok(false);
    };
    let now = now();
    let keys = cached_access_keys(&config, now).await?;
    let verdict = match access::verify(&jwt, &config, &keys, now) {
        Verdict::UnknownKey if keys.may_refetch(now) => {
            let keys = refetch_access_keys(&config, now).await?;
            access::verify(&jwt, &config, &keys, now)
        }
        verdict => verdict,
    };
    match verdict {
        Verdict::Valid { email } => {
            console_error!(
                "operator request {} {} by {}",
                request.method(),
                request.path(),
                email.as_deref().unwrap_or("an unnamed Access identity")
            );
            Ok(true)
        }
        Verdict::UnknownKey => Ok(false),
        Verdict::Invalid(reason) => {
            console_error!("operator request refused by Access: {reason}");
            Ok(false)
        }
    }
}

/// The front's handler of `/_operator/founding/requests…` (see
/// [`crate::founding`]), admitted exactly as the restore routes are.
pub async fn founding(request: Request, env: &Env) -> Result<Response> {
    let expected = env
        .secret(operator::TOKEN_SHA256)
        .ok()
        .map(|secret| secret.to_string());
    let Some(call) = crate::founding::route(request.method().as_ref(), &request.path()) else {
        return refused(404, "no such route");
    };
    let header = request.headers().get("authorization")?;
    if !operator::authorized(header.as_deref(), expected.as_deref())
        || !admitted_by_access(env, &request).await?
    {
        return refused(404, "no such route");
    }
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    respond(crate::founding::operate(&directory, call, now()).await)
}

/// The front's handler of `/_operator/orgs/{org}/…`.
pub async fn operator(mut request: Request, env: &Env) -> Result<Response> {
    let expected = env
        .secret(operator::TOKEN_SHA256)
        .ok()
        .map(|secret| secret.to_string());
    let Some((org, call)) = operator::route(request.method().as_ref(), &request.path()) else {
        return refused(404, "no such route");
    };
    let header = request.headers().get("authorization")?;
    if !operator::authorized(header.as_deref(), expected.as_deref())
        || !admitted_by_access(env, &request).await?
    {
        return refused(404, "no such route");
    }
    let stub = organizations(env)?
        .id_from_name(&org.to_string())?
        .get_stub()?;
    match call {
        Call::ListSnapshots | Call::DeleteSnapshots => {
            let Some(bucket) = R2::from_env(env) else {
                return refused(503, "no snapshot bucket");
            };
            if call == Call::ListSnapshots {
                match snapshot_days(&bucket, org).await {
                    Ok(days) => reply(200, &json!({ "days": days })),
                    Err(error) => refused(502, format!("{error:#}")),
                }
            } else {
                match delete_snapshots(&bucket, org).await {
                    Ok(deleted) => reply(200, &json!({ "deleted": deleted })),
                    Err(error) => refused(502, format!("{error:#}")),
                }
            }
        }
        Call::TakeSnapshot => {
            match ask::<serde_json::Value>(&stub, SNAPSHOT_TAKE_PATH, &json!({ "org": org }))
                .await?
            {
                Ok(written) => reply(200, &written),
                Err(error) => refused(502, error),
            }
        }
        Call::RestoreSnapshot => {
            let Ok(body) = request.json::<serde_json::Value>().await else {
                return refused(400, "malformed body");
            };
            let Some(day) = body.get("day").and_then(serde_json::Value::as_str) else {
                return refused(400, "name the day of the snapshot");
            };
            let restore = RestoreSnapshot {
                org,
                day: day.to_owned(),
            };
            match ask::<RestoreReport>(&stub, SNAPSHOT_RESTORE_PATH, &restore).await? {
                Ok(report) => list(env, org, report).await,
                Err(error) => refused(502, error),
            }
        }
        Call::RestorePointInTime => {
            let Ok(body) = request.json::<serde_json::Value>().await else {
                return refused(400, "malformed body");
            };
            let Some(time) = body.get("time").and_then(serde_json::Value::as_u64) else {
                return refused(400, "name the time in milliseconds");
            };
            if let Err(error) = check_point_in_time(time, now()) {
                return refused(400, format!("{error:#}"));
            }
            let point = PointInTime { org, time };
            recover(&stub, org, Some(time), RECOVERY_SCHEDULE_PATH, &point).await
        }
        Call::UndoRecovery => {
            let Ok(body) = request.json::<serde_json::Value>().await else {
                return refused(400, "malformed body");
            };
            let Some(bookmark) = body
                .get("bookmark")
                .and_then(serde_json::Value::as_str)
                .filter(|bookmark| is_bookmark(bookmark))
            else {
                return refused(400, "name the undo bookmark");
            };
            let target = RestoreBookmark {
                org,
                bookmark: bookmark.to_owned(),
            };
            recover(&stub, org, None, RECOVERY_BOOKMARK_PATH, &target).await
        }
    }
}

/// Lists the organization a snapshot restore wrote in the directory, which
/// an object restored from nothing lacks, and answers the report.
async fn list(env: &Env, org: Id, report: RestoreReport) -> Result<Response> {
    let (Some(name), Some(created)) = (report.name.clone(), report.created) else {
        return reply(200, &report);
    };
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    let restored = Restored {
        org,
        name,
        created,
        taken: 0,
        rows: report.rows.unwrap_or_default(),
    };
    match list_restored(&directory, &restored).await {
        Ok(()) => reply(200, &report),
        Err(error) => refused(
            207,
            format!("restored, but the directory does not list it: {error:#}"),
        ),
    }
}

/// Arranges a recovery through the object's `schedule_path`, restarts the
/// object and records the recovery.
async fn recover(
    stub: &Stub,
    org: Id,
    time: Option<Millis>,
    schedule_path: &str,
    body: &impl Serialize,
) -> Result<Response> {
    let scheduled = match ask::<Scheduled>(stub, schedule_path, body).await? {
        Ok(scheduled) => scheduled,
        Err(error) => return refused(502, error),
    };
    // The object resets itself here, so this call fails by design.
    if let Ok(answer) = call(stub, RECOVERY_RESTART_PATH, &json!({ "org": org })).await
        && answer.status_code() != 200
    {
        console_error!(
            "recovery of {org}: restart answered {}",
            answer.status_code()
        );
    }
    let record = RecordRecovery {
        org,
        time,
        bookmark: scheduled.bookmark.clone(),
        undo: scheduled.undo.clone(),
    };
    let mut recorded = ask::<u64>(stub, RECOVERY_RECORD_PATH, &record).await?;
    if recorded.is_err() {
        recorded = ask::<u64>(stub, RECOVERY_RECORD_PATH, &record).await?;
    }
    let status = if recorded.is_ok() { 200 } else { 207 };
    reply(
        status,
        &RestoreReport {
            event: recorded.ok(),
            rows: None,
            undo: Some(scheduled.undo),
            name: None,
            created: None,
        },
    )
}

/// Calls `ctx.storage.<method>(argument)` and awaits its promise of text.
async fn storage_text(
    organization: &Organization,
    method: &str,
    argument: JsValue,
) -> Result<String> {
    let storage: JsValue = AsRef::<JsValue>::as_ref(organization.state.storage().as_raw()).clone();
    let function = Reflect::get(&storage, &JsValue::from_str(method))?.dyn_into::<Function>()?;
    let promise = function.call1(&storage, &argument)?.dyn_into::<Promise>()?;
    JsFuture::from(promise)
        .await?
        .as_string()
        .ok_or_else(|| failed(format!("{method} answered no bookmark")))
}

/// Resets the object, which completes an arranged recovery on its next
/// start.
fn abort(organization: &Organization) -> Result<()> {
    let state: &JsValue = organization.state.as_raw().as_ref();
    let function = Reflect::get(state, &JsValue::from_str("abort"))?.dyn_into::<Function>()?;
    function.call1(state, &JsValue::from_str("point-in-time recovery"))?;
    Ok(())
}

/// Whether the object holds `org`, or holds no organization.
fn holds(organization: &Organization, org: Id) -> Result<bool> {
    Ok(organization
        .storage
        .held_org()
        .map_err(failed)?
        .is_none_or(|held| held == org))
}

/// Answers the object's internal snapshot and recovery paths, or `None`
/// for any other path.
pub async fn object_call(
    organization: &Organization,
    path: &str,
    request: &mut Request,
) -> Option<Result<Response>> {
    let handled = match path {
        SNAPSHOT_TAKE_PATH => take(organization).await,
        SNAPSHOT_RESTORE_PATH => match request.json::<RestoreSnapshot>().await {
            Ok(restore) => restore_snapshot(organization, &restore).await,
            Err(_) => refused(400, "malformed restore"),
        },
        RECOVERY_SCHEDULE_PATH => match request.json::<PointInTime>().await {
            Ok(point) => schedule_time(organization, &point).await,
            Err(_) => refused(400, "malformed point in time"),
        },
        RECOVERY_BOOKMARK_PATH => match request.json::<RestoreBookmark>().await {
            Ok(target) => schedule_bookmark(organization, &target).await,
            Err(_) => refused(400, "malformed bookmark"),
        },
        RECOVERY_RESTART_PATH => abort(organization).and_then(|()| Response::empty()),
        RECOVERY_RECORD_PATH => match request.json::<RecordRecovery>().await {
            Ok(record) => record_recovery(organization, record).await,
            Err(_) => refused(400, "malformed record"),
        },
        _ => return None,
    };
    Some(handled)
}

async fn take(organization: &Organization) -> Result<Response> {
    let (Some(key), Some(bucket)) = (
        snapshot_key(&organization.env),
        R2::from_env(&organization.env),
    ) else {
        return refused(503, "no snapshot key or no snapshot bucket");
    };
    match write_snapshot(&organization.storage, &bucket, &key, now()).await {
        Ok(written) => reply(200, &json!({ "key": written })),
        Err(error) => refused(500, format!("{error:#}")),
    }
}

async fn restore_snapshot(
    organization: &Organization,
    restore: &RestoreSnapshot,
) -> Result<Response> {
    let (Some(keys), Some(key), Some(bucket)) = (
        server_keys(&organization.env),
        snapshot_key(&organization.env),
        R2::from_env(&organization.env),
    ) else {
        return refused(503, "no master key, no snapshot key or no snapshot bucket");
    };
    match restore_from_bucket(
        &organization.storage,
        &bucket,
        &key,
        &keys,
        restore.org,
        &restore.day,
        now(),
    )
    .await
    {
        Ok((restored, event)) => {
            organization.logs.clear();
            reply(
                200,
                &RestoreReport {
                    event: Some(event),
                    rows: Some(restored.rows),
                    undo: None,
                    name: Some(restored.name),
                    created: Some(restored.created),
                },
            )
        }
        Err(error) => refused(409, format!("{error:#}")),
    }
}

/// Arranges the restore of `bookmark` for the object's next start and
/// answers the undo bookmark with it.
async fn arrange(organization: &Organization, bookmark: String) -> Result<Response> {
    let undo = storage_text(
        organization,
        "onNextSessionRestoreBookmark",
        JsValue::from_str(&bookmark),
    )
    .await?;
    reply(200, &Scheduled { bookmark, undo })
}

async fn schedule_time(organization: &Organization, point: &PointInTime) -> Result<Response> {
    if !holds(organization, point.org)? {
        return refused(409, "the object holds another organization");
    }
    if let Err(error) = check_point_in_time(point.time, now()) {
        return refused(400, format!("{error:#}"));
    }
    #[allow(clippy::cast_precision_loss)]
    let time = JsValue::from_f64(point.time as f64);
    let bookmark = storage_text(organization, "getBookmarkForTime", time).await?;
    arrange(organization, bookmark).await
}

async fn schedule_bookmark(
    organization: &Organization,
    target: &RestoreBookmark,
) -> Result<Response> {
    if !holds(organization, target.org)? {
        return refused(409, "the object holds another organization");
    }
    if !is_bookmark(&target.bookmark) {
        return refused(400, "malformed bookmark");
    }
    arrange(organization, target.bookmark.clone()).await
}

async fn record_recovery(organization: &Organization, record: RecordRecovery) -> Result<Response> {
    let Some(keys) = server_keys(&organization.env) else {
        return refused(503, "no master key");
    };
    if !holds(organization, record.org)? {
        return refused(409, "the object holds another organization");
    }
    let detail = record.time.map_or_else(
        || bookmark_detail(&record.bookmark, &record.undo),
        |time| point_in_time_detail(time, &record.bookmark, &record.undo),
    );
    match organization
        .storage
        .record_restore(&keys, record.org, detail, now())
        .await
    {
        Ok(seq) => reply(200, &seq),
        Err(error) => refused(500, format!("{error:#}")),
    }
}
