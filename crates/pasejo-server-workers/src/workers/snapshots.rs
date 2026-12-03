// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Snapshots in R2 and the operator's restore routes, over workerd.
//!
//! The organization alarm writes the nightly snapshot through [`R2`]. The
//! front answers `/_operator/orgs/{org}/…` (see [`crate::operator`]) and
//! drives the organization's object through its internal paths. A
//! point-in-time recovery takes three calls to the object: it looks up the
//! bookmark for the time and arranges the restore for its next start, it
//! restarts with `ctx.abort()`, and the restarted object, now holding the
//! restored storage, records `org.restore` in the organization's chain.

use js_sys::{Function, Promise, Reflect};
use pasejo_protocol::Id;
use pasejo_server_core::api::Reply;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use worker::{Env, Request, Response, Result, Stub, console_error};

use super::{Organization, call, failed, now, organizations, respond, server_keys};
use crate::operator::{
    self, Call, PointInTime, RECOVERY_RECORD_PATH, RECOVERY_RESTART_PATH, RECOVERY_SCHEDULE_PATH,
    RecordRecovery, RestoreReport, RestoreSnapshot, SNAPSHOT_RESTORE_PATH, SNAPSHOT_TAKE_PATH,
    Scheduled,
};
use crate::snapshot::{
    Bucket, check_point_in_time, delete_snapshots, point_in_time_detail, restore_from_bucket,
    snapshot_days, write_snapshot,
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
    if !operator::authorized(header.as_deref(), expected.as_deref()) {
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
                Ok(report) => reply(200, &report),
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
            point_in_time(&stub, PointInTime { org, time }).await
        }
    }
}

/// Runs a point-in-time recovery of `org`'s object and records it.
async fn point_in_time(stub: &Stub, point: PointInTime) -> Result<Response> {
    if let Err(error) = check_point_in_time(point.time, now()) {
        return refused(400, format!("{error:#}"));
    }
    let scheduled = match ask::<Scheduled>(stub, RECOVERY_SCHEDULE_PATH, &point).await? {
        Ok(scheduled) => scheduled,
        Err(error) => return refused(502, error),
    };
    // The object resets itself here, so this call fails by design.
    if let Ok(answer) = call(stub, RECOVERY_RESTART_PATH, &point).await
        && answer.status_code() != 200
    {
        console_error!(
            "recovery of {}: restart answered {}",
            point.org,
            answer.status_code()
        );
    }
    let record = RecordRecovery {
        org: point.org,
        time: point.time,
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
            Ok(point) => schedule(organization, &point).await,
            Err(_) => refused(400, "malformed point in time"),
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
    let (Some(keys), Some(bucket)) = (
        server_keys(&organization.env),
        R2::from_env(&organization.env),
    ) else {
        return refused(503, "no master key or no snapshot bucket");
    };
    match write_snapshot(&organization.storage, &bucket, &keys, now()).await {
        Ok(key) => reply(200, &json!({ "key": key })),
        Err(error) => refused(500, format!("{error:#}")),
    }
}

async fn restore_snapshot(
    organization: &Organization,
    restore: &RestoreSnapshot,
) -> Result<Response> {
    let (Some(keys), Some(bucket)) = (
        server_keys(&organization.env),
        R2::from_env(&organization.env),
    ) else {
        return refused(503, "no master key or no snapshot bucket");
    };
    match restore_from_bucket(
        &organization.storage,
        &bucket,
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
                },
            )
        }
        Err(error) => refused(409, format!("{error:#}")),
    }
}

async fn schedule(organization: &Organization, point: &PointInTime) -> Result<Response> {
    if !holds(organization, point.org)? {
        return refused(409, "the object holds another organization");
    }
    if let Err(error) = check_point_in_time(point.time, now()) {
        return refused(400, format!("{error:#}"));
    }
    #[allow(clippy::cast_precision_loss)]
    let time = JsValue::from_f64(point.time as f64);
    let bookmark = storage_text(organization, "getBookmarkForTime", time).await?;
    let undo = storage_text(
        organization,
        "onNextSessionRestoreBookmark",
        JsValue::from_str(&bookmark),
    )
    .await?;
    reply(200, &Scheduled { bookmark, undo })
}

async fn record_recovery(organization: &Organization, record: RecordRecovery) -> Result<Response> {
    let Some(keys) = server_keys(&organization.env) else {
        return refused(503, "no master key");
    };
    if !holds(organization, record.org)? {
        return refused(409, "the object holds another organization");
    }
    let detail = point_in_time_detail(record.time, &record.bookmark, &record.undo);
    match organization
        .storage
        .record_restore(&keys, record.org, detail, now())
        .await
    {
        Ok(seq) => reply(200, &seq),
        Err(error) => refused(500, format!("{error:#}")),
    }
}
