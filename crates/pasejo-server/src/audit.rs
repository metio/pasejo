// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hash-chained audit log. Each organization has a chain of its own,
//! and events outside any organization go to the server's chain.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;
use std::time::Duration;

use hmac::{Hmac, Mac};
use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::{Id, Millis};
pub use pasejo_server_core::audit::{Event, SERVER_CHAIN, chain};
use pasejo_server_core::audit::{Origin, Sealer, add_cosignature, chain_org, is_alert};
use pasejo_server_core::storage::{AuditStorage, StorageError};
use sha2::Sha256;

use crate::error::{ApiError, ApiResult};
use crate::state::{Actor, AppState, RequestCtx};

pub struct Audit {
    lock: tokio::sync::Mutex<()>,
    stdout: bool,
    checkpoint_every: u64,
}

impl Audit {
    #[must_use]
    pub fn new(config: &crate::config::Audit) -> Self {
        Self {
            lock: tokio::sync::Mutex::new(()),
            stdout: config.stdout,
            checkpoint_every: config.checkpoint_every,
        }
    }
}

/// The head of `org`'s membership log, which checkpoints name; `None` for
/// the server's chain or an organization whose log is unavailable.
async fn log_head(state: &AppState, org: Option<Id>) -> Option<pasejo_protocol::Hash> {
    match org {
        Some(org) => state
            .logs
            .get(&state.db, org)
            .await
            .ok()
            .map(|log| log.head()),
        None => None,
    }
}

fn sealer(
    state: &AppState,
    log_head: Option<pasejo_protocol::Hash>,
) -> Sealer<'_, ed25519_dalek::SigningKey> {
    Sealer {
        now: state.now(),
        log_head,
        checkpoint_every: state.audit.checkpoint_every,
        key: &state.keys.checkpoint,
    }
}

/// Records an event for the request behind `ctx`, or for no request.
///
/// # Errors
///
/// Fails when the event cannot be stored; callers must then not serve
/// what the event describes.
pub async fn record(
    state: &AppState,
    ctx: Option<&RequestCtx>,
    event: Event,
) -> ApiResult<AuditEvent> {
    let actor = ctx.map_or_else(Actor::default, RequestCtx::actor);
    let origin = Origin {
        user: actor.user,
        device: actor.device,
        session_kind: actor.session_kind,
        ip: ctx.map(|ctx| ctx.ip.to_string()),
        user_agent: ctx.and_then(|ctx| ctx.user_agent.clone()),
    };
    let log_head = log_head(state, event.org).await;
    let chain = chain(event.org);
    let _guard = state.audit.lock.lock().await;
    let sealer = sealer(state, log_head);
    let audit_event = state
        .db
        .append_audit(&chain, |head| {
            sealer
                .seal(head, event, origin)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await?;
    state.metrics.audit_events.fetch_add(1, Ordering::Relaxed);
    if audit_event.outcome != "ok" {
        state.metrics.refusals.fetch_add(1, Ordering::Relaxed);
    }
    if let Some(ctx) = ctx {
        ctx.mark_audited();
    }
    if state.audit.stdout
        && let Ok(line) = serde_json::to_string(&audit_event)
    {
        println!("{line}");
    }
    if is_alert(&audit_event) {
        state.webhook_wake.notify_one();
    }
    Ok(audit_event)
}

/// Writes a checkpoint for every chain with events newer than its last
/// checkpoint and older than the configured interval.
///
/// # Errors
///
/// Fails when the database does.
pub async fn checkpoint_due(state: &AppState) -> ApiResult<usize> {
    let now = state.now();
    let interval = state.config.audit.checkpoint_interval_seconds * 1_000;
    let mut written = 0;
    for chain in state.db.chains_due(now.saturating_sub(interval)).await? {
        if checkpoint_chain(state, &chain).await? {
            written += 1;
        }
    }
    Ok(written)
}

/// Writes a checkpoint of `chain`'s head when events follow its last
/// checkpoint; answers whether it wrote one.
///
/// # Errors
///
/// Fails when the database does.
pub async fn checkpoint_chain(state: &AppState, chain: &str) -> ApiResult<bool> {
    let org = chain_org(chain);
    let log_head = log_head(state, org).await;
    let _guard = state.audit.lock.lock().await;
    let sealer = sealer(state, log_head);
    Ok(state
        .db
        .checkpoint_head(chain, |head| {
            sealer
                .checkpoint_head(org, head)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await?)
}

/// Events of a chain after `since`, at most `limit`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn events(
    state: &AppState,
    chain: &str,
    since: u64,
    limit: u64,
) -> ApiResult<Vec<AuditEvent>> {
    Ok(state.db.audit_events(chain, since, limit).await?)
}

/// Checkpoints of a chain after `since`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn checkpoints(
    state: &AppState,
    chain: &str,
    since: u64,
) -> ApiResult<Vec<(u64, Checkpoint)>> {
    Ok(state.db.checkpoints(chain, since).await?)
}

/// Adds a co-signature to a checkpoint after verifying it.
///
/// # Errors
///
/// Fails when the checkpoint is unknown or the signature does not verify.
pub async fn cosign(
    state: &AppState,
    chain: &str,
    seq: u64,
    signature: Signature,
    key: &[u8; 32],
) -> ApiResult<()> {
    let _guard = state.audit.lock.lock().await;
    let found = state
        .db
        .update_cosignatures(chain, seq, |payload, cosignatures| {
            add_cosignature(payload, cosignatures, signature, key)
        })
        .await?;
    if found {
        Ok(())
    } else {
        Err(ApiError::not_found("no such checkpoint"))
    }
}

/// Removes events older than `before`, keeping every event after the last
/// checkpoint written before the cut so the rest stays verifiable.
///
/// # Errors
///
/// Fails when the database does.
pub async fn prune(state: &AppState, before: Millis) -> ApiResult<u64> {
    let _guard = state.audit.lock.lock().await;
    let mut removed = 0;
    for chain in state.db.audit_chains().await? {
        removed += state.db.prune_audit(&chain, before).await?;
    }
    Ok(removed)
}

type HmacSha256 = Hmac<Sha256>;

/// The sink name under which the webhook's positions are stored.
const WEBHOOK_SINK: &str = "webhook";

/// The webhook signature header value over `timestamp.body`.
#[must_use]
pub fn webhook_signature(secret: &[u8], timestamp: Millis, body: &[u8]) -> String {
    let mut mac = HmacSha256::new_from_slice(secret)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    let mut text = String::from("sha256=");
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Delivers one batch per chain to the webhook and advances its position.
///
/// # Errors
///
/// Fails when the webhook refuses a batch; positions stay where they were.
pub async fn deliver_webhook(state: &AppState, secret: &[u8]) -> anyhow::Result<usize> {
    let Some(webhook) = &state.config.audit.webhook else {
        return Ok(0);
    };
    let mut delivered = 0;
    for chain in state.db.audit_chains().await? {
        let position = state.db.sink_position(WEBHOOK_SINK, &chain).await?;
        let since = position.unwrap_or(0);
        let batch = events(state, &chain, since, webhook.batch as u64)
            .await
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        let Some(last) = batch.last().map(|event| event.seq) else {
            continue;
        };
        let alert = batch.iter().any(is_alert);
        let body = serde_json::to_vec(
            &serde_json::json!({"chain": chain, "alert": alert, "events": batch}),
        )?;
        let timestamp = state.now();
        let response = state
            .http
            .post(webhook.url.clone())
            .header("content-type", "application/json")
            .header("pasejo-timestamp", timestamp.to_string())
            .header(
                "pasejo-signature",
                webhook_signature(secret, timestamp, &body),
            )
            .body(body)
            .send()
            .await?;
        if !response.status().is_success() {
            anyhow::bail!("webhook answered {}", response.status());
        }
        state
            .db
            .set_sink_position(WEBHOOK_SINK, &chain, last)
            .await?;
        delivered += batch.len();
    }
    Ok(delivered)
}

/// Runs webhook delivery until the process ends, backing off on failure.
pub async fn webhook_loop(state: AppState) {
    let Some(webhook) = state.config.audit.webhook.clone() else {
        return;
    };
    let secret = match std::fs::read(&webhook.secret_file) {
        Ok(secret) => zeroize::Zeroizing::new(secret.trim_ascii().to_vec()),
        Err(error) => {
            tracing::error!(%error, "cannot read the webhook secret; audit webhook disabled");
            return;
        }
    };
    let mut backoff = Duration::from_secs(1);
    loop {
        match deliver_webhook(&state, &secret).await {
            Ok(delivered) => {
                backoff = Duration::from_secs(1);
                if delivered == 0 {
                    tokio::select! {
                        () = state.webhook_wake.notified() => {}
                        () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "audit webhook delivery failed");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(300));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_signatures_cover_timestamp_and_body() {
        let first = webhook_signature(b"secret", 1, b"{}");
        assert!(first.starts_with("sha256="));
        assert_eq!(first.len(), 7 + 64);
        assert_ne!(first, webhook_signature(b"secret", 2, b"{}"));
        assert_ne!(first, webhook_signature(b"secret", 1, b"{ }"));
        assert_ne!(first, webhook_signature(b"other", 1, b"{}"));
    }
}
