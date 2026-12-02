// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hash-chained audit log. Each organization and each account has a
//! chain of its own, events naming neither go to the operator's chain, and
//! signed tree heads commit to the heads of all of them.

use std::sync::atomic::Ordering;
use std::time::Duration;

use pasejo_protocol::api::AuditAnchor;
use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint};
use pasejo_protocol::envelope::Signature;
use pasejo_protocol::tree::TreeHead;
use pasejo_protocol::{Id, Millis};
pub use pasejo_server_core::audit::{Event, SERVER_CHAIN, account_chain, chain};
use pasejo_server_core::audit::{
    Origin, Sealer, TreeSealer, add_cosignature, chain_org, checkpoint_chain as checkpoint_with,
    is_alert, proof_for, prune_chains,
};
use pasejo_server_core::maintenance::Policy;
use pasejo_server_core::storage::{AuditStorage, StorageError};
use pasejo_server_core::webhook;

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
    let chain = event.chain(&origin);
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
    let log_head = log_head(state, chain_org(chain)).await;
    let _guard = state.audit.lock.lock().await;
    Ok(checkpoint_with(&state.db, chain, &sealer(state, log_head)).await?)
}

/// Signs a tree head over every chain's head when one is due, and answers
/// whether it signed one.
///
/// One is due at once when there is none yet, else once the latest is older
/// than the configured interval and a chain moved since.
///
/// # Errors
///
/// Fails when the database does.
pub async fn sign_tree_due(state: &AppState) -> ApiResult<bool> {
    let _guard = state.audit.lock.lock().await;
    let sealer = TreeSealer {
        now: state.now(),
        interval: state.config.audit.tree_interval_seconds * 1_000,
        key: &state.keys.checkpoint,
    };
    Ok(state
        .db
        .sign_tree(|latest, leaves| {
            sealer
                .seal(latest.as_ref(), &leaves)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await?)
}

/// The latest tree head and the inclusion proof of `chain`'s leaf in it.
///
/// # Errors
///
/// Fails when the database does.
pub async fn anchor(state: &AppState, chain: &str) -> ApiResult<AuditAnchor> {
    Ok(match state.db.latest_tree().await? {
        Some((head, leaves)) => AuditAnchor {
            proof: proof_for(&leaves, chain),
            head: Some(head),
        },
        None => AuditAnchor {
            head: None,
            proof: None,
        },
    })
}

/// Tree heads after `since` up to `until`, at most `limit`.
///
/// # Errors
///
/// Fails when the database does.
pub async fn tree_heads(
    state: &AppState,
    since: u64,
    until: u64,
    limit: u64,
) -> ApiResult<Vec<TreeHead>> {
    Ok(state.db.tree_heads(since, until, limit).await?)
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
    Ok(prune_chains(&state.db, before).await?)
}

/// The webhook signature header value over `timestamp.body`.
pub use pasejo_server_core::webhook::signature as webhook_signature;

/// Posts deliveries to the configured webhook with the server's client.
struct Reqwest<'a> {
    client: &'a reqwest::Client,
    url: &'a reqwest::Url,
}

impl webhook::Transport for Reqwest<'_> {
    async fn post(&self, delivery: webhook::Delivery) -> anyhow::Result<bool> {
        let response = self
            .client
            .post(self.url.clone())
            .header("content-type", "application/json")
            .header("pasejo-timestamp", delivery.timestamp.to_string())
            .header("pasejo-signature", delivery.signature)
            .body(delivery.body)
            .send()
            .await?;
        Ok(response.status().is_success())
    }
}

/// Delivers one batch per chain to the webhook and advances its position.
///
/// # Errors
///
/// Fails when the webhook refuses a batch; positions stay where they were.
pub async fn deliver_webhook(
    state: &AppState,
    secret: &[u8],
) -> anyhow::Result<webhook::Delivered> {
    let Some(config) = &state.config.audit.webhook else {
        return Ok(webhook::Delivered::default());
    };
    let transport = Reqwest {
        client: &state.http,
        url: &config.url,
    };
    webhook::deliver(&state.db, &transport, secret, config.batch as u64, || {
        state.now()
    })
    .await
}

/// Runs webhook delivery until the process ends, backing off on failure
/// as the periodic tasks do.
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
    let policy = Policy::default();
    let mut failures = 0;
    loop {
        match deliver_webhook(&state, &secret).await {
            Ok(delivered) => {
                failures = 0;
                if !delivered.more {
                    tokio::select! {
                        () = state.webhook_wake.notified() => {}
                        () = tokio::time::sleep(Duration::from_secs(5)) => {}
                    }
                }
            }
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "audit webhook delivery failed");
                failures += 1;
                tokio::time::sleep(Duration::from_millis(policy.backoff(failures))).await;
            }
        }
    }
}
