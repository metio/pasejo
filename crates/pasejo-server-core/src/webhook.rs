// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Delivery of the audit chains to a webhook.
//!
//! Each round sends one batch per chain, signed with HMAC-SHA256 over the
//! timestamp and the body, and advances the chain's position only after the
//! webhook accepted the batch. The HTTP client is the caller's: reqwest in
//! the self-hosted server, `fetch` in the Worker. Retries follow the
//! backoff of [`crate::maintenance::Policy`] in both.
//!
//! Delivery is at least once: a batch the webhook accepted whose answer
//! was lost, or whose position could not be stored, is sent again. Every
//! event carries an `id`, its chain and sequence number, which stays the
//! same across retries, so receivers drop the events they already have.

use std::fmt::Write as _;

use hmac::{Hmac, Mac};
use pasejo_protocol::Millis;
use pasejo_protocol::checkpoint::AuditEvent;
use serde::Serialize;
use sha2::Sha256;

use crate::audit::is_alert;
use crate::maintenance::Outcome;
use crate::storage::AuditStorage;

/// The sink name under which the webhook's positions are stored.
pub const SINK: &str = "webhook";

type HmacSha256 = Hmac<Sha256>;

/// The `pasejo-signature` header value over `timestamp.body`.
#[must_use]
pub fn signature(secret: &[u8], timestamp: Millis, body: &[u8]) -> String {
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

/// The identifier of event `seq` of `chain`, which receivers deduplicate
/// by.
#[must_use]
pub fn event_id(chain: &str, seq: u64) -> String {
    format!("{chain}:{seq}")
}

/// One event of a batch: the audit event with its identifier.
#[derive(Serialize)]
struct Identified<'a> {
    id: String,
    #[serde(flatten)]
    event: &'a AuditEvent,
}

/// The JSON body of one chain's batch.
///
/// # Errors
///
/// Fails when the events cannot be serialized.
pub fn body(chain: &str, events: &[AuditEvent]) -> serde_json::Result<Vec<u8>> {
    let alert = events.iter().any(is_alert);
    let events: Vec<_> = events
        .iter()
        .map(|event| Identified {
            id: event_id(chain, event.seq),
            event,
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({"chain": chain, "alert": alert, "events": events}))
}

/// One signed request to the webhook.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delivery {
    pub body: Vec<u8>,
    /// The `pasejo-timestamp` header.
    pub timestamp: Millis,
    /// The `pasejo-signature` header.
    pub signature: String,
}

/// Sends a delivery to the webhook.
#[allow(async_fn_in_trait)]
pub trait Transport {
    /// Posts `delivery` as `application/json` and answers whether the
    /// webhook accepted it with a 2xx status.
    ///
    /// # Errors
    ///
    /// Fails when the request cannot be sent.
    async fn post(&self, delivery: Delivery) -> anyhow::Result<bool>;
}

/// What a round of [`deliver`] sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Delivered {
    /// How many events the webhook accepted.
    pub events: usize,
    /// Whether a chain filled its batch and may hold more events.
    pub more: bool,
}

impl Delivered {
    /// The outcome of the round as a periodic task: run again at once
    /// while a chain may hold more events.
    #[must_use]
    pub const fn outcome(self) -> Outcome {
        if self.more {
            Outcome::More
        } else {
            Outcome::Done
        }
    }
}

/// Delivers at most `batch` events per chain of `storage` and advances
/// each chain's position after the webhook accepted its batch.
///
/// # Errors
///
/// Fails when the storage does, the request fails, or the webhook refuses
/// a batch; positions of the chains not delivered stay where they were.
pub async fn deliver<A, T>(
    storage: &A,
    transport: &T,
    secret: &[u8],
    batch: u64,
    now: impl Fn() -> Millis,
) -> anyhow::Result<Delivered>
where
    A: AuditStorage,
    T: Transport,
{
    let mut delivered = Delivered::default();
    for chain in storage.audit_chains().await? {
        let since = storage.sink_position(SINK, &chain).await?.unwrap_or(0);
        let events = storage.audit_events(&chain, since, batch).await?;
        let Some(last) = events.last().map(|event| event.seq) else {
            continue;
        };
        let body = body(&chain, &events)?;
        let timestamp = now();
        let signature = signature(secret, timestamp, &body);
        if !transport
            .post(Delivery {
                body,
                timestamp,
                signature,
            })
            .await?
        {
            anyhow::bail!("the webhook refused the batch of chain {chain}");
        }
        storage.set_sink_position(SINK, &chain, last).await?;
        delivered.events += events.len();
        delivered.more |= events.len() as u64 >= batch;
    }
    Ok(delivered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_cover_timestamp_and_body() {
        let first = signature(b"secret", 1, b"{}");
        assert!(first.starts_with("sha256="));
        assert_eq!(first.len(), 7 + 64);
        assert_ne!(first, signature(b"secret", 2, b"{}"));
        assert_ne!(first, signature(b"secret", 1, b"[]"));
        assert_ne!(first, signature(b"other", 1, b"{}"));
    }

    #[test]
    fn bodies_name_their_chain_and_whether_they_alert() {
        let body: serde_json::Value =
            serde_json::from_slice(&body("server", &[]).unwrap()).unwrap();
        assert_eq!(body["chain"], "server");
        assert_eq!(body["alert"], false);
        assert_eq!(body["events"], serde_json::json!([]));
    }

    #[test]
    fn rounds_with_a_full_batch_run_again_at_once() {
        assert_eq!(Delivered::default().outcome(), Outcome::Done);
        let more = Delivered {
            events: 2,
            more: true,
        };
        assert_eq!(more.outcome(), Outcome::More);
    }
}
