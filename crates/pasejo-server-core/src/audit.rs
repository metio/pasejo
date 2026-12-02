// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of the hash-chained audit trail. Each organization has a chain
//! of its own, and events outside any organization go to the server's
//! chain.

use std::str::FromStr;

use pasejo_protocol::checkpoint::{AuditEvent, CheckpointPayload};
use pasejo_protocol::envelope::{Context, Signature, Signer, try_sign, verify};
use pasejo_protocol::{Hash, Id, Millis};

use crate::error::ApiResult;
use crate::storage::{
    AuditHead, AuditStorage, NewCheckpoint, SealedEvent, StorageError, StorageResult,
};

pub const SERVER_CHAIN: &str = "server";

/// The chain an organization's events belong to.
#[must_use]
pub fn chain(org: Option<Id>) -> String {
    org.map_or_else(|| SERVER_CHAIN.to_owned(), |org| org.to_string())
}

/// The organization whose chain `chain` is; `None` for the server's.
#[must_use]
pub fn chain_org(chain: &str) -> Option<Id> {
    Id::from_str(chain).ok()
}

/// An event before the chain assigns its sequence number and hashes.
#[derive(Debug, Clone, Default)]
pub struct Event {
    pub org: Option<Id>,
    pub action: String,
    pub store: Option<Id>,
    pub object: Option<Id>,
    pub version: Option<u64>,
    pub outcome: &'static str,
    pub detail: Option<String>,
    /// The actor when no request carries one, such as SCIM changes.
    pub user: Option<Id>,
}

impl Event {
    pub fn ok(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: "ok",
            ..Self::default()
        }
    }

    pub fn denied(action: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            outcome: "denied",
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn org(mut self, org: Id) -> Self {
        self.org = Some(org);
        self
    }

    #[must_use]
    pub const fn store(mut self, store: Id) -> Self {
        self.store = Some(store);
        self
    }

    #[must_use]
    pub const fn object(mut self, object: Id, version: u64) -> Self {
        self.object = Some(object);
        self.version = Some(version);
        self
    }

    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }

    #[must_use]
    pub const fn user(mut self, user: Id) -> Self {
        self.user = Some(user);
        self
    }
}

/// Who caused an event and from where: the request's actor and client.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    pub user: Option<Id>,
    pub device: Option<Id>,
    pub session_kind: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

/// What sealing an event needs besides the event: the time, the head of
/// the organization's membership log, and the checkpoint key and interval.
pub struct Sealer<'a, S: Signer + ?Sized> {
    pub now: Millis,
    pub log_head: Option<Hash>,
    /// A checkpoint is due once this many events follow the last one.
    pub checkpoint_every: u64,
    pub key: &'a S,
}

impl<S: Signer + ?Sized> Sealer<'_, S> {
    /// Chains `event` onto `head` and adds the checkpoint it makes due.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn seal(
        &self,
        head: AuditHead,
        event: Event,
        origin: Origin,
    ) -> Result<SealedEvent, pasejo_protocol::Error> {
        let seq = head.seq + 1;
        let mut sealed = AuditEvent {
            seq,
            time: self.now,
            org: event.org,
            actor_user: event.user.or(origin.user),
            actor_device: origin.device,
            session_kind: origin.session_kind,
            ip: origin.ip,
            user_agent: origin.user_agent,
            action: event.action,
            store: event.store,
            object: event.object,
            version: event.version,
            outcome: event.outcome.to_owned(),
            detail: event.detail,
            prev_hash: head.hash,
            hash: Hash::default(),
        };
        sealed.hash = sealed.compute_hash();
        let checkpoint = if seq - head.checkpoint_seq >= self.checkpoint_every {
            Some(self.checkpoint(event.org, seq, sealed.hash)?)
        } else {
            None
        };
        Ok(SealedEvent {
            event: sealed,
            checkpoint,
        })
    }

    /// The signed checkpoint of `org`'s chain at `seq` with `hash`.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn checkpoint(
        &self,
        org: Option<Id>,
        seq: u64,
        hash: Hash,
    ) -> Result<NewCheckpoint, pasejo_protocol::Error> {
        let payload = serde_json::to_vec(&CheckpointPayload {
            org,
            seq,
            hash,
            log_head: self.log_head,
            time: self.now,
        })?;
        let signature = try_sign(Context::Checkpoint, &payload, self.key)?;
        Ok(NewCheckpoint {
            seq,
            payload,
            signature,
            time: self.now,
        })
    }

    /// The checkpoint of a chain's head when events follow its last
    /// checkpoint.
    ///
    /// # Errors
    ///
    /// Fails when the checkpoint key cannot sign.
    pub fn checkpoint_head(
        &self,
        org: Option<Id>,
        head: AuditHead,
    ) -> Result<Option<NewCheckpoint>, pasejo_protocol::Error> {
        if head.seq > head.checkpoint_seq {
            self.checkpoint(org, head.seq, head.hash).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Adds `signature` to a checkpoint's co-signatures after verifying it over
/// `payload` with `key`, replacing an earlier one of the same device.
///
/// # Errors
///
/// Fails with `bad_request` when the signature does not verify.
pub fn add_cosignature(
    payload: &[u8],
    cosignatures: &mut Vec<Signature>,
    signature: Signature,
    key: &[u8; 32],
) -> ApiResult<()> {
    verify(Context::Checkpoint, payload, key, &signature.signature.0)?;
    cosignatures.retain(|existing| existing.device != signature.device);
    cosignatures.push(signature);
    Ok(())
}

/// Whether an event raises an alert at the sinks: a successful sign-in that
/// needs neither the identity provider nor a passkey (break-glass or a paper
/// device).
#[must_use]
pub fn is_alert(event: &AuditEvent) -> bool {
    event.outcome == "ok" && matches!(event.action.as_str(), "break-glass.login" | "auth.paper")
}

/// Checkpoints `chain` when events follow its last checkpoint, reading the
/// head and storing the checkpoint atomically. Answers whether it wrote
/// one.
///
/// # Errors
///
/// Fails when the storage does or the checkpoint key cannot sign.
pub async fn checkpoint_chain<A, S>(
    storage: &A,
    chain: &str,
    sealer: &Sealer<'_, S>,
) -> StorageResult<bool>
where
    A: AuditStorage,
    S: Signer + ?Sized,
{
    let org = chain_org(chain);
    storage
        .checkpoint_head(chain, |head| {
            sealer
                .checkpoint_head(org, head)
                .map_err(|error| StorageError::from(anyhow::Error::from(error)))
        })
        .await
}

/// The time before which audit events are pruned when they are kept for
/// `days` days.
#[must_use]
pub const fn retention_cutoff(now: Millis, days: u64) -> Millis {
    now.saturating_sub(days.saturating_mul(86_400_000))
}

/// Prunes every chain of `storage` to `before`, keeping each chain
/// verifiable from the last checkpoint before the cut. Answers how many
/// events it removed.
///
/// # Errors
///
/// Fails when the storage does.
pub async fn prune_chains<A: AuditStorage>(storage: &A, before: Millis) -> StorageResult<u64> {
    let mut removed = 0;
    for chain in storage.audit_chains().await? {
        removed += storage.prune_audit(&chain, before).await?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use pasejo_protocol::checkpoint::{Checkpoint, verify_chain};
    use pasejo_protocol::encoding::{Bytes, Fixed};
    use pasejo_protocol::envelope::sign;
    use rand_core::OsRng;

    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    fn sealer(key: &SigningKey, every: u64) -> Sealer<'_, SigningKey> {
        Sealer {
            now: NOW,
            log_head: Some(Hash([7; 32])),
            checkpoint_every: every,
            key,
        }
    }

    #[test]
    fn chains_are_named_after_organizations() {
        let org = Id([1; 16]);
        assert_eq!(chain(Some(org)), org.to_string());
        assert_eq!(chain(None), SERVER_CHAIN);
        assert_eq!(chain_org(&chain(Some(org))), Some(org));
        assert_eq!(chain_org(SERVER_CHAIN), None);
    }

    #[test]
    fn sealed_events_extend_the_chain() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let user = Id::random();
        let origin = Origin {
            user: Some(user),
            ip: Some("192.0.2.1".into()),
            ..Origin::default()
        };
        let first = sealer
            .seal(AuditHead::default(), Event::ok("a"), origin.clone())
            .unwrap();
        assert!(first.checkpoint.is_none());
        let head = AuditHead {
            seq: first.event.seq,
            hash: first.event.hash,
            checkpoint_seq: 0,
        };
        let second = sealer
            .seal(head, Event::denied("b").user(Id::random()), origin)
            .unwrap();
        assert_eq!(first.event.actor_user, Some(user));
        assert_ne!(second.event.actor_user, Some(user));
        assert_eq!(second.event.outcome, "denied");
        let events = [first.event, second.event];
        assert_eq!(
            verify_chain(Hash::default(), 1, &events).unwrap(),
            events[1].hash
        );
    }

    #[test]
    fn a_checkpoint_is_due_after_the_configured_number_of_events() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 2);
        let org = Id::random();
        let head = AuditHead {
            seq: 1,
            hash: Hash([3; 32]),
            checkpoint_seq: 0,
        };
        let sealed = sealer
            .seal(head, Event::ok("a").org(org), Origin::default())
            .unwrap();
        let checkpoint = sealed.checkpoint.unwrap();
        assert_eq!(checkpoint.seq, 2);
        let payload = Checkpoint {
            payload: Bytes(checkpoint.payload),
            server_signature: Fixed(checkpoint.signature),
            cosignatures: Vec::new(),
        }
        .verify_server(&key.verifying_key().to_bytes())
        .unwrap();
        assert_eq!(payload.org, Some(org));
        assert_eq!(payload.hash, sealed.event.hash);
        assert_eq!(payload.log_head, Some(Hash([7; 32])));
        let head = AuditHead {
            seq: 2,
            hash: sealed.event.hash,
            checkpoint_seq: 2,
        };
        assert!(
            sealer
                .seal(head, Event::ok("b"), Origin::default())
                .unwrap()
                .checkpoint
                .is_none()
        );
    }

    #[test]
    fn a_head_gets_a_checkpoint_only_when_events_follow_the_last_one() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let head = AuditHead {
            seq: 4,
            hash: Hash([1; 32]),
            checkpoint_seq: 4,
        };
        assert!(sealer.checkpoint_head(None, head).unwrap().is_none());
        let head = AuditHead {
            checkpoint_seq: 3,
            ..head
        };
        assert_eq!(sealer.checkpoint_head(None, head).unwrap().unwrap().seq, 4);
    }

    #[test]
    fn cosignatures_verify_and_replace_the_devices_earlier_one() {
        let key = SigningKey::generate(&mut OsRng);
        let public = key.verifying_key().to_bytes();
        let device = Id::random();
        let payload = b"payload";
        let signature = Signature {
            device,
            signature: Fixed(sign(Context::Checkpoint, payload, &key)),
        };
        let mut cosignatures = vec![Signature {
            device,
            signature: Fixed([0; 64]),
        }];
        add_cosignature(payload, &mut cosignatures, signature.clone(), &public).unwrap();
        assert_eq!(cosignatures, vec![signature.clone()]);
        assert!(add_cosignature(b"other", &mut cosignatures, signature, &public).is_err());
    }

    #[test]
    fn only_successful_break_glass_sign_ins_alert() {
        let key = SigningKey::generate(&mut OsRng);
        let sealer = sealer(&key, 100);
        let event = |event| {
            sealer
                .seal(AuditHead::default(), event, Origin::default())
                .unwrap()
                .event
        };
        assert!(is_alert(&event(Event::ok("break-glass.login"))));
        assert!(!is_alert(&event(Event::denied("break-glass.login"))));
        assert!(!is_alert(&event(Event::ok("log.append"))));
    }
}
