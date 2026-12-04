// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The audit log's hash chain and the checkpoints the server signs over it.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{Bytes, Fixed, Hash, Id};
use crate::envelope::{Context, PublicKeys, verify, verify_raw};
use crate::{Error, Millis};

/// One audit event as the server records and exports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub time: Millis,
    pub org: Option<Id>,
    pub actor_user: Option<Id>,
    pub actor_device: Option<Id>,
    pub session_kind: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub action: String,
    pub store: Option<Id>,
    pub object: Option<Id>,
    pub version: Option<u64>,
    pub outcome: String,
    pub detail: Option<String>,
    pub prev_hash: Hash,
    pub hash: Hash,
}

impl AuditEvent {
    /// The hash this event must carry: SHA-256 over the predecessor's hash
    /// and the JSON serialization of every other field, in declaration
    /// order. Field order is fixed by this struct, so the serialization is
    /// deterministic.
    #[must_use]
    pub fn compute_hash(&self) -> Hash {
        let fields = HashedFields {
            seq: self.seq,
            time: self.time,
            org: self.org,
            actor_user: self.actor_user,
            actor_device: self.actor_device,
            session_kind: self.session_kind.as_deref(),
            ip: self.ip.as_deref(),
            user_agent: self.user_agent.as_deref(),
            action: &self.action,
            store: self.store,
            object: self.object,
            version: self.version,
            outcome: &self.outcome,
            detail: self.detail.as_deref(),
        };
        let mut digest = Sha256::new();
        digest.update(self.prev_hash.0);
        digest.update(serde_json::to_vec(&fields).unwrap_or_default());
        Hash(digest.finalize().into())
    }
}

#[derive(Serialize)]
struct HashedFields<'a> {
    seq: u64,
    time: Millis,
    org: Option<Id>,
    actor_user: Option<Id>,
    actor_device: Option<Id>,
    session_kind: Option<&'a str>,
    ip: Option<&'a str>,
    user_agent: Option<&'a str>,
    action: &'a str,
    store: Option<Id>,
    object: Option<Id>,
    version: Option<u64>,
    outcome: &'a str,
    detail: Option<&'a str>,
}

/// Verifies that `events` form an unbroken chain starting after `start`,
/// the hash of the event before the first one (or of a checkpoint).
///
/// # Errors
///
/// Fails at the first event whose predecessor hash, sequence number or own
/// hash does not match.
pub fn verify_chain(start: Hash, first_seq: u64, events: &[AuditEvent]) -> Result<Hash, Error> {
    let mut previous = start;
    for (offset, event) in events.iter().enumerate() {
        if event.seq != first_seq + offset as u64 {
            return Err(Error::Invalid("audit sequence has a gap"));
        }
        if event.prev_hash != previous {
            return Err(Error::Invalid("audit chain is broken"));
        }
        if event.compute_hash() != event.hash {
            return Err(Error::Invalid("audit event was altered"));
        }
        previous = event.hash;
    }
    Ok(previous)
}

/// The signed statement that a chain reached `seq` with `hash`.
///
/// An organization's chain names `org` and the head `log_head` of its
/// membership log. Account chains and the operator's chain have no `org`;
/// an account chain's checkpoint names the chain in `chain`, which the other
/// chains leave out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointPayload {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chain: Option<String>,
    pub org: Option<Id>,
    pub seq: u64,
    pub hash: Hash,
    pub log_head: Option<Hash>,
    pub time: Millis,
}

/// A checkpoint with the server's signature and the organization's
/// co-signatures. A server with a hybrid checkpoint key adds the ML-DSA-65
/// half of a hybrid signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub payload: Bytes,
    pub server_signature: Fixed<64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ml_dsa: Option<Bytes>,
    pub cosignatures: Vec<crate::envelope::Signature>,
}

impl Checkpoint {
    /// Whether the server signed the checkpoint with a hybrid signature.
    #[must_use]
    pub const fn hybrid(&self) -> bool {
        self.server_ml_dsa.is_some()
    }

    /// Parses the payload after checking the server's classic signature.
    ///
    /// # Errors
    ///
    /// Fails when the server's signature does not verify or is hybrid.
    pub fn verify_server(&self, server_key: &[u8; 32]) -> Result<CheckpointPayload, Error> {
        self.verify_server_keys(&PublicKeys::classic(*server_key))
    }

    /// Parses the payload after checking the server's signature against its
    /// keys: hybrid for hybrid keys, classic otherwise.
    ///
    /// # Errors
    ///
    /// Fails when the server's signature does not verify.
    pub fn verify_server_keys(&self, keys: &PublicKeys) -> Result<CheckpointPayload, Error> {
        verify_raw(
            Context::Checkpoint,
            &self.payload.0,
            keys,
            &self.server_signature.0,
            self.server_ml_dsa.as_ref().map(|half| half.0.as_slice()),
        )?;
        Ok(serde_json::from_slice(&self.payload.0)?)
    }

    /// Checks one co-signature by `device`.
    ///
    /// # Errors
    ///
    /// Fails when `device` did not co-sign or its signature does not verify.
    pub fn verify_cosignature(&self, device: Id, key: &[u8; 32]) -> Result<(), Error> {
        self.verify_cosignature_keys(device, &PublicKeys::classic(*key))
    }

    /// Checks one co-signature by `device` against its keys: hybrid for a
    /// hybrid device, classic otherwise.
    ///
    /// # Errors
    ///
    /// Fails when `device` did not co-sign or its signature does not verify.
    pub fn verify_cosignature_keys(&self, device: Id, keys: &PublicKeys) -> Result<(), Error> {
        let signature = self
            .cosignatures
            .iter()
            .find(|signature| signature.device == device)
            .ok_or(Error::Signature)?;
        crate::envelope::verify_signature(Context::Checkpoint, &self.payload.0, keys, signature)
    }
}

/// The server's endorsement of the ML-DSA-65 half of its checkpoint key.
///
/// The Ed25519 checkpoint key clients pinned before the server had a
/// hybrid key signs it. A client holding only the Ed25519 pin checks it once
/// and pins the ML-DSA key beside it; from then on it needs hybrid
/// checkpoints.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyEndorsement {
    pub ml_dsa_key: Bytes,
    pub signature: Fixed<64>,
}

impl KeyEndorsement {
    /// Endorses `ml_dsa_key` with the Ed25519 checkpoint key.
    #[must_use]
    pub fn sign(ml_dsa_key: &[u8], key: &ed25519_dalek::SigningKey) -> Self {
        Self {
            ml_dsa_key: Bytes(ml_dsa_key.to_vec()),
            signature: Fixed(crate::envelope::sign(
                Context::CheckpointKey,
                ml_dsa_key,
                key,
            )),
        }
    }

    /// The hybrid keys the endorsement vouches for, after checking it
    /// against the pinned Ed25519 key.
    ///
    /// # Errors
    ///
    /// Fails when the signature does not verify or the key is malformed.
    pub fn verify(&self, pinned: &[u8; 32]) -> Result<PublicKeys, Error> {
        crate::hybrid::check_public_key(&self.ml_dsa_key.0)?;
        verify(
            Context::CheckpointKey,
            &self.ml_dsa_key.0,
            pinned,
            &self.signature.0,
        )?;
        Ok(PublicKeys {
            ed25519: Fixed(*pinned),
            ml_dsa: Some(self.ml_dsa_key.clone()),
        })
    }
}

/// Checks a run of checkpoints of one chain, in order, against the server's
/// keys.
///
/// With hybrid keys, classic checkpoints are accepted only before the
/// first hybrid one: that one covers every earlier event by hash, so a
/// classic signature after it would be a downgrade.
///
/// # Errors
///
/// Fails at the first checkpoint that does not verify or downgrades.
pub fn verify_checkpoints<'a>(
    checkpoints: impl IntoIterator<Item = &'a Checkpoint>,
    keys: &PublicKeys,
) -> Result<Vec<CheckpointPayload>, Error> {
    let classic = PublicKeys {
        ed25519: keys.ed25519,
        ml_dsa: None,
    };
    let mut seen_hybrid = false;
    checkpoints
        .into_iter()
        .map(|checkpoint| {
            if checkpoint.hybrid() {
                seen_hybrid = true;
                checkpoint.verify_server_keys(keys)
            } else if seen_hybrid {
                Err(Error::Invalid("classic checkpoint after a hybrid one"))
            } else {
                checkpoint.verify_server_keys(&classic)
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;

    use super::*;
    use crate::envelope::sign;

    fn event(seq: u64, prev: Hash) -> AuditEvent {
        let mut event = AuditEvent {
            seq,
            time: 1000 + seq,
            org: Some(Id([1; 16])),
            actor_user: None,
            actor_device: None,
            session_kind: Some("cli".into()),
            ip: Some("127.0.0.1".into()),
            user_agent: None,
            action: "object.read".into(),
            store: Some(Id([2; 16])),
            object: Some(Id([3; 16])),
            version: Some(seq),
            outcome: "ok".into(),
            detail: None,
            prev_hash: prev,
            hash: Hash::default(),
        };
        event.hash = event.compute_hash();
        event
    }

    fn chain(length: u64) -> Vec<AuditEvent> {
        let mut events = Vec::new();
        let mut previous = Hash::default();
        for seq in 1..=length {
            let next = event(seq, previous);
            previous = next.hash;
            events.push(next);
        }
        events
    }

    #[test]
    fn intact_chains_verify() {
        let events = chain(5);
        assert_eq!(
            verify_chain(Hash::default(), 1, &events).unwrap(),
            events[4].hash
        );
        assert_eq!(
            verify_chain(events[1].hash, 3, &events[2..]).unwrap(),
            events[4].hash
        );
    }

    #[test]
    fn altered_reordered_or_missing_events_fail() {
        let mut events = chain(4);
        events[2].outcome = "denied".into();
        assert!(verify_chain(Hash::default(), 1, &events).is_err());

        let mut events = chain(4);
        events.swap(1, 2);
        assert!(verify_chain(Hash::default(), 1, &events).is_err());

        let mut events = chain(4);
        events.remove(1);
        assert!(verify_chain(Hash::default(), 1, &events).is_err());

        let events = chain(3);
        assert!(verify_chain(Hash::of(b"other start"), 1, &events).is_err());
    }

    #[test]
    fn every_field_is_covered_by_the_hash() {
        let base = event(1, Hash::default());
        let mut changed = base.clone();
        changed.ip = Some("10.0.0.1".into());
        assert_ne!(changed.compute_hash(), base.compute_hash());
        let mut changed = base.clone();
        changed.detail = Some("x".into());
        assert_ne!(changed.compute_hash(), base.compute_hash());
        let mut changed = base.clone();
        changed.prev_hash = Hash::of(b"p");
        assert_ne!(changed.compute_hash(), base.compute_hash());
    }

    #[test]
    fn checkpoints_verify_the_server_and_cosigners() {
        let server = SigningKey::generate(&mut OsRng);
        let device = SigningKey::generate(&mut OsRng);
        let device_id = Id::random();
        let payload = CheckpointPayload {
            chain: None,
            org: Some(Id::random()),
            seq: 10,
            hash: Hash::of(b"h"),
            log_head: Some(Hash::of(b"l")),
            time: 1,
        };
        let bytes = serde_json::to_vec(&payload).unwrap();
        let checkpoint = Checkpoint {
            server_signature: Fixed(sign(Context::Checkpoint, &bytes, &server)),
            server_ml_dsa: None,
            cosignatures: vec![crate::envelope::Signature {
                ml_dsa: None,
                device: device_id,
                signature: Fixed(sign(Context::Checkpoint, &bytes, &device)),
            }],
            payload: Bytes(bytes),
        };
        assert_eq!(
            checkpoint
                .verify_server(server.verifying_key().as_bytes())
                .unwrap(),
            payload
        );
        checkpoint
            .verify_cosignature(device_id, device.verifying_key().as_bytes())
            .unwrap();
        assert!(
            checkpoint
                .verify_server(device.verifying_key().as_bytes())
                .is_err()
        );
        assert!(
            checkpoint
                .verify_cosignature(Id::random(), device.verifying_key().as_bytes())
                .is_err()
        );
    }

    fn hybrid_checkpoint(key: &crate::envelope::HybridKey, seq: u64) -> Checkpoint {
        let bytes = serde_json::to_vec(&CheckpointPayload {
            chain: None,
            org: None,
            seq,
            hash: Hash::of(b"h"),
            log_head: None,
            time: seq,
        })
        .unwrap();
        let signature = crate::envelope::try_sign(Context::Checkpoint, &bytes, key).unwrap();
        Checkpoint {
            payload: Bytes(bytes),
            server_signature: Fixed(signature.ed25519),
            server_ml_dsa: signature.ml_dsa.map(Bytes),
            cosignatures: Vec::new(),
        }
    }

    fn classic_checkpoint(key: &SigningKey, seq: u64) -> Checkpoint {
        let bytes = serde_json::to_vec(&CheckpointPayload {
            chain: None,
            org: None,
            seq,
            hash: Hash::of(b"h"),
            log_head: None,
            time: seq,
        })
        .unwrap();
        Checkpoint {
            server_signature: Fixed(sign(Context::Checkpoint, &bytes, key)),
            server_ml_dsa: None,
            payload: Bytes(bytes),
            cosignatures: Vec::new(),
        }
    }

    #[test]
    fn an_endorsement_by_the_pinned_key_yields_the_hybrid_keys() {
        let key = crate::envelope::HybridKey::generate();
        let endorsement = KeyEndorsement::sign(&key.ml_dsa.public_key(), &key.ed25519);
        let pinned = key.ed25519.verifying_key().to_bytes();
        assert_eq!(endorsement.verify(&pinned).unwrap(), key.public());
        let other = SigningKey::generate(&mut OsRng).verifying_key().to_bytes();
        assert!(endorsement.verify(&other).is_err());
        let mut forged = endorsement;
        forged.ml_dsa_key.0[0] ^= 1;
        assert!(forged.verify(&pinned).is_err());
    }

    #[test]
    fn classic_checkpoints_verify_only_before_the_first_hybrid_one() {
        let key = crate::envelope::HybridKey::generate();
        let keys = key.public();
        let old = classic_checkpoint(&key.ed25519, 1);
        let new = hybrid_checkpoint(&key, 2);
        assert_eq!(verify_checkpoints([&old, &new], &keys).unwrap().len(), 2);
        assert!(verify_checkpoints([&new, &old], &keys).is_err());
        let mut stripped = hybrid_checkpoint(&key, 3);
        stripped.server_ml_dsa = None;
        assert!(verify_checkpoints([&new, &stripped], &keys).is_err());
        assert!(stripped.verify_server_keys(&keys).is_err());
        assert!(
            new.verify_server(&key.ed25519.verifying_key().to_bytes())
                .is_err()
        );
    }
}
