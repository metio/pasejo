// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Drafting a change, and finishing it with the author's signature.

use pasejo_protocol::attestation::requirement::Shortfall;
use pasejo_protocol::device::digest_text;
use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::{Context, Envelope, Signature, Signer, verify_signature};
use pasejo_protocol::log::{Entry, OrgLog, next_entry};
use pasejo_protocol::policy::{Action, ClientFacts, Denial, Policy};
use pasejo_protocol::{Hash, Id, Millis, Rejection};

use crate::operation::Operation;
use crate::rules;

/// The device making a change, what it knows about itself, and the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Actor {
    pub device: Id,
    pub client: ClientFacts,
    pub now: Millis,
}

/// Where a signed change goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// The log accepts the entry with the author's signature alone.
    Append,
    /// The entry needs a second admin's signature, so it is proposed and
    /// waits for a co-signature.
    Propose,
}

/// A checked, unsigned change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Draft {
    pub entry: Entry,
    /// The entry as the envelope carries it, the bytes the signature is
    /// over.
    pub payload: Vec<u8>,
    /// The message representative both halves of the composite signature
    /// sign: ECDSA P-384 with SHA-384, and ML-DSA-87 with
    /// [`pasejo_protocol::composite::LABEL`] as context string.
    pub message: Vec<u8>,
    pub route: Route,
}

/// A signed change, ready for the server.
#[derive(Debug, Clone)]
pub enum Signed {
    /// Append the envelope; `log` is the log extended by it, which the
    /// caller keeps once the server accepted the entry.
    Append {
        envelope: Envelope,
        log: Box<OrgLog>,
    },
    /// Propose the envelope for a second admin's co-signature.
    Propose { envelope: Envelope },
}

/// Why a change was not drafted or not finished.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The effective policy forbids changing the organization.
    #[error("the policy {} forbids changing the organization", .0.key)]
    Policy(Denial),
    /// The membership log refuses the entry.
    #[error("the membership log does not allow this change: {0}")]
    Log(Rejection),
    /// The change would leave everything as it is.
    #[error("the change changes nothing")]
    Unchanged,
    /// The device is not an active device of the organization.
    #[error("device {0} is not active")]
    UnknownDevice(Id),
    /// The device to approve belongs to a user who is not a member.
    #[error("user {0} is not a member")]
    NotMember(Id),
    /// The device to approve falls short of the attestation the
    /// organization requires.
    #[error("{0}")]
    Attestation(Shortfall),
    /// Only an admin adds a paper device, for their own user.
    #[error("only admins add paper devices")]
    NotAdmin,
    /// The record added as a paper device is no paper device.
    #[error("the device is no paper device")]
    NotPaper,
    /// The organization has no team with this identifier.
    #[error("team {0} does not exist")]
    UnknownTeam(Id),
    /// The organization has no store with this identifier, or deleted it.
    #[error("store {0} does not exist")]
    UnknownStore(Id),
    /// A team with this name, compared without case, exists.
    #[error("a team named {0} exists")]
    TeamExists(String),
    /// A policy key that is not lowercase letters, digits and underscores.
    #[error("{0} is no valid policy key")]
    InvalidPolicyKey(String),
    /// A client policy this release does not know.
    #[error("{0} is unknown to this release")]
    UnknownPolicyKey(String),
    /// A value the client policy does not accept.
    #[error("the value of {0} is invalid")]
    InvalidPolicyValue(String),
    /// A key named twice in one change.
    #[error("{0} is named twice")]
    RepeatedPolicyKey(String),
    /// Classic keys are entitled to the store, so its classic wrappings
    /// cannot be purged.
    #[error("classic keys are entitled to the store")]
    ClassicKeys(Vec<crate::stores::ClassicKey>),
    /// Text that is no SPIFFE trust domain in its canonical spelling.
    #[error("{0} is no valid trust domain")]
    InvalidTrustDomain(String),
    /// Text that is no SPIFFE ID in its canonical spelling.
    #[error("{0} is no valid SPIFFE ID")]
    InvalidSpiffeId(String),
    /// No admin listed the device with this digest for its machine.
    #[error("no admin listed device {}", digest_text(.0))]
    UnlistedDevice(Hash),
    /// The machine's record lists the digest to add already.
    #[error("device {} is listed already", digest_text(.0))]
    ListedDevice(Hash),
    /// The digest to add is the one of a revoked device of the machine.
    #[error("device {} is revoked", digest_text(.0))]
    RevokedDevice(Hash),
    /// The user is not recorded as a machine.
    #[error("user {0} is not recorded as a machine")]
    NotWorkload(Id),
    /// No device of the machine has this fingerprint or approval code.
    #[error("{0} names no device of the machine")]
    UnknownFingerprint(String),
    /// The signature does not verify under the author's key.
    #[error("the signature does not verify")]
    BadSignature,
}

/// Checks `operation` against `log`, the effective `policy` and the log's
/// rules, and drafts it as the next entry by `actor`.
///
/// The operation's own checks run first, then the policy, then a trial of
/// the log's rules with the author as the only signer. A trial that asks
/// for a second admin routes the draft to [`Route::Propose`].
///
/// # Errors
///
/// Returns the first check that refuses.
pub fn draft(
    log: &OrgLog,
    policy: &Policy,
    actor: &Actor,
    operation: &Operation,
) -> Result<Draft, Refusal> {
    let body = rules::body(log.state(), actor.device, actor.now, operation)?;
    policy
        .decide(Action::Administer, &actor.client)
        .map_err(Refusal::Policy)?;
    let entry = next_entry(log, actor.device, actor.now, body);
    let route = match log.trial(&entry, &[actor.device]) {
        Ok(_) => Route::Append,
        Err(Rejection::SecondAdminRequired) => Route::Propose,
        Err(rejection) => return Err(Refusal::Log(rejection)),
    };
    let payload = serde_json::to_vec(&entry).map_err(|_| Refusal::Log(Rejection::Malformed))?;
    let message = Context::LogEntry.message(&payload);
    Ok(Draft {
        entry,
        payload,
        message,
        route,
    })
}

/// The composite signature from its two halves, as a signer whose halves
/// live apart returns them: the ML-DSA-87 signature and the DER ECDSA
/// P-384 signature, both over [`Draft::message`].
///
/// # Errors
///
/// Fails when a half is malformed.
pub fn signature(ml_dsa: &[u8], ecdsa_der: &[u8]) -> Result<Vec<u8>, Refusal> {
    pasejo_protocol::composite::assemble(ml_dsa, ecdsa_der).map_err(|_| Refusal::BadSignature)
}

/// Signs `draft` with a key held in this process.
///
/// # Errors
///
/// Fails when the key cannot sign.
pub fn sign<S: Signer + ?Sized>(draft: &Draft, key: &S) -> Result<Vec<u8>, pasejo_protocol::Error> {
    pasejo_protocol::envelope::sign(Context::LogEntry, &draft.payload, key)
}

/// Attaches the author's composite `signature` to `draft`, checked against
/// `log`.
///
/// An appended entry replays in full, signature included; a proposed one
/// must still be the next entry and carry a valid signature.
///
/// # Errors
///
/// Refuses a signature that does not verify, and a draft the log has moved
/// past, which is drafted again from the refreshed log.
pub fn finish(log: &OrgLog, draft: &Draft, signature: Vec<u8>) -> Result<Signed, Refusal> {
    let author = draft.entry.author;
    let envelope = Envelope {
        payload: Bytes(draft.payload.clone()),
        signatures: vec![Signature {
            device: author,
            signature: Bytes(signature),
        }],
    };
    match draft.route {
        Route::Append => {
            let mut extended = log.clone();
            extended
                .append(envelope.clone())
                .map_err(|rejection| match rejection {
                    Rejection::BadSignature => Refusal::BadSignature,
                    rejection => Refusal::Log(rejection),
                })?;
            Ok(Signed::Append {
                envelope,
                log: Box::new(extended),
            })
        }
        Route::Propose => {
            let state = log.state();
            if draft.entry.seq != state.next_seq || draft.entry.prev != Some(state.head) {
                return Err(Refusal::Log(Rejection::WrongSequence));
            }
            let key = &state
                .active_device(author)
                .ok_or(Refusal::Log(Rejection::InactiveSigner))?
                .signing_key;
            verify_signature(
                Context::LogEntry,
                &envelope.payload.0,
                key,
                &envelope.signatures[0],
            )
            .map_err(|_| Refusal::BadSignature)?;
            Ok(Signed::Propose { envelope })
        }
    }
}
