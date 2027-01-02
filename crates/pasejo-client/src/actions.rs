// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Running the pending actions the server computes.

use std::collections::BTreeMap;

use pasejo_admin::Refusal;
use pasejo_admin::actions::{Plan, SkipReason, plan};
use pasejo_admin::stores::{purge_blockers, store_of};
use pasejo_protocol::api::{Action, ErrorCode, Purged};
use pasejo_protocol::attestation::requirement::Shortfall;
use pasejo_protocol::device::digest_text;
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::log::{Approval, OrgLog};
use pasejo_protocol::policy::{self, ClientFacts, Policy};
use pasejo_protocol::store::Pin;
use pasejo_protocol::{Hash, Id};

use crate::epochs::{LeftOut, Started};
use crate::error::{Error, Result, Unavailable};
use crate::keys::KeyRing;
use crate::store::{Changes, Snapshot};
use crate::transport::Client;

/// What running one action did.
#[derive(Debug)]
pub enum Outcome {
    Done(Action),
    /// Carried out for everybody but these devices, which this client
    /// cannot wrap the store's keys to.
    Incomplete(Action, Vec<LeftOut>),
    /// Left for a person, for the reason given.
    Skipped(Action, Skip),
    Failed(Action, Error),
}

/// How an action that did not fail ended.
enum Ran {
    Done,
    Incomplete(Vec<LeftOut>),
    Skipped(Skip),
}

impl Ran {
    fn leaving_out(devices: Vec<LeftOut>) -> Self {
        if devices.is_empty() {
            Self::Done
        } else {
            Self::Incomplete(devices)
        }
    }
}

/// Why an action was left for a person.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Skip {
    /// Manual approval: a person compares the fingerprint first.
    #[error("compare fingerprint {fingerprint} before approving")]
    CompareFingerprint { fingerprint: String },
    /// The device's user is not a member of the organization.
    #[error("the device's user is no member")]
    NotMember,
    /// The device falls short of the attestation the organization
    /// requires.
    #[error("{0}")]
    Attestation(Shortfall),
    /// The checkpoint names a log head this device never saw.
    #[error("the checkpoint names a log head this device never saw")]
    UnseenLogHead,
    /// The device falls short of `key_protection` and must be replaced.
    #[error(
        "device {device} falls short of the key_protection policy: an admin removes it and its \
         owner enrolls one that meets the policy"
    )]
    ReplaceDevice { device: Id },
    /// The device belongs to a recorded machine, and no admin listed its
    /// digest.
    #[error("no admin listed device {} for its machine user", digest_text(digest))]
    UnlistedDevice { digest: Hash },
}

/// What a purge of a store's classic wrappings did.
#[derive(Debug)]
pub struct Purge {
    /// The store's pending actions, settled first.
    pub outcomes: Vec<Outcome>,
    /// The store's keys after settling.
    pub ring: KeyRing,
    /// The index after every entry was rewritten under the current epoch.
    pub snapshot: Snapshot,
    /// What the server deleted.
    pub purged: Purged,
}

impl Client {
    /// Runs every pending action this device can, refreshing `log` as it
    /// goes. Device approvals run only in `automatic` mode and only for
    /// members; in `manual` mode an approver compares fingerprints first.
    /// Every change is held to `policy`, the one in force, for a client of
    /// `facts`. A change that needs a second admin fails with
    /// [`Error::NeedsSecondAdmin`] and proposes nothing: its action stays
    /// pending until a second admin co-signs, so every run would add another
    /// proposal.
    ///
    /// # Errors
    ///
    /// Fails when the action list or the log cannot be fetched; a failing
    /// action is reported in its outcome and the rest still run.
    pub fn run_actions(
        &self,
        log: &mut OrgLog,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        policy: &Policy,
        facts: &ClientFacts,
    ) -> Result<Vec<Outcome>> {
        self.run_actions_where(log, identities, server_key, policy, facts, |_| true)
    }

    /// [`Client::run_actions`] for the actions `wanted` selects.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::run_actions`].
    pub fn run_actions_where(
        &self,
        log: &mut OrgLog,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        policy: &Policy,
        facts: &ClientFacts,
        wanted: impl Fn(&Action) -> bool,
    ) -> Result<Vec<Outcome>> {
        self.run_actions_with(
            log,
            &mut BTreeMap::new(),
            identities,
            server_key,
            policy,
            facts,
            wanted,
        )
    }

    /// [`Client::run_actions_where`] with the key rings this device holds.
    ///
    /// Wrapping keys and rotating an epoch take a store's ring from
    /// `rings` while it holds the log's current epoch, and open it from
    /// `identities` otherwise, so a device holding its rings settles
    /// without a key agreement. A rotation writes the ring of the new
    /// epoch back into `rings`.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::run_actions`].
    #[allow(clippy::too_many_arguments)]
    pub fn run_actions_with(
        &self,
        log: &mut OrgLog,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        policy: &Policy,
        facts: &ClientFacts,
        wanted: impl Fn(&Action) -> bool,
    ) -> Result<Vec<Outcome>> {
        let org = log.state().org;
        *log = self.fetch_log(org, Some(log.clone()), None)?;
        let mut outcomes = Vec::new();
        for action in self
            .actions(org)?
            .into_iter()
            .filter(|action| wanted(action))
        {
            let result =
                self.run_action(log, &action, rings, identities, server_key, policy, facts);
            outcomes.push(match result {
                Ok(Ran::Done) => Outcome::Done(action),
                Ok(Ran::Incomplete(left_out)) => Outcome::Incomplete(action, left_out),
                Ok(Ran::Skipped(skip)) => Outcome::Skipped(action, skip),
                Err(error) => Outcome::Failed(action, error),
            });
        }
        Ok(outcomes)
    }

    /// Runs the pending actions of `store`, or of every store with `None`:
    /// wrapping keys for newly entitled devices and a new epoch once
    /// someone lost access. Settling changes the organization, so the
    /// effective `policy` decides first.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Declined`] when the policy forbids it, and like
    /// [`Client::run_actions_with`].
    #[allow(clippy::too_many_arguments)]
    pub fn settle(
        &self,
        log: &mut OrgLog,
        policy: &Policy,
        facts: ClientFacts,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        store: Option<Id>,
    ) -> Result<Vec<Outcome>> {
        policy
            .decide(policy::Action::Administer, &facts)
            .map_err(|denial| Error::Declined(Refusal::Policy(denial)))?;
        self.run_actions_with(
            log,
            rings,
            identities,
            server_key,
            policy,
            &facts,
            |action| {
                store_of(action).is_some_and(|target| store.is_none_or(|store| store == target))
            },
        )
    }

    /// Retires every wrapping of `store`'s keys that a classic key opens:
    /// settles the store, which rotates its keys once a classic device
    /// lost its entitlement, rewrites every entry under the current epoch
    /// and asks the server to delete the classic wrappings of all epochs
    /// and the object versions sealed under an epoch they exposed.
    ///
    /// `pinned` is the last index version this device saw.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Declined`] when the policy forbids it or classic
    /// keys are still entitled to the store, with a `conflict` when another
    /// writer moved the store on, with [`Error::PurgePending`] when the
    /// server still finds classic wrappings or older entries, and like
    /// [`Client::settle`]. `rings` holds the store's current ring after a
    /// failure too, since settling may have rotated the epoch before it.
    #[allow(clippy::too_many_arguments)]
    pub fn purge_classic(
        &self,
        log: &mut OrgLog,
        policy: &Policy,
        facts: ClientFacts,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        store: Id,
        pinned: Option<Pin>,
    ) -> Result<Purge> {
        policy
            .decide(policy::Action::Administer, &facts)
            .map_err(|denial| Error::Declined(Refusal::Policy(denial)))?;
        let blockers = purge_blockers(log.state(), store, self.now());
        if !blockers.is_empty() {
            return Err(Error::Declined(Refusal::ClassicKeys(blockers)));
        }
        let outcomes = self.settle(
            log,
            policy,
            facts,
            rings,
            identities,
            server_key,
            Some(store),
        )?;
        let ring = self.current_ring(log, store, rings, identities)?;
        rings.insert(store, ring.clone());
        let snapshot = self.index(log, &ring, pinned)?;
        let snapshot = self.commit(log, &ring, &snapshot, &Changes::rekey(&snapshot.plain))?;
        let purged = self.purge(log, store).map_err(|error| match error {
            Error::Api {
                code: Some(ErrorCode::Conflict),
                message,
                ..
            } => Error::PurgePending(message),
            error => error,
        })?;
        Ok(Purge {
            outcomes,
            ring,
            snapshot,
            purged,
        })
    }

    /// The ring of `store` in `rings` when it holds the log's current
    /// epoch, otherwise opened from `identities`.
    fn current_ring(
        &self,
        log: &OrgLog,
        store: Id,
        rings: &BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
    ) -> Result<KeyRing> {
        let current = log
            .state()
            .stores
            .get(&store)
            .and_then(pasejo_protocol::log::StoreState::current_epoch);
        match rings.get(&store) {
            Some(ring) if Some(ring.current) == current => Ok(ring.clone()),
            _ => self.keys(log, store, identities),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run_action(
        &self,
        log: &mut OrgLog,
        action: &Action,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
        server_key: &PublicKey,
        policy: &Policy,
        facts: &ClientFacts,
    ) -> Result<Ran> {
        match plan(log.state(), action) {
            Plan::Changes(operations) => {
                for operation in &operations {
                    match self.record(log, policy, *facts, operation) {
                        Ok(_) => {}
                        Err(Error::Declined(Refusal::Attestation(shortfall))) => {
                            return Ok(Ran::Skipped(Skip::Attestation(shortfall)));
                        }
                        // The list changed after the action was planned.
                        Err(Error::Declined(Refusal::UnlistedDevice(digest))) => {
                            return Ok(Ran::Skipped(Skip::UnlistedDevice { digest }));
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(Ran::Done)
            }
            Plan::Approve(device) => Ok(Ran::Skipped(Skip::CompareFingerprint {
                fingerprint: device.fingerprint(),
            })),
            Plan::Cosign { seq } => Ok(self
                .cosign_due(log, seq, server_key)?
                .map_or(Ran::Done, Ran::Skipped)),
            Plan::NeedsKeys => self
                .settle_keys(log, action, rings, identities)
                .map(Ran::leaving_out),
            Plan::Skip(SkipReason::NotMember) => Ok(Ran::Skipped(match action {
                // Under manual approval a person looks at the device first,
                // whether or not its user joined yet.
                Action::ApproveDevice { enrollment }
                    if log.state().settings.device_approval == Approval::Manual =>
                {
                    Skip::CompareFingerprint {
                        fingerprint: enrollment.device.fingerprint(),
                    }
                }
                _ => Skip::NotMember,
            })),
            Plan::Skip(SkipReason::Done) => Ok(Ran::Done),
            Plan::Skip(SkipReason::ReplaceDevice { device }) => {
                Ok(Ran::Skipped(Skip::ReplaceDevice { device }))
            }
            Plan::Skip(SkipReason::UnlistedDevice { digest }) => {
                Ok(Ran::Skipped(Skip::UnlistedDevice { digest }))
            }
        }
    }

    /// Runs an action that needs a store's keys and answers the devices it
    /// left out.
    fn settle_keys(
        &self,
        log: &mut OrgLog,
        action: &Action,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
    ) -> Result<Vec<LeftOut>> {
        match action {
            Action::RotateEpoch { store, epoch } => {
                self.rotate(log, *store, *epoch, rings, identities)
            }
            Action::WrapKeys { store, devices, .. } => {
                let ring = self.current_ring(log, *store, rings, identities)?;
                let left_out = self.wrap(log, &ring, devices)?;
                rings.insert(*store, ring);
                Ok(left_out)
            }
            _ => Ok(Vec::new()),
        }
    }

    /// Starts the store's next epoch and re-encrypts the index under it,
    /// which hides names added from now on from the removed party. The new
    /// epoch's ring goes into `rings` as soon as the epoch exists, so it
    /// survives a failure to re-encrypt the index.
    fn rotate(
        &self,
        log: &mut OrgLog,
        store: Id,
        epoch: u64,
        rings: &mut BTreeMap<Id, KeyRing>,
        identities: &[Box<dyn age::Identity>],
    ) -> Result<Vec<LeftOut>> {
        if epoch == 0 {
            let started = self.start_epoch(log, store, None)?;
            rings.insert(store, started.ring);
            return Ok(started.left_out);
        }
        let ring = self.current_ring(log, store, rings, identities)?;
        let snapshot = self.index(log, &ring, None)?;
        let Started {
            ring: next,
            left_out,
        } = self.start_epoch(log, store, Some(&ring))?;
        rings.insert(store, next.clone());
        if snapshot.version > 0 {
            self.commit(log, &next, &snapshot, &Changes::default())?;
        }
        Ok(left_out)
    }

    /// Co-signs checkpoint `seq` when the server signed it and its log head
    /// is part of `log`.
    fn cosign_due(&self, log: &OrgLog, seq: u64, server_key: &PublicKey) -> Result<Option<Skip>> {
        let org = log.state().org;
        let entry = self
            .checkpoints(org, seq.saturating_sub(1))?
            .into_iter()
            .find(|entry| entry.seq == seq)
            .ok_or_else(|| Error::from(Unavailable::CheckpointGone(seq)))?;
        let payload = entry
            .checkpoint
            .verify_server(server_key)
            .map_err(|_| Error::verification("the checkpoint is not signed by the server"))?;
        if payload
            .log_head
            .is_none_or(|head| log.seq_of(&head).is_none())
        {
            return Ok(Some(Skip::UnseenLogHead));
        }
        self.cosign_checkpoint(org, &entry)?;
        Ok(None)
    }
}
