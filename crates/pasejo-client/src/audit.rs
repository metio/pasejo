// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading and verifying the audit trails of an organization and of the
//! signed-in account, their places in the server's audit tree, and
//! co-signing an organization's checkpoints.

use std::collections::BTreeMap;

use pasejo_protocol::Id;
use pasejo_protocol::api::{
    AuditAnchor, AuditPage, CheckpointEntry, Checkpoints, Cosign, TreeHeads,
};
use pasejo_protocol::checkpoint::{AuditEvent, Checkpoint, CheckpointPayload, verify_chain};
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::envelope::{Context, PublicKeys, Signature};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::tree::{TreeHead, TreeLeaf, TreePin, check_anchor, check_leaf};

use crate::error::{Error, Result};
use crate::transport::Client;

/// What a verification covered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// Events whose chain was recomputed.
    pub events: usize,
    /// Checkpoints whose server signature and hash matched.
    pub checkpoints: usize,
    /// Co-signatures by organization devices that verified, over every
    /// checkpoint the server returned.
    pub cosignatures: usize,
    /// The last verified event's sequence number and hash, to start from
    /// next time.
    pub last: Option<(u64, Hash)>,
    /// The sequence number of the latest audit tree head, `None` while the
    /// server has signed none.
    pub tree: Option<u64>,
    /// The chain's leaf in that tree head, `None` while the chain is
    /// younger than it.
    pub leaf: Option<TreeLeaf>,
    /// The tree head and leaf to hold the server to next time.
    pub pin: Option<TreePin>,
}

const PAGE: u64 = 1000;

/// Where the server serves one chain.
struct ChainRoutes {
    name: String,
    events: String,
    checkpoints: String,
    tree: String,
}

impl ChainRoutes {
    fn org(org: Id) -> Self {
        Self {
            name: org.to_string(),
            events: format!("/v1/orgs/{org}/audit"),
            checkpoints: format!("/v1/orgs/{org}/audit/checkpoints"),
            tree: format!("/v1/orgs/{org}/audit/tree"),
        }
    }

    fn account(user: Id) -> Self {
        Self {
            name: format!("account:{user}"),
            events: "/v1/me/audit".into(),
            checkpoints: "/v1/me/audit/checkpoints".into(),
            tree: "/v1/me/audit/tree".into(),
        }
    }
}

impl Client {
    /// One page of events after `since`.
    ///
    /// # Errors
    ///
    /// Fails for users who are neither admins nor auditors.
    pub fn audit_page(&self, org: Id, since: u64, limit: u64) -> Result<AuditPage> {
        self.page_at(&ChainRoutes::org(org).events, since, limit)
    }

    fn page_at(&self, path: &str, since: u64, limit: u64) -> Result<AuditPage> {
        self.get(&format!("{path}?since={since}&limit={limit}"))
    }

    fn events_at(&self, path: &str, since: u64) -> Result<Vec<AuditEvent>> {
        let mut events = Vec::new();
        let mut cursor = since;
        loop {
            let page = self.page_at(path, cursor, PAGE)?;
            events.extend(page.events);
            match page.next {
                Some(next) if next > cursor => cursor = next,
                _ => return Ok(events),
            }
        }
    }

    /// Every event of the signed-in account's chain after `since`: its
    /// sign-ins and what else it did outside organizations.
    ///
    /// # Errors
    ///
    /// Fails for sessions without a user.
    pub fn account_audit_events(&self, since: u64) -> Result<Vec<AuditEvent>> {
        self.events_at("/v1/me/audit", since)
    }

    /// Every event after `since`.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::audit_page`].
    pub fn audit_events(&self, org: Id, since: u64) -> Result<Vec<AuditEvent>> {
        self.events_at(&ChainRoutes::org(org).events, since)
    }

    /// Checkpoints after `since`.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn checkpoints(&self, org: Id, since: u64) -> Result<Vec<CheckpointEntry>> {
        self.checkpoints_at(&ChainRoutes::org(org).checkpoints, since)
    }

    fn checkpoints_at(&self, path: &str, since: u64) -> Result<Vec<CheckpointEntry>> {
        Ok(self
            .get::<Checkpoints>(&format!("{path}?since={since}"))?
            .checkpoints)
    }

    /// Signed audit tree heads after `since` up to `until`, oldest first,
    /// following the pages.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn tree_heads(&self, since: u64, until: u64) -> Result<Vec<TreeHead>> {
        let mut heads = Vec::new();
        let mut cursor = since;
        loop {
            let page: TreeHeads =
                self.get(&format!("/v1/audit/trees?since={cursor}&until={until}"))?;
            heads.extend(page.heads);
            match page.next {
                Some(next) if next > cursor && next < until => cursor = next,
                _ => return Ok(heads),
            }
        }
    }

    /// Checks the place of the chain at `routes` in the latest audit tree
    /// head against `pin` and the verified events, with tree heads verified
    /// under the Ed25519 half `server_key` of the server's checkpoint key:
    /// `first_seq` and `last` bound what was verified, `hashes` holds their
    /// hashes.
    fn anchor(
        &self,
        routes: &ChainRoutes,
        server_key: &[u8; 32],
        pin: Option<&TreePin>,
        first_seq: u64,
        last: (u64, Hash),
        hashes: &BTreeMap<u64, Hash>,
    ) -> Result<(Option<u64>, Option<TreeLeaf>, Option<TreePin>)> {
        let anchor: AuditAnchor = self.get(&routes.tree)?;
        let heads = match (&anchor.head, pin) {
            (None, _) => Vec::new(),
            (Some(latest), Some(pin)) => {
                let until = latest
                    .verify(server_key)
                    .map_err(|_| {
                        Error::verification("an audit tree head is not signed by the server")
                    })?
                    .seq;
                if until <= pin.tree {
                    vec![latest.clone()]
                } else {
                    self.tree_heads(pin.tree, until)?
                }
            }
            (Some(latest), None) => vec![latest.clone()],
        };
        let checked = check_anchor(&routes.name, server_key, pin, &heads, anchor.proof.as_ref())
            .map_err(|error| Error::verification(error.to_string()))?;
        if let Some(leaf) = &checked.leaf {
            check_leaf(leaf, first_seq, last, |seq| hashes.get(&seq).copied())
                .map_err(|error| Error::verification(error.to_string()))?;
        }
        Ok((checked.tree.map(|tree| tree.seq), checked.leaf, checked.pin))
    }

    /// Recomputes the organization's audit chain, checks every checkpoint
    /// against `server_key`, the key pinned when the client joined, and
    /// checks the chain's place in the latest audit tree head.
    ///
    /// Verification starts after `trusted` (a sequence number and hash from
    /// an earlier run), or at the first event, or at the checkpoint just
    /// before the first event the server still keeps after pruning. With a
    /// `log`, every checkpoint's log head must be part of it, and every
    /// co-signature must verify under the key of a device the log names.
    /// With a `pin` from an earlier run, the tree heads since must continue
    /// it and the chain's leaf may only move forward.
    ///
    /// # Errors
    ///
    /// Fails when a signature, a hash, a log head, a tree head or the
    /// chain's leaf does not match.
    pub fn verify_audit(
        &self,
        org: Id,
        server_key: &PublicKeys,
        log: Option<&OrgLog>,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
    ) -> Result<Verified> {
        let check = |seq: u64, payload: &CheckpointPayload| check_payload(org, seq, payload, log);
        let cosigners =
            |entry: &CheckpointEntry| log.map_or(Ok(0), |log| check_cosignatures(entry, log));
        self.verify_routes(
            &ChainRoutes::org(org),
            server_key,
            trusted,
            pin,
            &check,
            &cosigners,
        )
    }

    /// Recomputes the signed-in account's audit chain, which holds its
    /// sign-ins and what else it did outside organizations, and checks it
    /// like [`Client::verify_audit`] without a membership log.
    ///
    /// # Errors
    ///
    /// Fails like [`Client::verify_audit`].
    pub fn verify_account_audit(
        &self,
        user: Id,
        server_key: &PublicKeys,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
    ) -> Result<Verified> {
        let routes = ChainRoutes::account(user);
        let name = routes.name.clone();
        let check = move |seq: u64, payload: &CheckpointPayload| {
            if payload.chain.as_deref() != Some(name.as_str())
                || payload.org.is_some()
                || payload.seq != seq
            {
                return Err(Error::verification(format!(
                    "checkpoint {seq} names another chain or position"
                )));
            }
            Ok(())
        };
        self.verify_routes(&routes, server_key, trusted, pin, &check, &|_| Ok(0))
    }

    fn verify_routes(
        &self,
        routes: &ChainRoutes,
        server_key: &PublicKeys,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
        check: &dyn Fn(u64, &CheckpointPayload) -> Result<()>,
        cosigners: &dyn Fn(&CheckpointEntry) -> Result<usize>,
    ) -> Result<Verified> {
        let mut checkpoints = BTreeMap::new();
        let mut cosignatures = 0;
        let mut seen_hybrid = false;
        for entry in self.checkpoints_at(&routes.checkpoints, 0)? {
            if seen_hybrid && !entry.checkpoint.hybrid() {
                return Err(Error::verification(format!(
                    "checkpoint {} is classic after a hybrid one",
                    entry.seq
                )));
            }
            seen_hybrid |= entry.checkpoint.hybrid();
            let payload = entry
                .checkpoint
                .verify_server_keys(&server_keys_for(&entry.checkpoint, server_key))
                .map_err(|_| {
                    Error::verification(format!(
                        "checkpoint {} is not signed by the server",
                        entry.seq
                    ))
                })?;
            check(entry.seq, &payload)?;
            cosignatures += cosigners(&entry)?;
            checkpoints.insert(entry.seq, payload);
        }
        let since = trusted.map_or(0, |(seq, _)| seq);
        let events = self.events_at(&routes.events, since)?;
        let mut hashes: BTreeMap<u64, Hash> =
            events.iter().map(|event| (event.seq, event.hash)).collect();
        let Some(first) = events.first() else {
            let last = trusted.unwrap_or_default();
            if let Some((seq, hash)) = trusted {
                hashes.insert(seq, hash);
            }
            let (tree, leaf, pin) =
                self.anchor(routes, &server_key.ed25519.0, pin, last.0, last, &hashes)?;
            return Ok(Verified {
                events: 0,
                checkpoints: checkpoints.len(),
                cosignatures,
                last: trusted,
                tree,
                leaf,
                pin,
            });
        };
        let start = match trusted {
            Some((seq, hash)) if seq + 1 == first.seq => hash,
            Some(_) => {
                return Err(Error::verification(
                    "events after the trusted point are missing",
                ));
            }
            None if first.seq == 1 => Hash::default(),
            None => checkpoints
                .get(&(first.seq - 1))
                .map(|payload| payload.hash)
                .ok_or_else(|| {
                    Error::verification("no checkpoint vouches for the first kept event")
                })?,
        };
        let first_seq = first.seq;
        let last = verify_chain(start, first_seq, &events)?;
        let mut matched = 0;
        for event in &events {
            if let Some(payload) = checkpoints.get(&event.seq) {
                if payload.hash != event.hash {
                    return Err(Error::verification(format!(
                        "checkpoint {} contradicts the events",
                        event.seq
                    )));
                }
                matched += 1;
            }
        }
        let last_seq = events.last().map_or(since, |event| event.seq);
        let (verified_from, trusted_hash) = match trusted {
            Some((seq, hash)) => (seq, Some((seq, hash))),
            None => (first_seq, None),
        };
        if let Some((seq, hash)) = trusted_hash {
            hashes.insert(seq, hash);
        }
        let (tree, leaf, pin) = self.anchor(
            routes,
            &server_key.ed25519.0,
            pin,
            verified_from,
            (last_seq, last),
            &hashes,
        )?;
        Ok(Verified {
            events: events.len(),
            checkpoints: matched,
            cosignatures,
            last: Some((last_seq, last)),
            tree,
            leaf,
            pin,
        })
    }

    /// Co-signs every checkpoint that the server signed, whose log head is
    /// part of `log`, and that this device has not co-signed yet.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses a co-signature.
    pub fn cosign_checkpoints(&self, log: &OrgLog, server_key: &PublicKeys) -> Result<usize> {
        let org = log.state().org;
        let mut signed = 0;
        for entry in self.checkpoints(org, 0)? {
            if entry
                .checkpoint
                .cosignatures
                .iter()
                .any(|existing| existing.device == self.device.id)
            {
                continue;
            }
            let Ok(payload) = entry
                .checkpoint
                .verify_server_keys(&server_keys_for(&entry.checkpoint, server_key))
            else {
                continue;
            };
            if check_payload(org, entry.seq, &payload, Some(log)).is_err() {
                continue;
            }
            self.cosign_checkpoint(org, &entry)?;
            signed += 1;
        }
        Ok(signed)
    }

    /// Co-signs one checkpoint.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn cosign_checkpoint(&self, org: Id, entry: &CheckpointEntry) -> Result<()> {
        let signature = Signature::make(
            Context::Checkpoint,
            &entry.checkpoint.payload.0,
            self.device.id,
            &*self.device.signer,
        )?;
        self.call_empty(
            "POST",
            &format!("/v1/orgs/{org}/audit/checkpoints/{}/cosign", entry.seq),
            Some(&Cosign { signature }),
        )
    }
}

/// The server keys a checkpoint must verify under: the hybrid keys for a
/// hybrid checkpoint, the Ed25519 half for a classic one, which a server
/// signed before it had a hybrid key. Callers refuse classic checkpoints
/// after the first hybrid one.
pub(crate) fn server_keys_for(checkpoint: &Checkpoint, keys: &PublicKeys) -> PublicKeys {
    if checkpoint.hybrid() {
        keys.clone()
    } else {
        PublicKeys::classic(keys.ed25519.0)
    }
}

/// Checks every co-signature of `entry` against the signing key the log
/// records for its device, revoked devices included: a device co-signs
/// while it is active, and its later revocation does not undo that.
fn check_cosignatures(entry: &CheckpointEntry, log: &OrgLog) -> Result<usize> {
    for cosignature in &entry.checkpoint.cosignatures {
        let key = log
            .state()
            .devices
            .get(&cosignature.device)
            .map(|state| state.record.keys())
            .ok_or_else(|| {
                Error::verification(format!(
                    "checkpoint {} carries a co-signature by an unknown device",
                    entry.seq
                ))
            })?;
        entry
            .checkpoint
            .verify_cosignature_keys(cosignature.device, &key)
            .map_err(|_| {
                Error::verification(format!(
                    "a co-signature of checkpoint {} does not verify",
                    entry.seq
                ))
            })?;
    }
    Ok(entry.checkpoint.cosignatures.len())
}

fn check_payload(
    org: Id,
    seq: u64,
    payload: &CheckpointPayload,
    log: Option<&OrgLog>,
) -> Result<()> {
    if payload.org != Some(org) || payload.seq != seq {
        return Err(Error::verification(format!(
            "checkpoint {seq} names another chain or position"
        )));
    }
    if let Some(log) = log {
        let known = payload
            .log_head
            .is_some_and(|head| log.seq_of(&head).is_some());
        if !known {
            return Err(Error::verification(format!(
                "checkpoint {seq} names a membership log head this client never saw"
            )));
        }
    }
    Ok(())
}
