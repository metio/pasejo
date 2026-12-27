// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading and verifying the audit trails of an organization and of the
//! signed-in account, their places in the server's audit tree, and
//! co-signing an organization's checkpoints.
//!
//! The checks are [`ChainVerifier`]'s; this module fetches what they need.

use pasejo_protocol::Id;
use pasejo_protocol::api::{
    AuditAnchor, AuditPage, CheckpointEntry, Checkpoints, Cosign, TreeHeads,
};
pub use pasejo_protocol::audit::Verified;
use pasejo_protocol::audit::{Chain, ChainVerifier, Heads};
use pasejo_protocol::checkpoint::AuditEvent;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::envelope::{Context, PublicKey, Signature};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::tree::{TreeHead, TreePin};

use crate::error::Result;
use crate::transport::Client;

const PAGE: u64 = 1000;

/// Where the server serves one chain.
struct ChainRoutes {
    events: String,
    checkpoints: String,
    tree: String,
}

impl ChainRoutes {
    fn of(chain: Chain) -> Self {
        let base = match chain {
            Chain::Org(org) => format!("/v1/orgs/{org}/audit"),
            Chain::Account(_) => "/v1/me/audit".into(),
            Chain::Server => "/v1/audit".into(),
        };
        Self {
            checkpoints: format!("{base}/checkpoints"),
            tree: format!("{base}/tree"),
            events: base,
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
        self.page_at(&ChainRoutes::of(Chain::Org(org)).events, since, limit)
    }

    /// One page of the signed-in account's events after `since`.
    ///
    /// # Errors
    ///
    /// Fails for sessions without a user.
    pub fn account_audit_page(&self, since: u64, limit: u64) -> Result<AuditPage> {
        self.page_at("/v1/me/audit", since, limit)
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
        self.events_at(&ChainRoutes::of(Chain::Org(org)).events, since)
    }

    /// Checkpoints after `since`.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn checkpoints(&self, org: Id, since: u64) -> Result<Vec<CheckpointEntry>> {
        self.checkpoints_at(&ChainRoutes::of(Chain::Org(org)).checkpoints, since)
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
        self.each_tree_page(since, until, |page| {
            heads.extend_from_slice(page);
            Ok(())
        })?;
        Ok(heads)
    }

    /// Hands every page of the tree heads after `since` up to `until` to
    /// `take`.
    fn each_tree_page(
        &self,
        since: u64,
        until: u64,
        mut take: impl FnMut(&[TreeHead]) -> Result<()>,
    ) -> Result<()> {
        let mut cursor = since;
        loop {
            let page: TreeHeads =
                self.get(&format!("/v1/audit/trees?since={cursor}&until={until}"))?;
            take(&page.heads)?;
            match page.next {
                Some(next) if next > cursor && next < until => cursor = next,
                _ => return Ok(()),
            }
        }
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
        server_key: &PublicKey,
        log: Option<&OrgLog>,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
    ) -> Result<Verified> {
        self.verify_chain(Chain::Org(org), server_key, log, trusted, pin)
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
        server_key: &PublicKey,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
    ) -> Result<Verified> {
        self.verify_chain(Chain::Account(user), server_key, None, trusted, pin)
    }

    /// Fetches what a [`ChainVerifier`] checks and feeds it page by page.
    fn verify_chain(
        &self,
        chain: Chain,
        server_key: &PublicKey,
        log: Option<&OrgLog>,
        trusted: Option<(u64, Hash)>,
        pin: Option<&TreePin>,
    ) -> Result<Verified> {
        let routes = ChainRoutes::of(chain);
        let mut verifier = ChainVerifier::new(chain, server_key.clone(), trusted, pin.cloned());
        verifier.checkpoints(&self.checkpoints_at(&routes.checkpoints, 0)?, log)?;
        let anchor: AuditAnchor = self.get(&routes.tree)?;
        if let Heads::Since { since, until } = verifier.anchor(anchor)? {
            self.each_tree_page(since, until, |page| Ok(verifier.heads(page)?))?;
        }
        verifier.tree_done()?;
        loop {
            let page = self.page_at(&routes.events, verifier.cursor(), PAGE)?;
            verifier.events(&page.events)?;
            if page.events.is_empty() || page.next.is_none() {
                return Ok(verifier.finish()?);
            }
        }
    }

    /// Co-signs every checkpoint that the server signed, whose log head is
    /// part of `log`, and that this device has not co-signed yet.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses a co-signature.
    pub fn cosign_checkpoints(&self, log: &OrgLog, server_key: &PublicKey) -> Result<usize> {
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
            let Ok(payload) = entry.checkpoint.verify_server(server_key) else {
                continue;
            };
            if Chain::Org(org)
                .check_payload(entry.seq, &payload, Some(log))
                .is_err()
            {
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
