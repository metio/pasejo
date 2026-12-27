// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The JSON forms of an audit chain's verification.
//!
//! Script fetches and [`ChainVerifier`] checks: `audit.start`, then
//! `audit.checkpoints`, `audit.anchor`, `audit.heads` for every page the
//! anchor asks for, `audit.tree_done`, `audit.events` for every page and
//! `audit.finish`. A verification stays in the module behind a handle.

use pasejo_protocol::audit::{Chain, ChainVerifier, Heads, Verified};
use pasejo_protocol::encoding::{Hash, Id};
use pasejo_protocol::tree::{TreeLeaf, TreePin};
use serde::{Deserialize, Serialize};

/// A chain as script names it: `{"org": id}`, `{"account": id}` or
/// `"server"`.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainName {
    Org(Id),
    Account(Id),
    Server,
}

impl From<ChainName> for Chain {
    fn from(chain: ChainName) -> Self {
        match chain {
            ChainName::Org(org) => Self::Org(org),
            ChainName::Account(user) => Self::Account(user),
            ChainName::Server => Self::Server,
        }
    }
}

/// A running verification and the log its checkpoints are checked against.
pub struct Verification {
    pub verifier: ChainVerifier,
    pub log: Option<u32>,
}

/// The tree heads to fetch: those after `since` up to `until`.
#[derive(Serialize)]
pub struct HeadsView {
    since: u64,
    until: u64,
}

impl HeadsView {
    /// `None` when the latest tree head is enough.
    #[must_use]
    pub const fn of(heads: Heads) -> Option<Self> {
        match heads {
            Heads::Latest => None,
            Heads::Since { since, until } => Some(Self { since, until }),
        }
    }
}

/// What a finished verification covered. `pin` is what script stores and
/// hands to the next `audit.start`.
#[derive(Serialize)]
pub struct VerifiedView {
    events: usize,
    checkpoints: usize,
    cosignatures: usize,
    last: Option<(u64, Hash)>,
    tree: Option<u64>,
    leaf: Option<TreeLeaf>,
    pin: Option<TreePin>,
}

impl From<Verified> for VerifiedView {
    fn from(verified: Verified) -> Self {
        Self {
            events: verified.events,
            checkpoints: verified.checkpoints,
            cosignatures: verified.cosignatures,
            last: verified.last,
            tree: verified.tree,
            leaf: verified.leaf,
            pin: verified.pin,
        }
    }
}
