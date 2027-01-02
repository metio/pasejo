// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a device remembers of a file store between two openings.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::index::Pins;
use pasejo_protocol::filestore::sealed::{HeldKeys, Opened};
use pasejo_protocol::filestore::verified::Verified;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// The format [`Memory::to_json`] writes.
const FORMAT: u32 = 1;

/// A device's memory of one store.
///
/// The caller keeps it where nobody else writes, and never in the store's
/// directory or pack: whoever can write the store could otherwise say which
/// versions and signatures this device trusts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Memory {
    pub ids: StoreIds,
    /// The hash of the store's first log entry.
    pub genesis: Hash,
    /// The log entry and the index versions last accepted.
    pub pins: Pins,
    /// The signatures that passed.
    pub verified: Verified,
    /// Log files the person decided to write in spite of.
    pub aside: BTreeSet<Hash>,
    /// What the wrappings for this device turned out to be.
    pub wrappings: BTreeMap<Hash, WrappingOutcome>,
}

/// What a wrapping turned out to be, remembered so that a file which gives
/// nothing costs one touch of a hardware key and not one per opening.
///
/// A plugin that fails and a locked identity leave no outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrappingOutcome {
    /// It gave keys the log commits to.
    Opens,
    /// No identity of `recipient` opens it.
    NoMatch { recipient: String },
    /// It gave keys the accepted log does not commit to.
    Uncommitted,
    /// It gave keys of an epoch the log does not reach yet.
    Early { epoch: u64 },
}

impl WrappingOutcome {
    /// What keys from a wrapping are worth under the accepted `log`.
    pub(super) fn of_keys(held: &HeldKeys, log: &Opened) -> Self {
        let committed = usize::try_from(held.epoch)
            .ok()
            .and_then(|epoch| log.keys.get(epoch));
        match committed {
            None => Self::Early { epoch: held.epoch },
            Some(keys)
                if keys.names == held.keys.names
                    && (held.keys.data.is_none() || keys.data == held.keys.data) =>
            {
                Self::Opens
            }
            Some(_) => Self::Uncommitted,
        }
    }

    /// Whether the wrapping is worth another try for `recipient`, where
    /// `named` is the newest epoch a log file says it is sealed under.
    pub(super) fn worth_trying(&self, recipient: &str, named: Option<u64>) -> bool {
        match self {
            Self::Opens => true,
            Self::NoMatch { recipient: tried } => tried != recipient,
            Self::Uncommitted => false,
            Self::Early { epoch } => named >= Some(*epoch),
        }
    }

    /// Whether the outcome holds on any branch of the log.
    pub(super) const fn holds_everywhere(&self) -> bool {
        matches!(self, Self::Opens | Self::NoMatch { .. })
    }
}

#[derive(Serialize)]
struct Writing<'a> {
    format: u32,
    memory: &'a Memory,
}

#[derive(Deserialize)]
struct Reading {
    format: u32,
    memory: Memory,
}

impl Memory {
    /// The memory as JSON.
    ///
    /// # Errors
    ///
    /// Fails only if it cannot be serialized.
    pub fn to_json(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(&Writing {
            format: FORMAT,
            memory: self,
        })
        .map_err(|error| Error::verification(format!("the store's memory: {error}")))
    }

    /// Reads what [`Self::to_json`] wrote.
    ///
    /// # Errors
    ///
    /// Fails for anything else, and for the format of a newer release.
    pub fn from_json(bytes: &[u8]) -> Result<Self> {
        let read: Reading = serde_json::from_slice(bytes)
            .map_err(|error| Error::verification(format!("the store's memory: {error}")))?;
        if read.format != FORMAT {
            return Err(Error::verification(format!(
                "the store's memory has the unknown format {}",
                read.format
            )));
        }
        Ok(read.memory)
    }
}
