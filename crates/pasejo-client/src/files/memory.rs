// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a device remembers of a file store between two openings.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::index::Pins;
use pasejo_protocol::filestore::names::FilePath;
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
    /// What the wrappings for this device turned out to be. The path names
    /// the epoch besides the hash: the same bytes under another epoch are
    /// another wrapping, which opens to nothing.
    #[serde(with = "by_path")]
    pub wrappings: BTreeMap<FilePath, WrappingOutcome>,
    /// A hash over the names of the log files of the last opening and the
    /// release that read them. Another log may commit to keys this one does
    /// not, and another release may read more of it.
    pub log_files: Hash,
}

/// Maps keyed by file, with the path as text.
mod by_path {
    use std::collections::BTreeMap;

    use pasejo_protocol::filestore::names::FilePath;
    use serde::de::Error as _;
    use serde::{Deserialize, Deserializer, Serializer};

    use super::WrappingOutcome;

    pub fn serialize<S: Serializer>(
        map: &BTreeMap<FilePath, WrappingOutcome>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_map(
            map.iter()
                .map(|(path, outcome)| (path.to_string(), outcome)),
        )
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<FilePath, WrappingOutcome>, D::Error> {
        BTreeMap::<String, WrappingOutcome>::deserialize(deserializer)?
            .into_iter()
            .map(|(path, outcome)| {
                let path = FilePath::parse(&path)
                    .ok_or_else(|| D::Error::custom("no path of a store file"))?;
                Ok((path, outcome))
            })
            .collect()
    }
}

/// What a wrapping turned out to be, remembered so that a file which gives
/// nothing costs one touch of a hardware key and not one per opening.
///
/// A plugin that fails and a locked identity leave no outcome, and neither
/// do keys another branch of the log is sealed under: without them the
/// next opening would not see that branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WrappingOutcome {
    /// It gave keys the log commits to.
    Opens,
    /// No identity of `recipient` opens it for its store and epoch.
    NoMatch { recipient: String },
    /// It gave other keys than the accepted log commits to, and they open
    /// nothing.
    Uncommitted,
    /// The same, for an epoch the log does not reach.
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

    /// Whether the wrapping is worth another try for `recipient` while the
    /// log files are the same.
    pub(super) fn worth_trying(&self, recipient: &str) -> bool {
        match self {
            Self::Opens => true,
            Self::NoMatch { recipient: tried } => tried != recipient,
            Self::Uncommitted | Self::Early { .. } => false,
        }
    }

    /// Whether the outcome holds whatever files arrive.
    pub(super) const fn outlives_the_log(&self) -> bool {
        matches!(self, Self::Opens | Self::NoMatch { .. })
    }

    /// Whether the outcome holds on any branch of the log.
    pub(super) const fn holds_everywhere(&self) -> bool {
        matches!(self, Self::NoMatch { .. })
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
