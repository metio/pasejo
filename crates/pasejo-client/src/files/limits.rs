// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! How much of a store one opening reads.
//!
//! Anybody who can write the store's files can add more, so sizes and
//! counts are checked before any bytes are read.

use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::rules::stores::{MAX_OBJECT, MAX_WRAPPING};

use super::access::Area;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// The bytes one opening reads, and the largest pack.
pub const MAX_BYTES: u64 = 1024 * MIB;

/// The largest file a store holds at `path`. No release writes a larger
/// one, so a larger one never counts.
#[must_use]
pub const fn size_limit(path: &FilePath) -> u64 {
    match path {
        FilePath::Format => KIB,
        FilePath::Log { .. } => MIB,
        FilePath::Index { .. } | FilePath::Lookup { .. } => 8 * MIB,
        FilePath::Object { .. } => MAX_OBJECT as u64,
        FilePath::Keys { .. } => MAX_WRAPPING as u64,
        FilePath::Chain { .. } => 4 * KIB,
    }
}

/// The limits of one opening.
///
/// Index versions are never collected, so a store in daily use grows
/// towards them for years; from half of one on, an opening reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub log_files: usize,
    pub index_files: usize,
    pub chain_files: usize,
    /// Of log, index and chain together.
    pub bytes: u64,
    /// How many wrappings of one epoch are tried.
    pub tries_per_epoch: usize,
    pub tries: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            log_files: 20_000,
            index_files: 50_000,
            chain_files: 10_000,
            bytes: MAX_BYTES,
            tries_per_epoch: 4,
            tries: 16,
        }
    }
}

impl Limits {
    /// The most files of `area` an opening reads. Wrappings are bounded by
    /// how many are tried.
    #[must_use]
    pub const fn files(&self, area: Area) -> usize {
        match area {
            Area::Log => self.log_files,
            Area::Index => self.index_files,
            Area::Chain => self.chain_files,
            Area::Keys => self.tries,
        }
    }
}

/// A limit a store has reached half of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Filling {
    Files { area: Area, used: u64, limit: u64 },
    Bytes { used: u64, limit: u64 },
}
