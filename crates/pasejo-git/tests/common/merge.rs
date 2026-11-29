// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A [`StoreMerge`] over a plain `key=value` file, standing in for the
//! app's encrypted store: the same base, edits, pending save and three-way
//! merge as pasejo-mobile's `FileStores`, without encryption.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::struct_excessive_bools,
    clippy::significant_drop_tightening
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::{Mutex, MutexGuard};

// The parent module brings these in: the crate's own types in its unit
// tests, `pasejo_git`'s in the integration tests.
use super::{GitError, MergeOutcome, StoreMerge};

pub type Entries = BTreeMap<String, String>;

pub fn encode(entries: &Entries) -> Vec<u8> {
    let mut text = String::new();
    for (key, value) in entries {
        let _ = writeln!(text, "{key}={value}");
    }
    text.into_bytes()
}

pub fn decode(bytes: &[u8]) -> Entries {
    String::from_utf8(bytes.to_vec())
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(key, value)| (key.to_owned(), value.to_owned()))
        .collect()
}

#[derive(Default)]
struct State {
    base_bytes: Vec<u8>,
    base: Entries,
    store: Entries,
    edited: bool,
    pending: Option<(Vec<u8>, Entries)>,
    /// Without the identity, a changed file cannot be merged.
    no_identity: bool,
    unwritable: bool,
    failing: bool,
    committed: usize,
}

pub struct KeyValueMerge(Mutex<State>);

impl KeyValueMerge {
    pub fn open(bytes: &[u8]) -> Self {
        let entries = decode(bytes);
        Self(Mutex::new(State {
            base_bytes: bytes.to_vec(),
            base: entries.clone(),
            store: entries,
            ..State::default()
        }))
    }

    pub fn restore(parent: &[u8], written: &[u8]) -> Self {
        let store = decode(written);
        Self(Mutex::new(State {
            base_bytes: parent.to_vec(),
            base: decode(parent),
            store: store.clone(),
            edited: true,
            pending: Some((written.to_vec(), store)),
            ..State::default()
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    pub fn set(&self, key: &str, value: &str) {
        let mut state = self.state();
        assert!(state.pending.is_none(), "the last save is not written");
        state.store.insert(key.to_owned(), value.to_owned());
        state.edited = true;
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.state().store.get(key).cloned()
    }

    pub fn edited(&self) -> bool {
        self.state().edited
    }

    pub fn committed_count(&self) -> usize {
        self.state().committed
    }

    pub fn set_identity(&self, identity: bool) {
        self.state().no_identity = !identity;
    }

    pub fn set_unwritable(&self, unwritable: bool) {
        self.state().unwritable = unwritable;
    }

    pub fn set_failing(&self, failing: bool) {
        self.state().failing = failing;
    }
}

/// `ours` and `theirs` merged against `base`, or `None` on a conflict.
fn merged(base: &Entries, ours: &Entries, theirs: &Entries) -> Option<Entries> {
    let mut result = Entries::new();
    let keys: std::collections::BTreeSet<&String> = base
        .keys()
        .chain(ours.keys())
        .chain(theirs.keys())
        .collect();
    for key in keys {
        let (b, o, t) = (base.get(key), ours.get(key), theirs.get(key));
        let value = if o == t || o == b {
            t
        } else if t == b {
            o
        } else {
            return None;
        };
        if let Some(value) = value {
            result.insert(key.clone(), value.clone());
        }
    }
    Some(result)
}

impl StoreMerge for KeyValueMerge {
    fn pending(&self) -> Result<Option<Vec<u8>>, GitError> {
        Ok(self
            .state()
            .pending
            .as_ref()
            .map(|(bytes, _)| bytes.clone()))
    }

    fn merge(&self, current: Vec<u8>) -> Result<MergeOutcome, GitError> {
        let mut state = self.state();
        if state.failing {
            return Err(GitError::Merge);
        }
        state.pending = None;
        if !state.edited {
            return Ok(MergeOutcome::Unchanged);
        }
        let target = if current == state.base_bytes {
            state.store.clone()
        } else if state.no_identity {
            return Ok(MergeOutcome::NeedsIdentity);
        } else {
            match merged(&state.base, &state.store, &decode(&current)) {
                Some(target) => target,
                None => return Ok(MergeOutcome::Conflicts),
            }
        };
        if state.unwritable {
            return Ok(MergeOutcome::Unwritable);
        }
        let bytes = encode(&target);
        state.pending = Some((bytes.clone(), target));
        Ok(MergeOutcome::Write { bytes })
    }

    fn committed(&self, bytes: Vec<u8>) -> Result<(), GitError> {
        let mut state = self.state();
        match state.pending.take() {
            Some((written, store)) if written == bytes => {
                state.base_bytes = written;
                state.base = store.clone();
                state.store = store;
                state.edited = false;
                state.committed += 1;
                Ok(())
            }
            other => {
                state.pending = other;
                Err(GitError::Merge)
            }
        }
    }
}
