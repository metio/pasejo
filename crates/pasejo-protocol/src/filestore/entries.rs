// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a file store asks of a log entry beyond the rules every log has,
//! and when its keys have to be replaced.

use std::collections::{BTreeMap, BTreeSet};

use super::StoreIds;
use crate::device::recovery_id;
use crate::encoding::Id;
use crate::log::{Body, Entry, OrgLog, Role, StoreRole};

/// Why a file store refuses an entry that the log's own rules admit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EntryRefusal {
    /// Nothing bounds the time an author writes in a file store, so a grant
    /// that ends by the clock would never end for somebody who backdates.
    #[error("access to a file store has no end date")]
    Expiry,
    /// A file store holds one store, and every member may create stores.
    #[error("a file store holds one store")]
    SecondStore,
}

/// Checks `entry` against the rules of file stores. Readers skip an entry
/// it refuses, so a writer calls it before signing.
///
/// # Errors
///
/// Returns the rule the entry breaks.
pub fn check_entry(ids: StoreIds, entry: &Entry) -> Result<(), EntryRefusal> {
    match &entry.body {
        Body::StoreGrant {
            expires: Some(_), ..
        } => Err(EntryRefusal::Expiry),
        Body::StoreCreate { store } if *store != ids.store => Err(EntryRefusal::SecondStore),
        _ => Ok(()),
    }
}

/// A rotation the log asks for: somebody may hold the current keys who is
/// no longer entitled to them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotationDue {
    /// The current epoch, which the rotation replaces.
    pub epoch: u64,
    /// The devices, keyholders and recovery recipients that lost access.
    pub holders: BTreeSet<Id>,
    /// The people who can rotate now: store admins with an active device.
    pub rotators: BTreeSet<Id>,
    /// When the store has no admin left, the organization admins, who may
    /// grant somebody the role of store admin.
    pub rescuers: BTreeSet<Id>,
}

/// Whether `store`'s keys have to be replaced, from the log alone.
///
/// Everybody entitled at any position since the newest `store.epoch` may
/// hold the current keys, because wrappings are made without a log entry. A
/// rotation is due when one of them lost full keys or all keys since, or
/// changed the recipient the keys were wrapped to. Wrapping files have no
/// say: nobody signs them, so junk would make a rotation due forever.
#[must_use]
pub fn rotation_due(log: &OrgLog, store: Id) -> Option<RotationDue> {
    let head = log.state();
    let current = head.stores.get(&store).filter(|state| !state.deleted)?;
    let epoch = current.current_epoch()?;
    let since = current.epochs.last()?.seq;
    // Per holder, the position of its first entitlement and whether it
    // ever was entitled to full keys.
    let mut holding: BTreeMap<Id, (u64, bool)> = BTreeMap::new();
    // A device may bear the identifier of a recovery recipient, so the two
    // are followed apart: neither hides that the other lost access.
    let mut recoveries: BTreeSet<Id> = BTreeSet::new();
    log.walk(|seq, state| {
        if seq < since {
            return;
        }
        recoveries.extend(state.recovery.as_deref().map(recovery_id));
        let entitled = state.entitled_besides_recovery(store, state.last_time);
        for (ids, full) in [(&entitled.full, true), (&entitled.names_only, false)] {
            for id in ids {
                holding.entry(*id).or_insert((seq, full)).1 |= full;
            }
        }
    });
    let entitled = head.entitled_besides_recovery(store, head.last_time);
    let holders: BTreeSet<Id> = holding
        .into_iter()
        .filter(|(id, (first, full))| {
            let keeps = entitled.full.contains(id) || (!full && entitled.names_only.contains(id));
            !keeps || head.rekeyed_after(*id, *first)
        })
        .map(|(id, _)| id)
        .chain(recoveries.into_iter().filter(|id| !head.is_recovery(*id)))
        .collect();
    if holders.is_empty() {
        return None;
    }
    let with_device = |user: &Id| head.devices_of(*user).any(|device| !device.is_paper());
    let members = || head.members.keys().copied();
    let rescuers = if head.store_has_admin(store, head.last_time) {
        BTreeSet::new()
    } else {
        members()
            .filter(|user| head.members.get(user) == Some(&Role::Admin))
            .filter(with_device)
            .collect()
    };
    Some(RotationDue {
        epoch,
        holders,
        rotators: members()
            .filter(|user| head.store_role(store, *user, head.last_time) == Some(StoreRole::Admin))
            .filter(with_device)
            .collect(),
        rescuers,
    })
}
