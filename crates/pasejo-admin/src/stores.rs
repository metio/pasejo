// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The pure parts of administering a store: which pending actions belong
//! to it, what keeps its classic wrappings from being purged, and what a
//! user who lost access could still know.

use std::collections::BTreeMap;

use pasejo_protocol::api::{Action, Rotation};
use pasejo_protocol::device::{DeviceKind, post_quantum, recovery_id};
use pasejo_protocol::log::OrgState;
use pasejo_protocol::store::{IndexPlain, LookupPlain};
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

/// The store a pending action settles: the store of `WrapKeys` and
/// `RotateEpoch`, `None` for every action of the organization itself.
#[must_use]
pub const fn store_of(action: &Action) -> Option<Id> {
    match action {
        Action::WrapKeys { store, .. } | Action::RotateEpoch { store, .. } => Some(*store),
        _ => None,
    }
}

/// A classic key the store's keys still go to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "key", rename_all = "snake_case")]
pub enum ClassicKey {
    /// An active device with a classic recipient, entitled to the store.
    Device { device: Id, label: String },
    /// The organization's recovery recipient, which is classic.
    Recovery,
}

/// The classic keys entitled to `store` at `now`. While any is, a purge of
/// the store's classic wrappings would only see them written again.
#[must_use]
pub fn purge_blockers(state: &OrgState, store: Id, now: Millis) -> Vec<ClassicKey> {
    let entitled = state.entitled(store, now);
    let mut blockers: Vec<ClassicKey> = entitled
        .full
        .iter()
        .chain(&entitled.names_only)
        .filter_map(|device| state.active_device(*device).map(|record| (*device, record)))
        .filter(|(_, record)| !record.post_quantum())
        .map(|(device, record)| ClassicKey::Device {
            device,
            label: record.label.clone(),
        })
        .collect();
    if let Some(recipient) = &state.recovery
        && entitled.full.contains(&recovery_id(recipient))
        && !post_quantum(DeviceKind::Age, recipient)
    {
        blockers.push(ClassicKey::Recovery);
    }
    blockers
}

/// The kind of an index entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    Secret,
    Otp,
    Passkey,
}

/// An entry a user who lost access may still know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exposed {
    /// The entry's kind, `None` when the index no longer holds it.
    pub kind: Option<EntryKind>,
    pub id: Id,
    /// The entry's name in `index`, `None` when the index no longer holds
    /// it.
    pub name: Option<String>,
    /// The relying party of a passkey, when the lookup object names it.
    pub rp_id: Option<String>,
}

/// Whether [`exposed`] needs the store's lookup object for `index`: only a
/// store holding passkeys does.
#[must_use]
pub fn needs_lookup(index: &IndexPlain) -> bool {
    !index.passkeys.is_empty()
}

/// The entries of `rotation` to rotate, named from `index`.
///
/// Entries rewritten since the access ended are left out. A passkey
/// cannot be rotated from pasejo, and a reader could read every passkey
/// the store held while their access lasted, so each one is listed
/// whether or not the server saw it fetched; other entries only when the
/// user fetched them. An empty list while the access lasts.
#[must_use]
pub fn exposed(
    rotation: &Rotation,
    index: &IndexPlain,
    lookup: Option<&LookupPlain>,
) -> Vec<Exposed> {
    if rotation.ended.is_none() {
        return Vec::new();
    }
    let mut names: BTreeMap<Id, (EntryKind, &String)> = BTreeMap::new();
    for (kind, entries) in [
        (EntryKind::Secret, &index.secrets),
        (EntryKind::Otp, &index.otp),
        (EntryKind::Passkey, &index.passkeys),
    ] {
        for (name, entry) in entries {
            names.insert(entry.id, (kind, name));
        }
    }
    rotation
        .items
        .iter()
        .filter(|item| !item.rewritten)
        .filter_map(|item| match names.get(&item.id) {
            Some((EntryKind::Passkey, name)) => Some(Exposed {
                kind: Some(EntryKind::Passkey),
                id: item.id,
                name: Some((*name).clone()),
                rp_id: lookup
                    .and_then(|lookup| lookup.passkeys.get(*name))
                    .map(|metadata| metadata.rp_id.clone()),
            }),
            Some((kind, name)) if item.fetched => Some(Exposed {
                kind: Some(*kind),
                id: item.id,
                name: Some((*name).clone()),
                rp_id: None,
            }),
            None if item.fetched => Some(Exposed {
                kind: None,
                id: item.id,
                name: None,
                rp_id: None,
            }),
            _ => None,
        })
        .collect()
}
