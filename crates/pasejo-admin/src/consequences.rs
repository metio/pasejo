// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a drafted change brings about beyond the change itself, for a
//! client to tell the person before it is signed.

use pasejo_protocol::log::{Body, OrgLog, OrgState, Principal, Role, StoreRole};
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use crate::change::{Draft, Route};

/// An effect of a change on the access to a store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "consequence", rename_all = "snake_case")]
pub enum Consequence {
    /// No member administers the store afterwards. An admin grant to a team
    /// without members does not count.
    StoreWithoutAdmin { store: Id },
    /// Members administer the store, but only through grants that expire.
    StoreAdminsExpire { store: Id },
    /// Teams give the user a stronger role than the user's own changed
    /// grant does.
    TeamAccess {
        store: Id,
        user: Id,
        role: StoreRole,
    },
    /// Devices become entitled to keys of the store, so a device holding
    /// them has to wrap them.
    KeysWanted { store: Id },
    /// Devices stop being entitled to keys of the store, so a store admin
    /// has to start a new epoch.
    KeysRetired { store: Id },
}

/// Compares the state of `log` with the one `draft` leads to, at `now`.
///
/// Nothing is refused here. A draft that needs a second admin is tried with
/// a device of another admin as the second signer; without such a device
/// the list is empty, as it is for a draft the log has moved past.
#[must_use]
pub fn consequences(log: &OrgLog, draft: &Draft, now: Millis) -> Vec<Consequence> {
    let before = log.state();
    let Some(after) = outcome(log, draft) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for (id, store) in &after.stores {
        if store.deleted {
            continue;
        }
        let id = *id;
        let touched = before
            .stores
            .get(&id)
            .is_none_or(|previous| previous.grants != store.grants);
        if !after.store_has_admin(id, now) {
            if touched || before.store_has_admin(id, now) {
                found.push(Consequence::StoreWithoutAdmin { store: id });
            }
        } else if admins_expire(&after, id, now) && (touched || !admins_expire(before, id, now)) {
            found.push(Consequence::StoreAdminsExpire { store: id });
        }
        if let Body::StoreGrant {
            store: granted,
            principal: principal @ Principal::User(user),
            ..
        } = &draft.entry.body
            && *granted == id
        {
            let own = store
                .grants
                .get(principal)
                .filter(|grant| grant.effective(now))
                .map(|grant| grant.role);
            if let Some(role) = after.store_role(id, *user, now)
                && Some(role) > own
            {
                found.push(Consequence::TeamAccess {
                    store: id,
                    user: *user,
                    role,
                });
            }
        }
        let held = before.entitled(id, now);
        let entitled = after.entitled(id, now);
        let named = |recipients: &pasejo_protocol::log::Recipients, device: &Id| {
            recipients.full.contains(device) || recipients.names_only.contains(device)
        };
        if !entitled.full.is_subset(&held.full)
            || entitled
                .names_only
                .iter()
                .any(|device| !named(&held, device))
        {
            found.push(Consequence::KeysWanted { store: id });
        }
        // Without an epoch there are no keys to retire.
        if !store.epochs.is_empty()
            && (!held.full.is_subset(&entitled.full)
                || held
                    .names_only
                    .iter()
                    .any(|device| !named(&entitled, device)))
        {
            found.push(Consequence::KeysRetired { store: id });
        }
    }
    found
}

/// The state `draft` leads to once everybody it needs signed it.
fn outcome(log: &OrgLog, draft: &Draft) -> Option<OrgState> {
    let author = draft.entry.author;
    if draft.route == Route::Append {
        return log.trial(&draft.entry, &[author]).ok();
    }
    let state = log.state();
    state
        .devices
        .keys()
        .filter(|device| state.device_role(**device) == Some(Role::Admin))
        .find_map(|device| log.trial(&draft.entry, &[author, *device]).ok())
}

/// Whether members administer `store` at `now`, none of them for good.
fn admins_expire(state: &OrgState, store: Id, now: Millis) -> bool {
    state.store_has_admin(store, now) && !state.store_has_admin(store, Millis::MAX)
}
