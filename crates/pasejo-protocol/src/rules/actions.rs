// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The actions a membership log leaves pending: epochs to rotate, keys to
//! wrap, grants to revoke and devices to replace, and who may resolve each.

use std::collections::{BTreeMap, BTreeSet};

use crate::api::{Action, Decision, ReplaceReason, Review};
use crate::log::{OrgState, Role, StoreRole};
use crate::policy::{Policy, Protection};
use crate::{Id, Millis};

/// The current epoch of every store that is not deleted and has one: the
/// epochs whose wrappings [`key_actions`] compares against the entitled
/// devices.
#[must_use]
pub fn current_epochs(state: &OrgState) -> Vec<(Id, u64)> {
    state
        .stores
        .iter()
        .filter(|(_, store)| !store.deleted)
        .filter_map(|(id, store)| store.current_epoch().map(|epoch| (*id, epoch)))
        .collect()
}

/// Devices to replace: those short of the policy's `key_protection`, and
/// people's devices whose attestation is older than `attestation_max_age`.
#[must_use]
pub fn device_replacements(
    state: &OrgState,
    policy: &Policy,
    attestation_max_age: Option<Millis>,
    now: Millis,
) -> Vec<Action> {
    let mut actions = Vec::new();
    // Devices short of `key_protection` hold no keys of new epochs, so a
    // device that holds the current one makes it stale.
    let mut replaced = BTreeSet::new();
    for device in policy.short_devices(state) {
        replaced.insert(device.id);
        actions.push(Action::ReplaceDevice {
            device: device.id,
            user: device.user,
            reason: ReplaceReason::KeyProtection,
        });
    }
    // An attestation proves where keys were generated and what the phone
    // booted then; neither platform attests an existing key afresh, so an
    // aged attestation is renewed by a new device with new keys.
    if let Some(max_age) = attestation_max_age {
        for device in state.devices.values() {
            let person = device.record.protection != Some(Protection::Machine);
            if device.active
                && person
                && !replaced.contains(&device.record.id)
                && now.saturating_sub(device.added) > max_age
            {
                actions.push(Action::ReplaceDevice {
                    device: device.record.id,
                    user: device.record.user,
                    reason: ReplaceReason::AttestationAge,
                });
            }
        }
    }
    actions
}

/// The key and grant actions of every store that is not deleted.
///
/// A store needs its first or next epoch when the devices holding its keys
/// differ from those the policy entitles, and otherwise the wrappings
/// entitled devices lack. Every grant that expired needs its revocation.
///
/// `wrapped` names, per store, the devices holding a wrapping of its
/// current epoch and whether that wrapping carries the data key.
#[must_use]
pub fn key_actions(
    state: &OrgState,
    policy: &Policy,
    wrapped: &BTreeMap<Id, BTreeMap<Id, bool>>,
    now: Millis,
) -> Vec<Action> {
    let none = BTreeMap::new();
    let mut actions = Vec::new();
    for (store, store_state) in &state.stores {
        if store_state.deleted {
            continue;
        }
        let entitled = policy.eligible(state, *store, now);
        if let Some(epoch) = store_state.current_epoch() {
            let record = &store_state.epochs[usize::try_from(epoch).unwrap_or(usize::MAX)];
            // Devices named in the epoch entry and devices that received a
            // wrapping later both hold the keys.
            let wrapped = wrapped.get(store).unwrap_or(&none);
            let holds_data = record.full.iter().copied().chain(
                wrapped
                    .iter()
                    .filter(|(_, full)| **full)
                    .map(|(device, _)| *device),
            );
            let holds_names = record
                .full
                .iter()
                .chain(&record.names_only)
                .chain(wrapped.keys())
                .copied();
            let stale_full = holds_data
                .clone()
                .any(|device| !entitled.full.contains(&device));
            let stale_names = holds_names.clone().any(|device| {
                !entitled.full.contains(&device) && !entitled.names_only.contains(&device)
            });
            // A device that changed its recipient after the epoch began may
            // hold a wrapping to its old one, which only a new epoch retires.
            let rekeyed = holds_names
                .clone()
                .any(|device| state.rekeyed_after(device, record.seq));
            if stale_full || stale_names || rekeyed {
                actions.push(Action::RotateEpoch {
                    store: *store,
                    epoch: epoch + 1,
                });
            } else {
                let missing: Vec<Id> = entitled
                    .full
                    .iter()
                    .filter(|device| wrapped.get(device) != Some(&true))
                    .chain(
                        entitled
                            .names_only
                            .iter()
                            .filter(|device| !wrapped.contains_key(device)),
                    )
                    .copied()
                    .collect();
                if !missing.is_empty() {
                    actions.push(Action::WrapKeys {
                        store: *store,
                        epoch,
                        devices: missing,
                    });
                }
            }
        } else {
            actions.push(Action::RotateEpoch {
                store: *store,
                epoch: 0,
            });
        }
        for (principal, grant) in &store_state.grants {
            if !grant.effective(now) {
                actions.push(Action::RevokeExpired {
                    store: *store,
                    principal: *principal,
                });
            }
        }
    }
    actions
}

/// The revocations that completed access reviews decided and the log still
/// grants.
#[must_use]
pub fn review_revocations(state: &OrgState, reviews: &[Review]) -> Vec<Action> {
    let mut actions = Vec::new();
    for review in reviews {
        for item in &review.items {
            let still_granted = state
                .stores
                .get(&review.store)
                .is_some_and(|store| store.grants.contains_key(&item.principal));
            if item.decision == Some(Decision::Revoke) && still_granted {
                actions.push(Action::RevokeGrant {
                    store: review.store,
                    principal: item.principal,
                    review: review.id,
                });
            }
        }
    }
    actions
}

/// Whether `user`, whose organization role is `role`, could resolve
/// `action`. Admins see every action.
#[must_use]
pub fn visible(
    state: &OrgState,
    user: Id,
    role: Option<Role>,
    action: &Action,
    now: Millis,
) -> bool {
    if matches!(role, Some(Role::Admin)) {
        return true;
    }
    let store_admin = |store: &Id| state.store_role(*store, user, now) == Some(StoreRole::Admin);
    match action {
        Action::ApproveDevice { enrollment } => {
            // The log takes no device of a recorded machine from another
            // device of the same user.
            matches!(role, Some(Role::Approver))
                || (enrollment.device.user == user && !state.workloads.contains_key(&user))
        }
        Action::JoinMember { .. } | Action::RemoveMember { .. } | Action::SyncTeam { .. } => false,
        Action::RotateEpoch { store, .. } | Action::RevokeExpired { store, .. } => {
            store_admin(store)
        }
        Action::WrapKeys { store, .. } => state.store_role(*store, user, now).is_some(),
        Action::RevokeGrant { store, .. } => store_admin(store),
        Action::CosignCheckpoint { .. } => matches!(role, Some(Role::Auditor)),
        Action::ReplaceDevice { user: owner, .. } => *owner == user,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ReviewItem;
    use crate::device::DeviceRecord;
    use crate::log::{Body, Principal, StoreRoleChange};
    use crate::rules::fixtures::{Org, TIME};

    #[test]
    fn a_store_without_an_epoch_needs_its_first_one() {
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        assert!(current_epochs(org.log.state()).is_empty());
        let policy = Policy::default();
        let wrapped = BTreeMap::new();
        assert_eq!(
            key_actions(org.log.state(), &policy, &wrapped, TIME),
            vec![Action::RotateEpoch { store, epoch: 0 }]
        );
    }

    #[test]
    fn devices_entitled_but_unwrapped_need_keys_and_strangers_rotate() {
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: crate::Hash([1; 32]),
            data_commit: crate::Hash([2; 32]),
            full: Vec::new(),
            names_only: Vec::new(),
        });
        assert_eq!(current_epochs(org.log.state()), vec![(store, 0)]);
        let policy = Policy::default();
        let empty = BTreeMap::new();
        assert_eq!(
            key_actions(org.log.state(), &policy, &empty, TIME),
            vec![Action::WrapKeys {
                store,
                epoch: 0,
                devices: vec![org.device],
            }]
        );
        let held = BTreeMap::from([(store, BTreeMap::from([(org.device, true)]))]);
        assert!(key_actions(org.log.state(), &policy, &held, TIME).is_empty());
        let stranger = BTreeMap::from([(
            store,
            BTreeMap::from([(org.device, true), (Id::random(), false)]),
        )]);
        assert_eq!(
            key_actions(org.log.state(), &policy, &stranger, TIME),
            vec![Action::RotateEpoch { store, epoch: 1 }]
        );
    }

    #[test]
    fn a_device_that_changed_its_recipient_retires_the_epoch_it_holds() {
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: crate::Hash([1; 32]),
            data_commit: crate::Hash([2; 32]),
            full: vec![org.device],
            names_only: Vec::new(),
        });
        let policy = Policy::default();
        let held = BTreeMap::from([(store, BTreeMap::from([(org.device, true)]))]);
        assert!(key_actions(org.log.state(), &policy, &held, TIME).is_empty());
        org.append(Body::DeviceKeys {
            device: org.device,
            recipient: "age1pq1qyqszqgpqyqszqgpqyqs3290gq".to_owned(),
            attestation: None,
        });
        assert_eq!(
            key_actions(org.log.state(), &policy, &held, TIME),
            vec![Action::RotateEpoch { store, epoch: 1 }]
        );
        org.append(Body::StoreEpoch {
            store,
            epoch: 1,
            names_commit: crate::Hash([3; 32]),
            data_commit: crate::Hash([4; 32]),
            full: vec![org.device],
            names_only: Vec::new(),
        });
        assert!(key_actions(org.log.state(), &policy, &held, TIME).is_empty());
    }

    #[test]
    fn a_recorded_machine_approves_no_device_of_its_own() {
        let mut org = Org::new();
        let member = org.add_member();
        let device = DeviceRecord {
            id: Id::random(),
            user: member,
            ..org.log.state().devices[&org.device].record.clone()
        };
        let approve = Action::ApproveDevice {
            enrollment: Box::new(crate::api::Enrollment {
                fingerprint: device.fingerprint(),
                device,
                requested: TIME,
                user_name: String::new(),
                user_email: String::new(),
                user_machine: true,
            }),
        };
        let sees = |org: &Org, role| visible(org.log.state(), member, Some(role), &approve, TIME);
        assert!(sees(&org, Role::Member));
        org.append(Body::MemberWorkload(crate::log::MemberWorkload {
            user: member,
            spiffe_id: None,
            devices: Vec::new(),
        }));
        assert!(!sees(&org, Role::Member));
        assert!(sees(&org, Role::Approver));
    }

    #[test]
    fn members_see_only_what_they_could_resolve() {
        let mut org = Org::new();
        let member = org.add_member();
        let state = org.log.state();
        let store = Id::random();
        let join = Action::JoinMember {
            user: Id::random(),
            name: String::new(),
            email: String::new(),
        };
        let cosign = Action::CosignCheckpoint { seq: 1 };
        let rotate = Action::RotateEpoch { store, epoch: 1 };
        let replace = Action::ReplaceDevice {
            device: Id::random(),
            user: member,
            reason: ReplaceReason::KeyProtection,
        };
        for action in [&join, &cosign, &rotate, &replace] {
            assert!(visible(state, org.founder, Some(Role::Admin), action, TIME));
        }
        assert!(!visible(state, member, Some(Role::Member), &join, TIME));
        assert!(!visible(state, member, Some(Role::Member), &cosign, TIME));
        assert!(visible(state, member, Some(Role::Auditor), &cosign, TIME));
        assert!(!visible(state, member, Some(Role::Member), &rotate, TIME));
        assert!(visible(state, member, Some(Role::Member), &replace, TIME));
    }

    #[test]
    fn people_s_devices_older_than_the_attestation_age_are_replaced() {
        let org = Org::new();
        let policy = Policy::default();
        assert!(device_replacements(org.log.state(), &policy, None, TIME + 1_000).is_empty());
        assert!(
            device_replacements(org.log.state(), &policy, Some(1_000), TIME + 1_000).is_empty()
        );
        assert_eq!(
            device_replacements(org.log.state(), &policy, Some(1_000), TIME + 1_001),
            vec![Action::ReplaceDevice {
                device: org.device,
                user: org.founder,
                reason: ReplaceReason::AttestationAge,
            }]
        );
    }

    #[test]
    fn expired_grants_are_revoked() {
        let mut org = Org::new();
        let member = org.add_member();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreGrant {
            store,
            principal: Principal::User(member),
            role: StoreRoleChange::Reader,
            expires: Some(TIME + 1),
        });
        let policy = Policy::default();
        let wrapped = BTreeMap::new();
        let revoked = Action::RevokeExpired {
            store,
            principal: Principal::User(member),
        };
        assert!(!key_actions(org.log.state(), &policy, &wrapped, TIME).contains(&revoked));
        assert!(key_actions(org.log.state(), &policy, &wrapped, TIME + 2).contains(&revoked));
    }

    #[test]
    fn only_revoke_decisions_on_grants_the_log_holds_are_pending() {
        let mut org = Org::new();
        let member = org.add_member();
        let other = org.add_member();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreGrant {
            store,
            principal: Principal::User(member),
            role: StoreRoleChange::Reader,
            expires: None,
        });
        let item = |principal, decision| ReviewItem {
            principal,
            role: StoreRole::Reader,
            decision,
            decided_by: Some(org.founder),
        };
        let review = Review {
            id: Id::random(),
            store,
            reviewers: vec![org.founder],
            due: TIME + 1,
            created: TIME,
            created_by: org.founder,
            items: vec![
                item(Principal::User(member), Some(Decision::Revoke)),
                item(Principal::User(other), Some(Decision::Revoke)),
                item(Principal::User(member), Some(Decision::Keep)),
            ],
            complete: true,
        };
        assert_eq!(
            review_revocations(org.log.state(), std::slice::from_ref(&review)),
            vec![Action::RevokeGrant {
                store,
                principal: Principal::User(member),
                review: review.id,
            }]
        );
    }
}
