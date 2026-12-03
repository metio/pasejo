// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pending actions: the difference between the state the server wants and
//! the state the membership log describes.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{Action, Decision, Enrollment, ReplaceReason, Review};
use pasejo_protocol::log::{OrgState, Role, StoreRole};
use pasejo_protocol::policy::{Policy, Protection};
use pasejo_protocol::{Id, Millis};

use crate::storage::{ScimGroup, ScimUser};

/// A user to add to the organization, as their account names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Joiner {
    pub user: Id,
    pub name: String,
    pub email: String,
}

/// Who should join and who should leave, before the accounts of the
/// joining users are checked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MembershipChanges {
    /// Users who asked to join or whom SCIM provisioned, and who are not
    /// members; they join once their account is active.
    pub joining: Vec<Id>,
    /// Members whom SCIM deactivated or deleted.
    pub leaving: Vec<Id>,
}

/// The membership changes join requests and SCIM users ask for.
#[must_use]
pub fn membership_changes(
    state: &OrgState,
    join_requests: impl IntoIterator<Item = Id>,
    scim_users: &[ScimUser],
) -> MembershipChanges {
    let mut joining: BTreeSet<Id> = join_requests.into_iter().collect();
    let mut leaving = BTreeSet::new();
    for scim in scim_users {
        if scim.active && !scim.deleted {
            joining.insert(scim.user);
        } else if state.members.contains_key(&scim.user) {
            leaving.insert(scim.user);
        }
    }
    MembershipChanges {
        joining: joining
            .into_iter()
            .filter(|user| !state.members.contains_key(user) && !leaving.contains(user))
            .collect(),
        leaving: leaving.into_iter().collect(),
    }
}

/// The current epoch of every store that is not deleted and has one: the
/// epochs whose wrappings [`pending`] compares against the entitled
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

/// Everything the pending actions are computed from.
pub struct PendingInputs<'a> {
    pub state: &'a OrgState,
    /// The effective policy of the organization.
    pub policy: &'a Policy,
    /// How long a person's device stays valid after it was added, when the
    /// policy limits it.
    pub attestation_max_age: Option<Millis>,
    pub now: Millis,
    /// Pending enrollments, oldest first.
    pub enrollments: Vec<Enrollment>,
    /// The joining users whose accounts are active.
    pub joiners: Vec<Joiner>,
    pub leaving: &'a [Id],
    /// Every SCIM group, deleted ones included.
    pub groups: &'a [ScimGroup],
    /// Per store, the devices holding a wrapping of its current epoch and
    /// whether that wrapping carries the data key.
    pub wrapped: &'a BTreeMap<Id, BTreeMap<Id, bool>>,
    pub reviews: &'a [Review],
    /// The checkpoints of the organization's chain without co-signature.
    pub uncosigned: &'a [u64],
}

/// Every pending action, in the order clients resolve them.
#[must_use]
pub fn pending(inputs: PendingInputs<'_>) -> Vec<Action> {
    let PendingInputs {
        state,
        policy,
        attestation_max_age,
        now,
        enrollments,
        joiners,
        leaving,
        groups,
        wrapped,
        reviews,
        uncosigned,
    } = inputs;
    let mut actions: Vec<Action> = enrollments
        .into_iter()
        .map(|enrollment| Action::ApproveDevice {
            enrollment: Box::new(enrollment),
        })
        .collect();
    actions.extend(joiners.into_iter().map(|joiner| Action::JoinMember {
        user: joiner.user,
        name: joiner.name,
        email: joiner.email,
    }));
    actions.extend(
        leaving
            .iter()
            .map(|user| Action::RemoveMember { user: *user }),
    );
    actions.extend(team_syncs(state, groups));
    actions.extend(device_replacements(state, policy, attestation_max_age, now));
    actions.extend(key_actions(state, policy, wrapped, now));
    actions.extend(review_revocations(state, reviews));
    actions.extend(
        uncosigned
            .iter()
            .map(|seq| Action::CosignCheckpoint { seq: *seq }),
    );
    actions
}

fn team_syncs(state: &OrgState, groups: &[ScimGroup]) -> Vec<Action> {
    let mut actions = Vec::new();
    for group in groups {
        let wanted: BTreeSet<Id> = if group.deleted {
            BTreeSet::new()
        } else {
            group
                .members
                .iter()
                .filter(|user| state.members.contains_key(user))
                .copied()
                .collect()
        };
        let existing = state.teams.get(&group.id);
        let current: BTreeSet<Id> =
            existing.map_or_else(BTreeSet::new, |team| team.members.clone());
        let add: Vec<Id> = wanted.difference(&current).copied().collect();
        let remove: Vec<Id> = current.difference(&wanted).copied().collect();
        let needs_team = existing.is_none() && !group.deleted;
        if needs_team || !add.is_empty() || !remove.is_empty() {
            actions.push(Action::SyncTeam {
                team: group.id,
                name: group.display_name.clone(),
                exists: existing.is_some(),
                add,
                remove,
            });
        }
    }
    actions
}

fn device_replacements(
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

fn key_actions(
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

fn review_revocations(state: &OrgState, reviews: &[Review]) -> Vec<Action> {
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
            matches!(role, Some(Role::Approver)) || enrollment.device.user == user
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
    use pasejo_protocol::api::ReviewItem;
    use pasejo_protocol::log::{Body, Principal, StoreRoleChange};
    use serde_json::json;

    use super::*;
    use crate::fixtures::{Org, TIME};

    fn scim_user(user: Id, active: bool, deleted: bool) -> ScimUser {
        ScimUser {
            user,
            user_name: user.to_string(),
            active,
            deleted,
            resource: json!({}),
            created: TIME,
            modified: TIME,
        }
    }

    fn inputs<'a>(
        state: &'a OrgState,
        policy: &'a Policy,
        wrapped: &'a BTreeMap<Id, BTreeMap<Id, bool>>,
    ) -> PendingInputs<'a> {
        PendingInputs {
            state,
            policy,
            attestation_max_age: None,
            now: TIME,
            enrollments: Vec::new(),
            joiners: Vec::new(),
            leaving: &[],
            groups: &[],
            wrapped,
            reviews: &[],
            uncosigned: &[],
        }
    }

    #[test]
    fn requests_and_scim_users_join_and_deactivated_members_leave() {
        let mut org = Org::new();
        let member = org.add_member();
        let deactivated = org.add_member();
        let requested = Id::random();
        let provisioned = Id::random();
        let changes = membership_changes(
            org.log.state(),
            [requested, member],
            &[
                scim_user(provisioned, true, false),
                scim_user(deactivated, false, false),
                scim_user(Id::random(), true, true),
            ],
        );
        let mut joining = vec![requested, provisioned];
        joining.sort();
        assert_eq!(changes.joining, joining);
        assert_eq!(changes.leaving, vec![deactivated]);
    }

    #[test]
    fn a_store_without_an_epoch_needs_its_first_one() {
        let mut org = Org::new();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        assert!(current_epochs(org.log.state()).is_empty());
        let policy = Policy::default();
        let wrapped = BTreeMap::new();
        assert_eq!(
            pending(inputs(org.log.state(), &policy, &wrapped)),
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
            names_commit: pasejo_protocol::Hash([1; 32]),
            data_commit: pasejo_protocol::Hash([2; 32]),
            full: Vec::new(),
            names_only: Vec::new(),
        });
        assert_eq!(current_epochs(org.log.state()), vec![(store, 0)]);
        let policy = Policy::default();
        let empty = BTreeMap::new();
        assert_eq!(
            pending(inputs(org.log.state(), &policy, &empty)),
            vec![Action::WrapKeys {
                store,
                epoch: 0,
                devices: vec![org.device],
            }]
        );
        let held = BTreeMap::from([(store, BTreeMap::from([(org.device, true)]))]);
        assert!(pending(inputs(org.log.state(), &policy, &held)).is_empty());
        let stranger = BTreeMap::from([(
            store,
            BTreeMap::from([(org.device, true), (Id::random(), false)]),
        )]);
        assert_eq!(
            pending(inputs(org.log.state(), &policy, &stranger)),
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
            names_commit: pasejo_protocol::Hash([1; 32]),
            data_commit: pasejo_protocol::Hash([2; 32]),
            full: vec![org.device],
            names_only: Vec::new(),
        });
        let policy = Policy::default();
        let held = BTreeMap::from([(store, BTreeMap::from([(org.device, true)]))]);
        assert!(pending(inputs(org.log.state(), &policy, &held)).is_empty());
        org.append(Body::DeviceKeys {
            device: org.device,
            recipient: "age1pq1qyqszqgpqyqszqgpqyqs3290gq".to_owned(),
            attestation: None,
        });
        assert_eq!(
            pending(inputs(org.log.state(), &policy, &held)),
            vec![Action::RotateEpoch { store, epoch: 1 }]
        );
        org.append(Body::StoreEpoch {
            store,
            epoch: 1,
            names_commit: pasejo_protocol::Hash([3; 32]),
            data_commit: pasejo_protocol::Hash([4; 32]),
            full: vec![org.device],
            names_only: Vec::new(),
        });
        assert!(pending(inputs(org.log.state(), &policy, &held)).is_empty());
    }

    #[test]
    fn groups_sync_to_teams_of_members() {
        let mut org = Org::new();
        let member = org.add_member();
        let group = ScimGroup {
            id: Id::random(),
            display_name: "Ops".into(),
            external_id: None,
            members: vec![member, Id::random()],
            deleted: false,
            created: TIME,
            modified: TIME,
        };
        let deleted = ScimGroup {
            id: Id::random(),
            deleted: true,
            ..group.clone()
        };
        let policy = Policy::default();
        let wrapped = BTreeMap::new();
        let groups = [group.clone(), deleted];
        let actions = pending(PendingInputs {
            groups: &groups,
            ..inputs(org.log.state(), &policy, &wrapped)
        });
        assert_eq!(
            actions,
            vec![Action::SyncTeam {
                team: group.id,
                name: "Ops".into(),
                exists: false,
                add: vec![member],
                remove: Vec::new(),
            }]
        );
    }

    #[test]
    fn revoke_decisions_on_held_grants_and_uncosigned_checkpoints_are_pending() {
        let mut org = Org::new();
        let member = org.add_member();
        let store = Id::random();
        org.append(Body::StoreCreate { store });
        org.append(Body::StoreGrant {
            store,
            principal: Principal::User(member),
            role: StoreRoleChange::Reader,
            expires: None,
        });
        let review = Review {
            id: Id::random(),
            store,
            reviewers: vec![org.founder],
            due: TIME + 1,
            created: TIME,
            created_by: org.founder,
            items: vec![ReviewItem {
                principal: Principal::User(member),
                role: StoreRole::Reader,
                decision: Some(Decision::Revoke),
                decided_by: Some(org.founder),
            }],
            complete: true,
        };
        let policy = Policy::default();
        let wrapped = BTreeMap::new();
        let reviews = [review.clone()];
        let actions = pending(PendingInputs {
            reviews: &reviews,
            uncosigned: &[3],
            ..inputs(org.log.state(), &policy, &wrapped)
        });
        assert_eq!(
            actions[1..],
            [
                Action::RevokeGrant {
                    store,
                    principal: Principal::User(member),
                    review: review.id,
                },
                Action::CosignCheckpoint { seq: 3 },
            ]
        );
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
}
