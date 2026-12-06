// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Pending actions: the difference between the state the server wants and
//! the state the membership log describes.
//!
//! The actions the log alone decides come from
//! [`pasejo_protocol::rules::actions`]; this module adds those of
//! enrollments, join requests, SCIM and the audit chain.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_protocol::api::{Action, Enrollment, Review};
use pasejo_protocol::log::OrgState;
use pasejo_protocol::policy::Policy;
pub use pasejo_protocol::rules::actions::{
    current_epochs, device_replacements, key_actions, review_revocations, visible,
};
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

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::{Decision, ReviewItem};
    use pasejo_protocol::log::{Body, Principal, StoreRole, StoreRoleChange};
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
}
