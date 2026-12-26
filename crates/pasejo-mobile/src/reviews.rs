// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Access reviews: an admin or store admin opens one over a store's
//! grants, and the reviewers it names keep or revoke each of them. The
//! server decides who sees a review and who decides on which grant.

use pasejo_protocol::api::{Decision, Review, UserSummary};
use pasejo_protocol::log::{OrgState, Principal};

use crate::admin::{GrantHolder, StoreRoleKind};
use crate::device::{Device, parse_id};
use crate::error::MobileError;
use crate::invitations::UserName;

/// What a reviewer decides about a grant. A revoked grant becomes a
/// [`PendingAction::RevokeGrant`](crate::PendingAction::RevokeGrant),
/// which [`Device::run_org_actions`] of an admin carries out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ReviewDecision {
    Keep,
    Revoke,
}

impl From<Decision> for ReviewDecision {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Keep => Self::Keep,
            Decision::Revoke => Self::Revoke,
        }
    }
}

impl From<ReviewDecision> for Decision {
    fn from(decision: ReviewDecision) -> Self {
        match decision {
            ReviewDecision::Keep => Self::Keep,
            ReviewDecision::Revoke => Self::Revoke,
        }
    }
}

/// A grant under review.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReviewItemView {
    pub holder: GrantHolder,
    /// The user's name, or email address without one, or the team's name.
    /// Empty for a holder nobody names any more.
    pub holder_name: String,
    pub role: StoreRoleKind,
    pub decision: Option<ReviewDecision>,
    pub decided_by: Option<UserName>,
}

/// An access review. Times are in milliseconds since the epoch.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReviewView {
    pub review: String,
    /// The store's identifier; its label comes from [`Device::stores`].
    pub store: String,
    pub reviewers: Vec<UserName>,
    pub due: u64,
    pub created: u64,
    pub created_by: UserName,
    pub items: Vec<ReviewItemView>,
    /// Whether every grant has a decision.
    pub complete: bool,
}

fn holder_name(principal: Principal, state: &OrgState, users: &[UserSummary]) -> String {
    match principal {
        Principal::User(user) => {
            let named = UserName::of(user, users);
            if named.name.is_empty() {
                named.email
            } else {
                named.name
            }
        }
        Principal::Team(team) => state
            .teams
            .get(&team)
            .map_or_else(String::new, |team| team.name.clone()),
    }
}

/// `review` joined with the team names of the verified log and the
/// server's user list.
fn view(review: &Review, state: &OrgState, users: &[UserSummary]) -> ReviewView {
    ReviewView {
        review: review.id.to_string(),
        store: review.store.to_string(),
        reviewers: review
            .reviewers
            .iter()
            .map(|user| UserName::of(*user, users))
            .collect(),
        due: review.due,
        created: review.created,
        created_by: UserName::of(review.created_by, users),
        items: review
            .items
            .iter()
            .map(|item| ReviewItemView {
                holder: item.principal.into(),
                holder_name: holder_name(item.principal, state, users),
                role: item.role.into(),
                decision: item.decision.map(ReviewDecision::from),
                decided_by: item.decided_by.map(|user| UserName::of(user, users)),
            })
            .collect(),
        complete: review.complete,
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// Opens a review of every grant `store` holds now. `reviewers` are
    /// user identifiers of members, and `due` is in milliseconds since the
    /// epoch.
    ///
    /// # Errors
    ///
    /// `Refused` for anyone but an admin or an admin of the store, for
    /// reviewers who are not members and for a due date in the past, and
    /// like [`Device::admin_view`].
    pub fn open_review(
        &self,
        store: String,
        reviewers: Vec<String>,
        due: u64,
    ) -> Result<ReviewView, MobileError> {
        let store = parse_id(&store)?;
        let reviewers = reviewers
            .iter()
            .map(|reviewer| parse_id(reviewer))
            .collect::<Result<Vec<_>, _>>()?;
        self.administer(|client, log, _, _| {
            let state = log.state();
            let review = client.open_review(state.org, store, reviewers, due)?;
            // The review stands without the names, so a list the server
            // does not hand out leaves them empty.
            let users = client.users(state.org).unwrap_or_default();
            Ok(view(&review, state, &users))
        })
    }

    /// The reviews this device's user sees: admins and auditors all of
    /// them, reviewers and store admins their own.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn reviews(&self) -> Result<Vec<ReviewView>, MobileError> {
        self.administer(|client, log, _, _| {
            let state = log.state();
            let reviews = client.reviews(state.org)?;
            let users = client.users(state.org).unwrap_or_default();
            Ok(reviews
                .iter()
                .map(|review| view(review, state, &users))
                .collect())
        })
    }

    /// Records this device's user's decision on the grant `holder` has in
    /// `review`, and returns the review with it.
    ///
    /// # Errors
    ///
    /// `Refused` for anyone but a reviewer and for decisions on one's own
    /// access, `NotFound` for an unknown review or grant, and like
    /// [`Device::admin_view`].
    pub fn decide_review(
        &self,
        review: String,
        holder: GrantHolder,
        decision: ReviewDecision,
    ) -> Result<ReviewView, MobileError> {
        let review = parse_id(&review)?;
        let principal = holder.principal()?;
        self.administer(|client, log, _, _| {
            let state = log.state();
            let decided = client.decide(state.org, review, principal, decision.into())?;
            let users = client.users(state.org).unwrap_or_default();
            Ok(view(&decided, state, &users))
        })
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::Id;
    use pasejo_protocol::api::ReviewItem;
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::device::{DeviceKind, DeviceRecord};
    use pasejo_protocol::envelope::Signer;
    use pasejo_protocol::log::{
        Body, OrgLog, Settings, StoreRole, genesis, next_entry, seal_entry,
    };

    use super::*;

    const TIME: u64 = 1_800_000_000_000;

    fn log_with_team(team: Id) -> OrgLog {
        let key = CompositeKey::generate();
        let device = DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Age,
            recipient: age::pq::Identity::generate().to_public().to_string(),
            signing_key: key.public_key(),
            label: "phone".into(),
            protection: None,
            attestation: None,
        };
        let author = device.id;
        let envelope = genesis(
            Id::random(),
            "Acme",
            device,
            Settings::default(),
            TIME,
            &key,
        )
        .unwrap();
        let mut log = OrgLog::genesis(envelope).unwrap();
        let body = Body::TeamCreate {
            team,
            name: "ops".into(),
        };
        let entry = next_entry(&log, author, TIME, body);
        log.append(seal_entry(&entry, &key).unwrap()).unwrap();
        log
    }

    #[test]
    fn the_view_names_holders_reviewers_and_deciders() {
        let team = Id::random();
        let log = log_with_team(team);
        let user = |name: &str, email: &str| UserSummary {
            id: Id::random(),
            name: name.into(),
            email: email.into(),
            machine: false,
            active: true,
        };
        let bob = user("Bob", "bob@example.com");
        let nameless = user("", "carol@example.com");
        let item = |principal, decision, decided_by| ReviewItem {
            principal,
            role: StoreRole::Reader,
            decision,
            decided_by,
        };
        let stranger = Id::random();
        let review = Review {
            id: Id::random(),
            store: Id::random(),
            reviewers: vec![bob.id, stranger],
            due: TIME + 1,
            created: TIME,
            created_by: stranger,
            items: vec![
                item(Principal::User(bob.id), None, None),
                item(
                    Principal::User(nameless.id),
                    Some(Decision::Revoke),
                    Some(bob.id),
                ),
                item(Principal::Team(team), Some(Decision::Keep), Some(stranger)),
                item(Principal::User(stranger), None, None),
                item(Principal::Team(Id::random()), None, None),
            ],
            complete: false,
        };
        let view = view(&review, log.state(), &[bob, nameless]);
        let names: Vec<&str> = view
            .items
            .iter()
            .map(|item| item.holder_name.as_str())
            .collect();
        assert_eq!(names, ["Bob", "carol@example.com", "ops", "", ""]);
        assert_eq!(view.reviewers[0].email, "bob@example.com");
        assert_eq!(view.reviewers[1].user, stranger.to_string());
        assert_eq!(view.reviewers[1].name, "");
        assert_eq!(view.created_by.user, stranger.to_string());
        assert_eq!(view.items[1].decision, Some(ReviewDecision::Revoke));
        assert_eq!(
            view.items[1].decided_by.as_ref().map(|user| &*user.name),
            Some("Bob")
        );
        assert_eq!(view.items[2].decision, Some(ReviewDecision::Keep));
    }
}
