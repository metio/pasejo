// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The rules of access reviews: who opens them, who sees them and who
//! decides on which grant.

use pasejo_protocol::api::{ErrorCode, Review, ReviewDecision, ReviewItem, ReviewRequest};
use pasejo_protocol::log::{OrgState, Principal, StoreRole};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};

/// Whether every grant of a review has a decision.
#[must_use]
pub fn is_complete(items: &[ReviewItem]) -> bool {
    items.iter().all(|item| item.decision.is_some())
}

/// Opens a review of every grant the store holds now, for `user`, who is
/// an organization admin when `admin` is set.
///
/// # Errors
///
/// Fails with `unknown_store` for a missing store, `forbidden` for users
/// who are neither admins nor store admins, and `bad_request` for
/// reviewers who are not members or a due date in the past.
pub fn open(
    state: &OrgState,
    user: Id,
    admin: bool,
    request: ReviewRequest,
    now: Millis,
) -> ApiResult<Review> {
    let store = state
        .stores
        .get(&request.store)
        .filter(|store| !store.deleted)
        .ok_or_else(|| ApiError::new(ErrorCode::UnknownStore, "unknown store"))?;
    let store_admin = state.store_role(request.store, user, now) == Some(StoreRole::Admin);
    if !(store_admin || admin) {
        return Err(ApiError::forbidden(
            "only admins and store admins open reviews",
        ));
    }
    if request.reviewers.is_empty()
        || request
            .reviewers
            .iter()
            .any(|reviewer| !state.members.contains_key(reviewer))
    {
        return Err(ApiError::bad_request("reviewers must be members"));
    }
    if request.due <= now {
        return Err(ApiError::bad_request("the due date lies in the past"));
    }
    let items: Vec<ReviewItem> = store
        .grants
        .iter()
        .map(|(principal, grant)| ReviewItem {
            principal: *principal,
            role: grant.role,
            decision: None,
            decided_by: None,
        })
        .collect();
    Ok(Review {
        id: Id::random(),
        store: request.store,
        reviewers: request.reviewers,
        due: request.due,
        created: now,
        created_by: user,
        complete: items.is_empty(),
        items,
    })
}

/// Whether `user` sees a review: overseers (admins and auditors) see every
/// review, reviewers and store admins their own.
#[must_use]
pub fn visible(state: &OrgState, review: &Review, user: Id, overseer: bool, now: Millis) -> bool {
    overseer
        || review.reviewers.contains(&user)
        || state.store_role(review.store, user, now) == Some(StoreRole::Admin)
}

/// Records `user`'s decision on one grant of `review`.
///
/// # Errors
///
/// Fails with `forbidden` for users who are not reviewers or who benefit
/// from the grant, and with `not_found` for a grant the review lacks.
pub fn decide(
    state: &OrgState,
    review: &mut Review,
    user: Id,
    request: &ReviewDecision,
) -> ApiResult<()> {
    if !review.reviewers.contains(&user) {
        return Err(ApiError::forbidden("you are not a reviewer"));
    }
    let item = review
        .items
        .iter_mut()
        .find(|item| item.principal == request.principal)
        .ok_or_else(|| ApiError::not_found("the review has no such grant"))?;
    let benefits = match item.principal {
        Principal::User(holder) => holder == user,
        Principal::Team(team) => state
            .teams
            .get(&team)
            .is_some_and(|team| team.members.contains(&user)),
    };
    if benefits {
        return Err(ApiError::forbidden(
            "reviewers do not decide on their own access",
        ));
    }
    item.decision = Some(request.decision);
    item.decided_by = Some(user);
    review.complete = is_complete(&review.items);
    Ok(())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::Decision;
    use pasejo_protocol::log::{Body, StoreRoleChange};

    use super::*;
    use crate::fixtures::{Org, TIME};

    /// An organization with a store that its founder administers and a
    /// member reads.
    fn org() -> (Org, Id, Id) {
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
        (org, member, store)
    }

    fn request(store: Id, reviewers: Vec<Id>) -> ReviewRequest {
        ReviewRequest {
            store,
            reviewers,
            due: TIME + 1,
        }
    }

    #[test]
    fn admins_open_reviews_of_every_grant() {
        let (org, member, store) = org();
        let review = open(
            org.log.state(),
            org.founder,
            true,
            request(store, vec![org.founder]),
            TIME,
        )
        .unwrap();
        let principals: Vec<Principal> = review.items.iter().map(|item| item.principal).collect();
        assert_eq!(principals.len(), 2);
        assert!(principals.contains(&Principal::User(member)));
        assert!(principals.contains(&Principal::User(org.founder)));
        assert!(!review.complete);
        assert!(visible(org.log.state(), &review, org.founder, false, TIME));
        assert!(!visible(org.log.state(), &review, member, false, TIME));
        assert!(visible(org.log.state(), &review, member, true, TIME));
    }

    #[test]
    fn reviews_need_rights_members_a_store_and_a_future_due_date() {
        let (org, member, store) = org();
        let state = org.log.state();
        let code = |result: ApiResult<Review>| result.unwrap_err().code;
        let founder = org.founder;
        assert_eq!(
            code(open(
                state,
                member,
                false,
                request(store, vec![founder]),
                TIME
            )),
            ErrorCode::Forbidden
        );
        assert_eq!(
            code(open(
                state,
                founder,
                true,
                request(Id::random(), vec![founder]),
                TIME
            )),
            ErrorCode::UnknownStore
        );
        assert_eq!(
            code(open(state, founder, true, request(store, Vec::new()), TIME)),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(open(
                state,
                founder,
                true,
                request(store, vec![Id::random()]),
                TIME
            )),
            ErrorCode::BadRequest
        );
        assert_eq!(
            code(open(
                state,
                founder,
                true,
                request(store, vec![founder]),
                TIME + 1
            )),
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn reviewers_decide_on_grants_except_their_own() {
        let (org, member, store) = org();
        let state = org.log.state();
        let mut review = open(
            state,
            org.founder,
            true,
            request(store, vec![org.founder, member]),
            TIME,
        )
        .unwrap();
        let decision = ReviewDecision {
            principal: Principal::User(member),
            decision: Decision::Revoke,
        };
        let own = decide(state, &mut review, member, &decision).unwrap_err();
        assert_eq!(own.code, ErrorCode::Forbidden);
        let stranger = decide(state, &mut review, Id::random(), &decision).unwrap_err();
        assert_eq!(stranger.code, ErrorCode::Forbidden);
        let missing = ReviewDecision {
            principal: Principal::User(Id::random()),
            decision: Decision::Keep,
        };
        let missing = decide(state, &mut review, org.founder, &missing).unwrap_err();
        assert_eq!(missing.code, ErrorCode::NotFound);
        decide(state, &mut review, org.founder, &decision).unwrap();
        assert!(!review.complete);
        let founders = ReviewDecision {
            principal: Principal::User(org.founder),
            decision: Decision::Keep,
        };
        decide(state, &mut review, member, &founders).unwrap();
        assert!(review.complete);
        assert!(review.items.iter().all(|item| item.decided_by.is_some()));
    }
}
