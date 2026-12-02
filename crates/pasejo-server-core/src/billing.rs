// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Subscriptions bought from a payment provider, reconciled into plan
//! records.
//!
//! A provider tells the server about a subscription through signed
//! notifications. Each [`Provider`] checks a notification's signature and
//! turns it into a provider-neutral [`SubscriptionEvent`], which
//! [`reconcile`] folds into the stored [`Subscription`] and, once the
//! subscription belongs to an organization, into that organization's
//! [`PlanRecord`].
//!
//! Providers deliver notifications at least once and in no particular
//! order, and every subscription notification carries the whole
//! subscription as it stood when the event occurred. An event therefore
//! replaces the stored state exactly when its [`EventStamp`] (the time it
//! occurred, then its identifier) is newer than the stored one: a repeat or
//! an older event changes nothing, so applying any set of events in any
//! order leaves the state of the newest one.
//!
//! The server attaches a subscription to an organization itself
//! ([`Subscription::attach`]). Data a buyer can influence, such as a
//! checkout's custom data, may name the account that bought the
//! subscription but never the organization it pays for, because a buyer
//! naming somebody else's organization could later lapse it by cancelling.

pub mod paddle;

use axum::http::HeaderMap;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use crate::error::ApiResult;
use crate::plans::{self, PlanRecord};

/// When a provider's event occurred and which event it was; orders the
/// events of one subscription.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EventStamp {
    /// When the event occurred, in microseconds since the Unix epoch. The
    /// providers' timestamps are finer than milliseconds, and events of one
    /// checkout arrive milliseconds apart.
    pub occurred_at: u64,
    /// The provider's identifier of the event, which breaks ties.
    pub event: String,
}

impl EventStamp {
    /// The time the event occurred, in milliseconds.
    #[must_use]
    pub const fn millis(&self) -> Millis {
        self.occurred_at / 1_000
    }
}

/// A subscription's status as the provider reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Active,
    Trialing,
    PastDue,
    Paused,
    Canceled,
}

impl SubscriptionStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Trialing => "trialing",
            Self::PastDue => "past_due",
            Self::Paused => "paused",
            Self::Canceled => "canceled",
        }
    }

    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "trialing" => Some(Self::Trialing),
            "past_due" => Some(Self::PastDue),
            "paused" => Some(Self::Paused),
            "canceled" => Some(Self::Canceled),
            _ => None,
        }
    }

    /// The plan status this subscription status gives an organization.
    ///
    /// A paused subscription is not billed, and a provider pauses or
    /// cancels a subscription whose payment retries ran out, so both lapse
    /// the organization. The hosted service offers no trial; a trialing
    /// subscription, which only an operator's own price setup can create,
    /// counts as paid.
    #[must_use]
    pub const fn plan_status(self) -> plans::Status {
        match self {
            Self::Active | Self::Trialing => plans::Status::Active,
            Self::PastDue => plans::Status::PastDue,
            Self::Paused | Self::Canceled => plans::Status::Lapsed,
        }
    }
}

/// One subscription as one provider event describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionEvent {
    pub stamp: EventStamp,
    /// The provider's identifier of the subscription.
    pub subscription: String,
    /// The provider's identifier of the customer who pays.
    pub customer: String,
    /// The account that bought the subscription, when the checkout named
    /// one.
    pub account: Option<Id>,
    pub status: SubscriptionStatus,
    /// The plan in the server's catalog the subscription's price stands
    /// for. A price the configuration does not map keeps its provider
    /// identifier here, which the catalog does not name, so the plan fails
    /// closed.
    pub plan: String,
    /// The seats bought, when the provider reports a quantity.
    pub seats: Option<u64>,
}

/// A subscription as the server stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Subscription {
    /// The provider's name, such as `paddle`.
    pub provider: String,
    /// The provider's identifier of the subscription.
    pub id: String,
    pub customer: String,
    pub account: Option<Id>,
    /// The organization the subscription pays for, once the server attached
    /// it to one.
    pub org: Option<Id>,
    pub status: SubscriptionStatus,
    pub plan: String,
    pub seats: Option<u64>,
    /// The newest event folded into this state.
    pub stamp: EventStamp,
}

impl Subscription {
    /// Whether this subscription entitles its account to found an
    /// organization: it is paid and pays for no organization yet.
    #[must_use]
    pub const fn may_found(&self) -> bool {
        self.org.is_none()
            && matches!(
                self.status,
                SubscriptionStatus::Active | SubscriptionStatus::Trialing
            )
    }

    /// The plan record this subscription gives its organization, starting
    /// from the organization's `current` record.
    ///
    /// The record's times are the event's, so the lapse clock starts when
    /// the provider cancelled or paused the subscription rather than when
    /// the notification arrived.
    #[must_use]
    pub fn plan_record(&self, current: Option<&PlanRecord>) -> PlanRecord {
        let at = self.stamp.millis();
        let base = current
            .cloned()
            .unwrap_or_else(|| PlanRecord::active(&self.plan, at));
        let mut record = base.with_status(self.status.plan_status(), at);
        self.plan.clone_into(&mut record.plan);
        record.seats = self.seats;
        record
    }

    /// This subscription paying for `org`, with the plan record that gives
    /// `org`, whose current record is `current`.
    ///
    /// # Errors
    ///
    /// Fails with `conflict` when the subscription already pays for another
    /// organization.
    pub fn attach(&self, org: Id, current: Option<&PlanRecord>) -> ApiResult<(Self, PlanRecord)> {
        if self.org.is_some_and(|attached| attached != org) {
            return Err(crate::error::ApiError::new(
                pasejo_protocol::api::ErrorCode::Conflict,
                "the subscription pays for another organization",
            ));
        }
        let attached = Self {
            org: Some(org),
            ..self.clone()
        };
        let record = attached.plan_record(current);
        Ok((attached, record))
    }
}

/// What an event does to the stored state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconciled {
    /// The event is not newer than the stored state: a repeat, or an event
    /// that a newer one overtook.
    Stale,
    /// The subscription's new state, and the plan record of the
    /// organization it pays for, if any.
    Updated {
        subscription: Subscription,
        plan: Option<PlanRecord>,
    },
}

/// Folds `event` from `provider` into the `stored` subscription, whose
/// organization's plan record is `current_plan`.
///
/// The account that first bought the subscription stays its account, and
/// the organization the server attached stays its organization; neither
/// comes from a later event.
#[must_use]
pub fn reconcile(
    provider: &str,
    stored: Option<&Subscription>,
    current_plan: Option<&PlanRecord>,
    event: SubscriptionEvent,
) -> Reconciled {
    if stored.is_some_and(|stored| stored.stamp >= event.stamp) {
        return Reconciled::Stale;
    }
    let subscription = Subscription {
        provider: provider.to_owned(),
        id: event.subscription,
        customer: event.customer,
        account: stored.and_then(|stored| stored.account).or(event.account),
        org: stored.and_then(|stored| stored.org),
        status: event.status,
        plan: event.plan,
        seats: event.seats,
        stamp: event.stamp,
    };
    let plan = subscription
        .org
        .map(|_| subscription.plan_record(current_plan));
    Reconciled::Updated { subscription, plan }
}

/// What a verified notification asks of the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Notification {
    /// A subscription's state at the time of the event.
    Subscription(SubscriptionEvent),
    /// An event the plan records do not depend on, acknowledged and
    /// otherwise ignored.
    Ignored { event: String, kind: String },
}

/// A payment provider's side of the notifications: checking that one came
/// from the provider and reading it.
pub trait Provider {
    /// The provider's name in paths and stored records.
    fn name(&self) -> &'static str;

    /// Checks the signature `headers` carry over the raw `body` at `now`,
    /// then reads the notification.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` for a missing, malformed, stale or wrong
    /// signature, and with `bad_request` for a signed body the provider's
    /// format does not describe.
    fn read(&self, headers: &HeaderMap, body: &[u8], now: Millis) -> ApiResult<Notification>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plans::{Phase, READ_ONLY_FOR, Status};

    const T0: u64 = 1_712_917_129_621_022;

    fn event(micros: u64, id: &str, status: SubscriptionStatus) -> SubscriptionEvent {
        SubscriptionEvent {
            stamp: EventStamp {
                occurred_at: micros,
                event: id.to_owned(),
            },
            subscription: "sub_1".to_owned(),
            customer: "ctm_1".to_owned(),
            account: None,
            status,
            plan: "team".to_owned(),
            seats: Some(10),
        }
    }

    fn apply(
        stored: Option<Subscription>,
        plan: Option<PlanRecord>,
        event: SubscriptionEvent,
    ) -> (Option<Subscription>, Option<PlanRecord>) {
        match reconcile("paddle", stored.as_ref(), plan.as_ref(), event) {
            Reconciled::Stale => (stored, plan),
            Reconciled::Updated {
                subscription,
                plan: new,
            } => (Some(subscription), new.or(plan)),
        }
    }

    fn attached(org: Id) -> Subscription {
        let (subscription, _) = apply(None, None, event(T0, "evt_0", SubscriptionStatus::Active));
        subscription.unwrap().attach(org, None).unwrap().0
    }

    #[test]
    fn statuses_map_to_plan_statuses() {
        for (status, plan) in [
            (SubscriptionStatus::Active, Status::Active),
            (SubscriptionStatus::Trialing, Status::Active),
            (SubscriptionStatus::PastDue, Status::PastDue),
            (SubscriptionStatus::Paused, Status::Lapsed),
            (SubscriptionStatus::Canceled, Status::Lapsed),
        ] {
            assert_eq!(status.plan_status(), plan);
            assert_eq!(SubscriptionStatus::parse(status.as_str()), Some(status));
        }
        assert_eq!(SubscriptionStatus::parse("expired"), None);
    }

    #[test]
    fn a_repeated_event_changes_nothing() {
        let first = event(T0, "evt_a", SubscriptionStatus::Active);
        let (stored, _) = apply(None, None, first.clone());
        assert_eq!(
            reconcile("paddle", stored.as_ref(), None, first),
            Reconciled::Stale
        );
    }

    #[test]
    fn an_older_event_does_not_overwrite_a_newer_one() {
        let (stored, _) = apply(
            None,
            None,
            event(T0 + 2, "evt_b", SubscriptionStatus::Canceled),
        );
        assert_eq!(
            reconcile(
                "paddle",
                stored.as_ref(),
                None,
                event(T0 + 1, "evt_a", SubscriptionStatus::Active)
            ),
            Reconciled::Stale
        );
    }

    #[test]
    fn events_at_the_same_time_are_ordered_by_identifier() {
        let (stored, _) = apply(None, None, event(T0, "evt_b", SubscriptionStatus::PastDue));
        assert_eq!(
            reconcile(
                "paddle",
                stored.as_ref(),
                None,
                event(T0, "evt_a", SubscriptionStatus::Active)
            ),
            Reconciled::Stale
        );
        let (stored, _) = apply(stored, None, event(T0, "evt_c", SubscriptionStatus::Active));
        assert_eq!(stored.unwrap().status, SubscriptionStatus::Active);
    }

    /// Every order of the same events, each delivered twice, ends in the
    /// state of the newest event, even when older events are missing.
    #[test]
    fn any_order_and_repetition_of_events_ends_in_the_newest_state() {
        let org = Id::random();
        let events = [
            event(T0 + 10, "evt_1", SubscriptionStatus::Active),
            event(T0 + 20, "evt_2", SubscriptionStatus::PastDue),
            event(T0 + 30, "evt_3", SubscriptionStatus::Active),
            event(T0 + 40, "evt_4", SubscriptionStatus::Canceled),
        ];
        let orders: [[usize; 4]; 6] = [
            [0, 1, 2, 3],
            [3, 2, 1, 0],
            [1, 3, 0, 2],
            [2, 0, 3, 1],
            [3, 0, 1, 2],
            [0, 3, 3, 1],
        ];
        let mut outcomes = Vec::new();
        for order in orders {
            let mut stored = Some(attached(org));
            let mut plan = stored
                .as_ref()
                .map(|subscription| subscription.plan_record(None));
            for index in order.iter().chain(order.iter()) {
                (stored, plan) = apply(stored, plan, events[*index].clone());
            }
            let stored = stored.unwrap();
            let plan = plan.unwrap();
            assert_eq!(stored.status, SubscriptionStatus::Canceled);
            assert_eq!(stored.stamp.event, "evt_4");
            assert_eq!(plan.status, Status::Lapsed);
            assert_eq!(plan.lapsed_at, Some((T0 + 40) / 1_000));
            outcomes.push((stored, plan));
        }
        assert!(outcomes.windows(2).all(|pair| pair[0] == pair[1]));
    }

    #[test]
    fn an_unattached_subscription_changes_no_plan_record() {
        match reconcile(
            "paddle",
            None,
            None,
            event(T0, "evt_a", SubscriptionStatus::Active),
        ) {
            Reconciled::Updated { subscription, plan } => {
                assert_eq!(plan, None);
                assert!(subscription.may_found());
            }
            Reconciled::Stale => panic!("a first event is never stale"),
        }
    }

    #[test]
    fn the_first_account_and_the_attached_organization_stay() {
        let org = Id::random();
        let buyer = Id::random();
        let mut first = event(T0, "evt_a", SubscriptionStatus::Active);
        first.account = Some(buyer);
        let (stored, _) = apply(None, None, first);
        let (stored, _) = stored.unwrap().attach(org, None).unwrap();
        let mut later = event(T0 + 1, "evt_b", SubscriptionStatus::Active);
        later.account = Some(Id::random());
        let (stored, plan) = apply(Some(stored), None, later);
        let stored = stored.unwrap();
        assert_eq!(stored.account, Some(buyer));
        assert_eq!(stored.org, Some(org));
        assert!(!stored.may_found());
        assert_eq!(plan.unwrap().seats, Some(10));
    }

    #[test]
    fn attaching_to_a_second_organization_is_refused() {
        let subscription = attached(Id::random());
        assert!(subscription.attach(Id::random(), None).is_err());
        let org = subscription.org.unwrap();
        assert!(subscription.attach(org, None).is_ok());
    }

    #[test]
    fn only_a_paid_unattached_subscription_may_found() {
        let (stored, _) = apply(None, None, event(T0, "evt_a", SubscriptionStatus::PastDue));
        assert!(!stored.unwrap().may_found());
        let (stored, _) = apply(None, None, event(T0, "evt_a", SubscriptionStatus::Canceled));
        assert!(!stored.unwrap().may_found());
    }

    #[test]
    fn a_lapse_keeps_its_clock_through_later_lapsed_events_and_a_payment_stops_it() {
        let org = Id::random();
        let stored = attached(org);
        let plan = stored.plan_record(None);
        let (stored, plan) = apply(
            Some(stored),
            Some(plan),
            event(T0 + 1_000, "evt_c", SubscriptionStatus::Canceled),
        );
        let lapsed_at = plan.as_ref().unwrap().lapsed_at;
        assert_eq!(lapsed_at, Some((T0 + 1_000) / 1_000));
        let (stored, plan) = apply(
            stored,
            plan,
            event(T0 + 9_000_000, "evt_u", SubscriptionStatus::Paused),
        );
        let plan_now = plan.clone().unwrap();
        assert_eq!(plan_now.lapsed_at, lapsed_at);
        assert_eq!(
            plan_now.phase(lapsed_at.unwrap() + READ_ONLY_FOR),
            Phase::Disabled
        );
        let (_, plan) = apply(
            stored,
            plan,
            event(T0 + 10_000_000, "evt_r", SubscriptionStatus::Active),
        );
        let plan = plan.unwrap();
        assert_eq!(plan.status, Status::Active);
        assert_eq!(plan.lapsed_at, None);
    }
}
