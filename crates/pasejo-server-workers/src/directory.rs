// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The directory in D1: the one place that knows every organization.
//!
//! No query spans Durable Objects, so whatever has to be listed across
//! organizations or looked up before an object is chosen lives here. The
//! directory only ever learns facts an organization object already
//! decided: the front Worker writes an organization after its object
//! stored the genesis. A failed directory write therefore leaves a fact
//! missing from the listing, never a fact the organization does not hold.
//! The operator's founding grants and the accounts' requests for one live
//! here too, since they belong to no organization, and so do the
//! subscriptions bought from payment providers with the plan records they
//! give organizations. The schema is the files in
//! `migrations/`, applied in order with `wrangler d1 migrations apply`.

use pasejo_protocol::api::OrgSummary;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::billing::{EventStamp, Subscription};
use pasejo_server_core::founding::{Decision, FoundingRequest};
use pasejo_server_core::plans::PlanRecord;
use pasejo_server_core::storage::billing::BillingStorage;
use pasejo_server_core::storage::{
    Directory, FoundingGrant, FoundingRequestStorage, StorageResult,
};

use crate::params;
use crate::sql::{AsyncConnection, Row, query_async};

const EMERGENCY_UNTIL: &str = "emergency_until";
const WATCHDOG_CURSOR: &str = "watchdog_cursor";

/// The directory over a D1 database.
#[derive(Debug, Clone)]
pub struct DirectoryDatabase<C> {
    db: C,
}

impl<C: AsyncConnection> DirectoryDatabase<C> {
    /// The directory over `db`, whose migrations ran.
    pub const fn new(db: C) -> Self {
        Self { db }
    }

    /// Records an organization whose object stored its genesis. Recording
    /// it again changes nothing.
    pub async fn put_org(&self, org: Id, name: &str, created: Millis) -> StorageResult<()> {
        query_async(
            &self.db,
            "INSERT INTO orgs (id, name, created) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
            params![org, name, created],
        )
        .await?;
        Ok(())
    }
}

impl<C: AsyncConnection> DirectoryDatabase<C> {
    /// At most `limit` organizations whose identifiers sort after `after`,
    /// in identifier order: one page of the watchdog's round.
    pub async fn orgs_after(&self, after: Option<Id>, limit: u64) -> StorageResult<Vec<Id>> {
        let after = after.map_or_else(String::new, |org| org.to_string());
        Ok(query_async(
            &self.db,
            "SELECT id FROM orgs WHERE id > $1 ORDER BY id LIMIT $2",
            params![after, limit],
        )
        .await?
        .iter()
        .map(|row| row.id("id"))
        .collect::<anyhow::Result<_>>()?)
    }

    /// The last organization the watchdog looked at, after which its next
    /// round starts.
    pub async fn watchdog_cursor(&self) -> StorageResult<Option<Id>> {
        Ok(query_async(
            &self.db,
            "SELECT value AS id FROM settings WHERE name = $1",
            params![WATCHDOG_CURSOR],
        )
        .await?
        .first()
        .map(|row| row.id("id"))
        .transpose()?)
    }

    /// Records where the watchdog's next round starts; `None` starts it
    /// from the first organization.
    pub async fn set_watchdog_cursor(&self, cursor: Option<Id>) -> StorageResult<()> {
        match cursor {
            Some(org) => {
                query_async(
                    &self.db,
                    "INSERT INTO settings (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
                    params![WATCHDOG_CURSOR, org],
                )
                .await?;
            }
            None => {
                query_async(
                    &self.db,
                    "DELETE FROM settings WHERE name = $1",
                    params![WATCHDOG_CURSOR],
                )
                .await?;
            }
        }
        Ok(())
    }
}

impl<C: AsyncConnection> Directory for DirectoryDatabase<C> {
    async fn orgs(&self) -> StorageResult<Vec<OrgSummary>> {
        Ok(
            query_async(&self.db, "SELECT id, name FROM orgs ORDER BY created", &[])
                .await?
                .iter()
                .map(|row| {
                    Ok(OrgSummary {
                        id: row.id("id")?,
                        name: row.text("name")?,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
        )
    }

    async fn org_exists(&self, org: Id) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "SELECT 1 AS present FROM orgs WHERE id = $1",
            params![org],
        )
        .await?
        .is_empty())
    }

    async fn emergency_until(&self) -> StorageResult<Option<Millis>> {
        Ok(query_async(
            &self.db,
            "SELECT value FROM settings WHERE name = $1",
            params![EMERGENCY_UNTIL],
        )
        .await?
        .first()
        .map(|row| row.text("value"))
        .transpose()?
        .and_then(|value| value.parse::<Millis>().ok()))
    }

    async fn set_emergency_until(&self, until: Millis) -> StorageResult<()> {
        query_async(
            &self.db,
            "INSERT INTO settings (name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value = excluded.value",
            params![EMERGENCY_UNTIL, until.to_string()],
        )
        .await?;
        Ok(())
    }

    async fn founding_granted(&self, account: Id) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "SELECT 1 AS present FROM founding_grants WHERE user_id = $1",
            params![account],
        )
        .await?
        .is_empty())
    }

    async fn grant_founding(&self, account: Id, now: Millis) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "INSERT INTO founding_grants (user_id, granted) VALUES ($1, $2) ON CONFLICT (user_id) DO NOTHING RETURNING user_id",
            params![account, now],
        )
        .await?
        .is_empty())
    }

    async fn revoke_founding(&self, account: Id) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "DELETE FROM founding_grants WHERE user_id = $1 RETURNING user_id",
            params![account],
        )
        .await?
        .is_empty())
    }

    async fn founding_grants(&self) -> StorageResult<Vec<FoundingGrant>> {
        Ok(query_async(
            &self.db,
            "SELECT user_id, granted FROM founding_grants ORDER BY granted, user_id",
            &[],
        )
        .await?
        .iter()
        .map(|row| {
            Ok(FoundingGrant {
                account: row.id("user_id")?,
                granted: row.uint("granted")?,
            })
        })
        .collect::<anyhow::Result<_>>()?)
    }
}

impl<C: AsyncConnection> FoundingRequestStorage for DirectoryDatabase<C> {
    async fn founding_request(&self, account: Id) -> StorageResult<Option<FoundingRequest>> {
        Ok(query_async(
            &self.db,
            "SELECT user_id, note, requested, decision, decided FROM founding_requests WHERE user_id = $1",
            params![account],
        )
        .await?
        .first()
        .map(founding_request)
        .transpose()?)
    }

    async fn put_founding_request(
        &self,
        account: Id,
        note: Option<&str>,
        now: Millis,
    ) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "INSERT INTO founding_requests (user_id, note, requested) VALUES ($1, $2, $3) \
             ON CONFLICT (user_id) DO UPDATE SET note = excluded.note, requested = excluded.requested, decision = NULL, decided = NULL \
             WHERE founding_requests.decision IS NOT NULL RETURNING user_id",
            params![account, note, now],
        )
        .await?
        .is_empty())
    }

    async fn founding_requests(&self) -> StorageResult<Vec<FoundingRequest>> {
        Ok(query_async(
            &self.db,
            "SELECT user_id, note, requested, decision, decided FROM founding_requests ORDER BY requested, user_id",
            &[],
        )
        .await?
        .iter()
        .map(founding_request)
        .collect::<anyhow::Result<_>>()?)
    }

    async fn decide_founding_request(
        &self,
        account: Id,
        decision: Decision,
        now: Millis,
    ) -> StorageResult<bool> {
        Ok(!query_async(
            &self.db,
            "UPDATE founding_requests SET decision = $2, decided = $3 WHERE user_id = $1 AND decision IS NULL RETURNING user_id",
            params![account, decision.as_str(), now],
        )
        .await?
        .is_empty())
    }
}

impl<C: AsyncConnection> BillingStorage for DirectoryDatabase<C> {
    async fn subscription(&self, provider: &str, id: &str) -> StorageResult<Option<Subscription>> {
        Ok(query_async(
            &self.db,
            "SELECT record FROM subscriptions WHERE provider = $1 AND id = $2",
            params![provider, id],
        )
        .await?
        .first()
        .map(subscription)
        .transpose()?)
    }

    async fn subscriptions_of(&self, account: Id) -> StorageResult<Vec<Subscription>> {
        Ok(query_async(
            &self.db,
            "SELECT record FROM subscriptions WHERE account = $1 ORDER BY occurred_at, event",
            params![account],
        )
        .await?
        .iter()
        .map(subscription)
        .collect::<anyhow::Result<_>>()?)
    }

    async fn subscriptions_for(&self, org: Id) -> StorageResult<Vec<Subscription>> {
        Ok(query_async(
            &self.db,
            "SELECT record FROM subscriptions WHERE org = $1 ORDER BY occurred_at, event",
            params![org],
        )
        .await?
        .iter()
        .map(subscription)
        .collect::<anyhow::Result<_>>()?)
    }

    /// D1 runs one statement at a time, so the plan record is written after
    /// the subscription: should that write fail, the subscription is newer
    /// than its organization's record, which the daily reconciliation
    /// ([`crate::billing::reconcile_due`]) writes again.
    ///
    /// A founding claims a subscription without changing its stamp
    /// ([`BillingStorage::claim_subscription`]), so the stamp alone does
    /// not show the claim: a notification folded into the unclaimed copy
    /// would detach it again. An update therefore never takes a stored
    /// subscription away from its organization; only
    /// [`BillingStorage::release_subscription`] does.
    async fn put_subscription(
        &self,
        subscription: &Subscription,
        replaces: Option<&EventStamp>,
        plan: Option<&PlanRecord>,
    ) -> StorageResult<bool> {
        let record = serde_json::to_string(subscription).map_err(anyhow::Error::from)?;
        let written = match replaces {
            None => query_async(
                &self.db,
                "INSERT INTO subscriptions (provider, id, account, org, occurred_at, event, record) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (provider, id) DO NOTHING RETURNING id",
                params![
                    subscription.provider.as_str(),
                    subscription.id.as_str(),
                    subscription.account,
                    subscription.org,
                    subscription.stamp.occurred_at,
                    subscription.stamp.event.as_str(),
                    record
                ],
            )
            .await?,
            Some(stamp) => query_async(
                &self.db,
                "UPDATE subscriptions SET account = $3, org = $4, occurred_at = $5, event = $6, record = $7 \
                 WHERE provider = $1 AND id = $2 AND occurred_at = $8 AND event = $9 \
                 AND (org IS NULL OR org = $4) RETURNING id",
                params![
                    subscription.provider.as_str(),
                    subscription.id.as_str(),
                    subscription.account,
                    subscription.org,
                    subscription.stamp.occurred_at,
                    subscription.stamp.event.as_str(),
                    record,
                    stamp.occurred_at,
                    stamp.event.as_str()
                ],
            )
            .await?,
        };
        if written.is_empty() {
            return Ok(false);
        }
        if let (Some(org), Some(plan)) = (subscription.org, plan) {
            self.put_org_plan(org, plan).await?;
        }
        Ok(true)
    }

    /// Attaches the stored subscription `unclaimed` to `org`, in one
    /// statement that succeeds only while the stored subscription still pays
    /// for no organization and carries `unclaimed`'s stamp.
    ///
    /// Answers `false` and writes nothing when another founding claimed the
    /// subscription, or a notification changed it, since `unclaimed` was
    /// read.
    async fn claim_subscription(&self, unclaimed: &Subscription, org: Id) -> StorageResult<bool> {
        let claimed = Subscription {
            org: Some(org),
            ..unclaimed.clone()
        };
        let record = serde_json::to_string(&claimed).map_err(anyhow::Error::from)?;
        Ok(!query_async(
            &self.db,
            "UPDATE subscriptions SET org = $3, record = $4 \
             WHERE provider = $1 AND id = $2 AND org IS NULL AND occurred_at = $5 AND event = $6 \
             RETURNING id",
            params![
                unclaimed.provider.as_str(),
                unclaimed.id.as_str(),
                org,
                record,
                unclaimed.stamp.occurred_at,
                unclaimed.stamp.event.as_str()
            ],
        )
        .await?
        .is_empty())
    }

    /// Detaches the stored subscription `claimed` from the organization it
    /// pays for, while it still carries `claimed`'s stamp and organization.
    ///
    /// Answers `false` and writes nothing when the stored subscription
    /// changed since `claimed` was read.
    async fn release_subscription(&self, claimed: &Subscription) -> StorageResult<bool> {
        let Some(org) = claimed.org else {
            return Ok(true);
        };
        let released = Subscription {
            org: None,
            ..claimed.clone()
        };
        let record = serde_json::to_string(&released).map_err(anyhow::Error::from)?;
        Ok(!query_async(
            &self.db,
            "UPDATE subscriptions SET org = NULL, record = $3 \
             WHERE provider = $1 AND id = $2 AND org = $4 AND occurred_at = $5 AND event = $6 \
             RETURNING id",
            params![
                claimed.provider.as_str(),
                claimed.id.as_str(),
                record,
                org,
                claimed.stamp.occurred_at,
                claimed.stamp.event.as_str()
            ],
        )
        .await?
        .is_empty())
    }
}

impl<C: AsyncConnection> DirectoryDatabase<C> {
    /// The plan record `org`'s subscription gives it.
    pub async fn org_plan(&self, org: Id) -> StorageResult<Option<PlanRecord>> {
        Ok(query_async(
            &self.db,
            "SELECT record FROM org_plans WHERE org = $1",
            params![org],
        )
        .await?
        .first()
        .map(|row| -> anyhow::Result<PlanRecord> {
            Ok(serde_json::from_str(&row.text("record")?)?)
        })
        .transpose()?)
    }

    /// Stores `record` as `org`'s plan record unless the stored one was
    /// updated later.
    pub async fn put_org_plan(&self, org: Id, record: &PlanRecord) -> StorageResult<()> {
        let text = serde_json::to_string(record).map_err(anyhow::Error::from)?;
        query_async(
            &self.db,
            "INSERT INTO org_plans (org, record, updated) VALUES ($1, $2, $3) \
             ON CONFLICT (org) DO UPDATE SET record = excluded.record, updated = excluded.updated \
             WHERE excluded.updated >= org_plans.updated",
            params![org, text, record.updated],
        )
        .await?;
        Ok(())
    }

    /// Up to `limit` subscriptions the reconciliation last checked before
    /// `before`, least recently checked first.
    pub async fn subscriptions_due(
        &self,
        before: Millis,
        limit: u64,
    ) -> StorageResult<Vec<Subscription>> {
        Ok(query_async(
            &self.db,
            "SELECT record FROM subscriptions WHERE checked < $1 ORDER BY checked, provider, id LIMIT $2",
            params![before, limit],
        )
        .await?
        .iter()
        .map(subscription)
        .collect::<anyhow::Result<_>>()?)
    }

    /// Records that the reconciliation checked a subscription at `now`.
    pub async fn mark_checked(&self, provider: &str, id: &str, now: Millis) -> StorageResult<()> {
        query_async(
            &self.db,
            "UPDATE subscriptions SET checked = $3 WHERE provider = $1 AND id = $2",
            params![provider, id, now],
        )
        .await?;
        Ok(())
    }
}

fn subscription(row: &Row) -> anyhow::Result<Subscription> {
    Ok(serde_json::from_str(&row.text("record")?)?)
}

fn founding_request(row: &Row) -> anyhow::Result<FoundingRequest> {
    let decision = match (
        row.optional_text("decision")?,
        row.optional_uint("decided")?,
    ) {
        (Some(name), Some(decided)) => Some((
            Decision::parse(&name).ok_or_else(|| anyhow::anyhow!("unknown decision {name}"))?,
            decided,
        )),
        _ => None,
    };
    Ok(FoundingRequest {
        account: row.id("user_id")?,
        note: row.optional_text("note")?,
        requested: row.uint("requested")?,
        decision,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::memory::{Memory, ready};
    use crate::sql::Connection;

    /// The migrations in the order `wrangler d1 migrations apply` runs
    /// them.
    const MIGRATIONS: &[&str] = &[
        include_str!("../migrations/0001_directory.sql"),
        include_str!("../migrations/0002_founding_grants.sql"),
        include_str!("../migrations/0003_drop_enrolling.sql"),
        include_str!("../migrations/0004_founding_requests.sql"),
        include_str!("../migrations/0005_billing.sql"),
    ];

    pub(crate) fn open() -> DirectoryDatabase<Memory> {
        DirectoryDatabase::new(migrated())
    }

    /// An in-memory database the directory's migrations ran on.
    pub(crate) fn migrated() -> Memory {
        let memory = Memory::new();
        for statement in MIGRATIONS
            .iter()
            .flat_map(|migration| migration.lines())
            .filter(|line| !line.starts_with("--"))
            .collect::<Vec<_>>()
            .join("\n")
            .split(';')
            .filter(|statement| !statement.trim().is_empty())
        {
            Connection::exec(&memory, statement, Vec::new()).unwrap();
        }
        memory
    }

    #[test]
    fn organizations_are_listed_in_the_order_they_were_founded() {
        let directory = open();
        let (first, second) = (Id::random(), Id::random());
        ready(directory.put_org(second, "Second", 2)).unwrap();
        ready(directory.put_org(first, "First", 1)).unwrap();
        ready(directory.put_org(first, "Renamed", 3)).unwrap();
        let names: Vec<String> = ready(directory.orgs())
            .unwrap()
            .into_iter()
            .map(|org| org.name)
            .collect();
        assert_eq!(names, ["First", "Second"]);
        assert!(ready(directory.org_exists(first)).unwrap());
        assert!(!ready(directory.org_exists(Id::random())).unwrap());
    }

    #[test]
    fn the_directory_keeps_no_enrollments() {
        let directory = open();
        assert!(ready(query_async(&directory.db, "SELECT 1 FROM enrolling", &[])).is_err());
    }

    #[test]
    fn the_emergency_window_keeps_its_last_setting() {
        let directory = open();
        assert_eq!(ready(directory.emergency_until()).unwrap(), None);
        ready(directory.set_emergency_until(5)).unwrap();
        ready(directory.set_emergency_until(7)).unwrap();
        assert_eq!(ready(directory.emergency_until()).unwrap(), Some(7));
    }

    #[test]
    fn founding_grants_are_kept_until_the_operator_revokes_them() {
        let directory = open();
        let (first, second) = (Id::random(), Id::random());
        assert!(!ready(directory.founding_granted(first)).unwrap());
        assert!(ready(directory.founding_grants()).unwrap().is_empty());

        assert!(ready(directory.grant_founding(second, 7)).unwrap());
        assert!(ready(directory.grant_founding(first, 5)).unwrap());
        assert!(!ready(directory.grant_founding(first, 9)).unwrap());
        assert!(ready(directory.founding_granted(first)).unwrap());
        assert_eq!(
            ready(directory.founding_grants()).unwrap(),
            [
                FoundingGrant {
                    account: first,
                    granted: 5,
                },
                FoundingGrant {
                    account: second,
                    granted: 7,
                },
            ]
        );

        assert!(ready(directory.revoke_founding(first)).unwrap());
        assert!(!ready(directory.revoke_founding(first)).unwrap());
        assert!(!ready(directory.founding_granted(first)).unwrap());
        assert_eq!(
            ready(directory.founding_grants()).unwrap(),
            [FoundingGrant {
                account: second,
                granted: 7,
            }]
        );
    }

    #[test]
    fn organizations_are_paged_in_identifier_order() {
        let directory = open();
        let mut orgs: Vec<Id> = (0..5).map(|_| Id::random()).collect();
        for (created, org) in orgs.iter().enumerate() {
            ready(directory.put_org(*org, "Org", created as u64)).unwrap();
        }
        orgs.sort_by_key(ToString::to_string);
        assert_eq!(ready(directory.orgs_after(None, 2)).unwrap(), orgs[..2]);
        assert_eq!(
            ready(directory.orgs_after(Some(orgs[1]), 2)).unwrap(),
            orgs[2..4]
        );
        assert_eq!(
            ready(directory.orgs_after(Some(orgs[3]), 2)).unwrap(),
            orgs[4..]
        );
        assert!(
            ready(directory.orgs_after(Some(orgs[4]), 2))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_watchdog_cursor_is_kept_until_cleared() {
        let directory = open();
        assert_eq!(ready(directory.watchdog_cursor()).unwrap(), None);
        let org = Id::random();
        ready(directory.set_watchdog_cursor(Some(Id::random()))).unwrap();
        ready(directory.set_watchdog_cursor(Some(org))).unwrap();
        assert_eq!(ready(directory.watchdog_cursor()).unwrap(), Some(org));
        ready(directory.set_watchdog_cursor(None)).unwrap();
        assert_eq!(ready(directory.watchdog_cursor()).unwrap(), None);
    }

    #[test]
    fn a_founding_request_waits_for_one_decision_and_may_follow_a_decided_one() {
        let directory = open();
        let account = Id::random();
        assert_eq!(ready(directory.founding_request(account)).unwrap(), None);
        assert!(ready(directory.put_founding_request(account, Some("a team"), 1)).unwrap());
        assert!(!ready(directory.put_founding_request(account, None, 2)).unwrap());
        let waiting = ready(directory.founding_request(account)).unwrap().unwrap();
        assert_eq!(
            (waiting.note.as_deref(), waiting.requested, waiting.decision),
            (Some("a team"), 1, None)
        );
        assert!(ready(directory.decide_founding_request(account, Decision::Declined, 3)).unwrap());
        assert!(!ready(directory.decide_founding_request(account, Decision::Granted, 4)).unwrap());
        assert_eq!(
            ready(directory.founding_request(account))
                .unwrap()
                .unwrap()
                .decision,
            Some((Decision::Declined, 3))
        );
        assert!(ready(directory.put_founding_request(account, None, 5)).unwrap());
        let renewed = ready(directory.founding_request(account)).unwrap().unwrap();
        assert_eq!(
            (renewed.note, renewed.requested, renewed.decision),
            (None, 5, None)
        );
        let other = Id::random();
        assert!(!ready(directory.decide_founding_request(other, Decision::Granted, 6)).unwrap());
        ready(directory.put_founding_request(other, None, 0)).unwrap();
        let listed: Vec<Id> = ready(directory.founding_requests())
            .unwrap()
            .iter()
            .map(|request| request.account)
            .collect();
        assert_eq!(listed, vec![other, account]);
    }
}
