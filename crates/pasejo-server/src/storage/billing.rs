// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`BillingStorage`].

use pasejo_protocol::Id;
use pasejo_server_core::billing::{EventStamp, Subscription, SubscriptionStatus};
use pasejo_server_core::plans::PlanRecord;
use pasejo_server_core::storage::StorageResult;
use pasejo_server_core::storage::billing::BillingStorage;
use sqlx::Row;
use sqlx::any::AnyRow;

use super::plans::write_plan;
use crate::db::{self, Db, to_i64};

fn subscription(row: &AnyRow) -> anyhow::Result<Subscription> {
    let status: String = row.try_get("status")?;
    Ok(Subscription {
        provider: row.try_get("provider")?,
        id: row.try_get("id")?,
        customer: row.try_get("customer")?,
        account: db::optional_id(row, "account")?,
        org: db::optional_id(row, "org")?,
        status: SubscriptionStatus::parse(&status)
            .ok_or_else(|| anyhow::anyhow!("unknown subscription status {status}"))?,
        plan: row.try_get("plan")?,
        seats: row.try_get::<Option<i64>, _>("seats")?.map(db::to_u64),
        stamp: EventStamp {
            occurred_at: db::uint(row, "occurred_at")?,
            event: row.try_get("event")?,
        },
    })
}

impl BillingStorage for Db {
    async fn subscription(&self, provider: &str, id: &str) -> StorageResult<Option<Subscription>> {
        let row = sqlx::query(self.sql(
            "SELECT provider, id, customer, account, org, status, plan, seats, occurred_at, event FROM subscriptions WHERE provider = $1 AND id = $2",
        ))
            .bind(provider.to_owned())
            .bind(id.to_owned())
            .fetch_optional(self.pool())
            .await?;
        Ok(row.as_ref().map(subscription).transpose()?)
    }

    async fn subscriptions_of(&self, account: Id) -> StorageResult<Vec<Subscription>> {
        let rows = sqlx::query(self.sql(
            "SELECT provider, id, customer, account, org, status, plan, seats, occurred_at, event FROM subscriptions WHERE account = $1 ORDER BY provider, id",
        ))
            .bind(account.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(subscription)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn subscriptions_for(&self, org: Id) -> StorageResult<Vec<Subscription>> {
        let rows = sqlx::query(self.sql(
            "SELECT provider, id, customer, account, org, status, plan, seats, occurred_at, event FROM subscriptions WHERE org = $1 ORDER BY occurred_at, event",
        ))
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(subscription)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_subscription(
        &self,
        subscription: &Subscription,
        replaces: Option<&EventStamp>,
        plan: Option<&PlanRecord>,
    ) -> StorageResult<bool> {
        let mut transaction = self.begin().await?;
        let select = if self.is_sqlite() {
            "SELECT occurred_at, event, org FROM subscriptions WHERE provider = ?1 AND id = ?2"
        } else {
            "SELECT occurred_at, event, org FROM subscriptions WHERE provider = $1 AND id = $2 FOR UPDATE"
        };
        let stored = sqlx::query(select)
            .bind(subscription.provider.clone())
            .bind(subscription.id.clone())
            .fetch_optional(&mut *transaction)
            .await?
            .map(|row| {
                anyhow::Ok((
                    EventStamp {
                        occurred_at: db::uint(&row, "occurred_at")?,
                        event: row.try_get("event")?,
                    },
                    db::optional_id(&row, "org")?,
                ))
            })
            .transpose()?;
        if stored.as_ref().map(|(stamp, _)| stamp) != replaces {
            return Ok(false);
        }
        if let Some((_, Some(attached))) = stored
            && subscription.org != Some(attached)
        {
            return Ok(false);
        }
        sqlx::query(self.sql("DELETE FROM subscriptions WHERE provider = $1 AND id = $2"))
            .bind(subscription.provider.clone())
            .bind(subscription.id.clone())
            .execute(&mut *transaction)
            .await?;
        sqlx::query(self.sql(
            "INSERT INTO subscriptions (provider, id, customer, account, org, status, plan, seats, occurred_at, event) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        ))
            .bind(subscription.provider.clone())
            .bind(subscription.id.clone())
            .bind(subscription.customer.clone())
            .bind(subscription.account.map(|id| id.to_string()))
            .bind(subscription.org.map(|id| id.to_string()))
            .bind(subscription.status.as_str())
            .bind(subscription.plan.clone())
            .bind(subscription.seats.map(to_i64))
            .bind(to_i64(subscription.stamp.occurred_at))
            .bind(subscription.stamp.event.clone())
            .execute(&mut *transaction)
            .await?;
        if let (Some(org), Some(plan)) = (subscription.org, plan) {
            write_plan(self, &mut transaction, org, plan).await?;
        }
        transaction.commit().await?;
        Ok(true)
    }

    async fn claim_subscription(&self, unclaimed: &Subscription, org: Id) -> StorageResult<bool> {
        let claimed = sqlx::query(self.sql(
            "UPDATE subscriptions SET org = $3 WHERE provider = $1 AND id = $2 AND org IS NULL AND occurred_at = $4 AND event = $5",
        ))
        .bind(unclaimed.provider.clone())
        .bind(unclaimed.id.clone())
        .bind(org.to_string())
        .bind(to_i64(unclaimed.stamp.occurred_at))
        .bind(unclaimed.stamp.event.clone())
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(claimed == 1)
    }

    async fn release_subscription(&self, claimed: &Subscription) -> StorageResult<bool> {
        let Some(org) = claimed.org else {
            return Ok(true);
        };
        let released = sqlx::query(self.sql(
            "UPDATE subscriptions SET org = NULL WHERE provider = $1 AND id = $2 AND org = $3 AND occurred_at = $4 AND event = $5",
        ))
        .bind(claimed.provider.clone())
        .bind(claimed.id.clone())
        .bind(org.to_string())
        .bind(to_i64(claimed.stamp.occurred_at))
        .bind(claimed.stamp.event.clone())
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(released == 1)
    }
}
