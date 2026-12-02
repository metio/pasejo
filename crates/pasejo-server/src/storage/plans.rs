// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`PlanStorage`].

use pasejo_protocol::{Id, Millis};
use pasejo_server_core::invitations::Invitation;
use pasejo_server_core::plans::{PlanRecord, Status};
use pasejo_server_core::storage::StorageResult;
use pasejo_server_core::storage::plans::PlanStorage;
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn plan_record(row: &AnyRow) -> anyhow::Result<PlanRecord> {
    let status: String = row.try_get("status")?;
    Ok(PlanRecord {
        plan: row.try_get("plan")?,
        status: Status::parse(&status)
            .ok_or_else(|| anyhow::anyhow!("unknown plan status {status}"))?,
        lapsed_at: row.try_get::<Option<i64>, _>("lapsed_at")?.map(db::to_u64),
        updated: db::uint(row, "updated")?,
        seats: row.try_get::<Option<i64>, _>("seats")?.map(db::to_u64),
    })
}

fn invitation(row: &AnyRow) -> anyhow::Result<Invitation> {
    let used = row.try_get::<Option<i64>, _>("used")?.map(db::to_u64);
    let used_by = db::optional_id(row, "used_by")?;
    Ok(Invitation {
        id: db::id(row, "id")?,
        org: db::id(row, "org")?,
        created_by: db::id(row, "created_by")?,
        created: db::uint(row, "created")?,
        expires: db::uint(row, "expires")?,
        used: used.zip(used_by),
        revoked: db::uint(row, "revoked")? != 0,
    })
}

/// Replaces the plan record of `org` with `record` inside `transaction`.
pub(super) async fn write_plan(
    db: &Db,
    transaction: &mut sqlx::Transaction<'static, sqlx::Any>,
    org: Id,
    record: &PlanRecord,
) -> sqlx::Result<()> {
    sqlx::query(db.sql("DELETE FROM plans WHERE org = $1"))
        .bind(org.to_string())
        .execute(&mut **transaction)
        .await?;
    sqlx::query(db.sql(
        "INSERT INTO plans (org, plan, status, lapsed_at, updated, seats) VALUES ($1, $2, $3, $4, $5, $6)",
    ))
    .bind(org.to_string())
    .bind(record.plan.clone())
    .bind(record.status.as_str())
    .bind(record.lapsed_at.map(to_i64))
    .bind(to_i64(record.updated))
    .bind(record.seats.map(to_i64))
    .execute(&mut **transaction)
    .await?;
    Ok(())
}

const INVITATION_COLUMNS: &str = "id, org, created_by, created, expires, used, used_by, revoked";

/// Statements that delete one organization's rows, each binding the
/// organization as `$1`. Rows keyed by store go before the stores. A
/// subscription that paid for the organization stays as the provider's
/// record and pays for no organization afterwards.
const DELETE_ORG: &[&str] = &[
    "DELETE FROM index_versions WHERE store IN (SELECT id FROM stores WHERE org = $1)",
    "DELETE FROM objects WHERE store IN (SELECT id FROM stores WHERE org = $1)",
    "DELETE FROM wrappings WHERE store IN (SELECT id FROM stores WHERE org = $1)",
    "DELETE FROM chain_links WHERE store IN (SELECT id FROM stores WHERE org = $1)",
    "DELETE FROM stores WHERE org = $1",
    "DELETE FROM log_entries WHERE org = $1",
    "DELETE FROM proposals WHERE org = $1",
    "DELETE FROM join_requests WHERE org = $1",
    "DELETE FROM enrollments WHERE org = $1",
    "DELETE FROM reviews WHERE org = $1",
    "DELETE FROM scim_tokens WHERE org = $1",
    "DELETE FROM scim_users WHERE org = $1",
    "DELETE FROM scim_groups WHERE org = $1",
    "DELETE FROM invitations WHERE org = $1",
    "DELETE FROM plans WHERE org = $1",
    "UPDATE subscriptions SET org = NULL WHERE org = $1",
    "DELETE FROM daily_allowances WHERE org = $1",
    "DELETE FROM audit_events WHERE chain = $1",
    "DELETE FROM audit_heads WHERE chain = $1",
    "DELETE FROM checkpoints WHERE chain = $1",
    "DELETE FROM sink_positions WHERE chain = $1",
    "DELETE FROM org_webhooks WHERE org = $1",
    "DELETE FROM orgs WHERE id = $1",
];

impl PlanStorage for Db {
    async fn plan(&self, org: Id) -> StorageResult<Option<PlanRecord>> {
        let row = sqlx::query(
            self.sql("SELECT plan, status, lapsed_at, updated, seats FROM plans WHERE org = $1"),
        )
        .bind(org.to_string())
        .fetch_optional(self.pool())
        .await?;
        Ok(row.as_ref().map(plan_record).transpose()?)
    }

    async fn put_plan(&self, org: Id, record: &PlanRecord) -> StorageResult<()> {
        let mut transaction = self.begin().await?;
        write_plan(self, &mut transaction, org, record).await?;
        transaction.commit().await?;
        Ok(())
    }

    async fn plans(&self) -> StorageResult<Vec<(Id, PlanRecord)>> {
        let rows = sqlx::query(
            "SELECT org, plan, status, lapsed_at, updated, seats FROM plans ORDER BY org",
        )
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| Ok((db::id(row, "org")?, plan_record(row)?)))
            .collect::<anyhow::Result<_>>()?)
    }

    async fn storage_bytes(&self, org: Id) -> StorageResult<u64> {
        let row = sqlx::query(self.sql(
            "SELECT CAST(COALESCE(SUM(LENGTH(o.ciphertext)), 0) AS BIGINT) AS bytes FROM objects o JOIN stores s ON s.id = o.store WHERE s.org = $1",
        ))
        .bind(org.to_string())
        .fetch_one(self.pool())
        .await?;
        Ok(db::uint(&row, "bytes")?)
    }

    async fn insert_invitation(
        &self,
        invitation: &Invitation,
        token_hash: &[u8; 32],
    ) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO invitations (id, org, token_hash, created_by, created, expires, used, used_by, revoked) VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, 0)"))
            .bind(invitation.id.to_string())
            .bind(invitation.org.to_string())
            .bind(token_hash.to_vec())
            .bind(invitation.created_by.to_string())
            .bind(to_i64(invitation.created))
            .bind(to_i64(invitation.expires))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn invitations(&self, org: Id) -> StorageResult<Vec<Invitation>> {
        let statement = format!(
            "SELECT {INVITATION_COLUMNS} FROM invitations WHERE org = $1 ORDER BY created DESC, id"
        );
        let statement = if self.is_sqlite() {
            db::rewrite_placeholders(&statement)
        } else {
            statement
        };
        let rows = sqlx::query(&statement)
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows.iter().map(invitation).collect::<anyhow::Result<_>>()?)
    }

    async fn invitation_by_token(
        &self,
        token_hash: &[u8; 32],
    ) -> StorageResult<Option<Invitation>> {
        let statement =
            format!("SELECT {INVITATION_COLUMNS} FROM invitations WHERE token_hash = $1");
        let statement = if self.is_sqlite() {
            db::rewrite_placeholders(&statement)
        } else {
            statement
        };
        let row = sqlx::query(&statement)
            .bind(token_hash.to_vec())
            .fetch_optional(self.pool())
            .await?;
        Ok(row.as_ref().map(invitation).transpose()?)
    }

    async fn revoke_invitation(&self, org: Id, id: Id) -> StorageResult<bool> {
        let revoked = sqlx::query(self.sql(
            "UPDATE invitations SET revoked = 1 WHERE id = $1 AND org = $2 AND revoked = 0 AND used IS NULL",
        ))
        .bind(id.to_string())
        .bind(org.to_string())
        .execute(self.pool())
        .await?
        .rows_affected();
        Ok(revoked > 0)
    }

    async fn redeem_invitation(
        &self,
        token_hash: &[u8; 32],
        user: Id,
        now: Millis,
    ) -> StorageResult<bool> {
        let mut transaction = self.begin().await?;
        let redeemed = sqlx::query(self.sql(
            "UPDATE invitations SET used = $1, used_by = $2 WHERE token_hash = $3 AND used IS NULL AND revoked = 0 AND expires > $1",
        ))
        .bind(to_i64(now))
        .bind(user.to_string())
        .bind(token_hash.to_vec())
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if redeemed == 0 {
            return Ok(false);
        }
        let row = sqlx::query(self.sql("SELECT org FROM invitations WHERE token_hash = $1"))
            .bind(token_hash.to_vec())
            .fetch_one(&mut *transaction)
            .await?;
        let org = db::id(&row, "org")?;
        sqlx::query(self.sql(
            "INSERT INTO join_requests (org, user_id, created) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        ))
        .bind(org.to_string())
        .bind(user.to_string())
        .bind(to_i64(now))
        .execute(&mut *transaction)
        .await?;
        transaction.commit().await?;
        Ok(true)
    }

    async fn prune_invitations(&self, before: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM invitations WHERE expires < $1"))
            .bind(to_i64(before))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn delete_org(&self, org: Id) -> StorageResult<()> {
        let mut transaction = self.begin().await?;
        for statement in DELETE_ORG {
            sqlx::query(self.sql(statement))
                .bind(org.to_string())
                .execute(&mut *transaction)
                .await?;
        }
        transaction.commit().await?;
        Ok(())
    }
}
