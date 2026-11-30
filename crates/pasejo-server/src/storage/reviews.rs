// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`ReviewStorage`].

use pasejo_protocol::Id;
use pasejo_protocol::api::{Review, ReviewItem};
use pasejo_server_core::error::ApiResult;
use pasejo_server_core::reviews::is_complete;
use pasejo_server_core::storage::{ReviewStorage, StorageError, StorageResult};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn review(row: &AnyRow) -> anyhow::Result<Review> {
    let reviewers: String = row.try_get("reviewers")?;
    let items: String = row.try_get("items")?;
    let items: Vec<ReviewItem> = serde_json::from_str(&items)?;
    Ok(Review {
        id: db::id(row, "id")?,
        store: db::id(row, "store")?,
        reviewers: serde_json::from_str(&reviewers)?,
        due: db::uint(row, "due")?,
        created: db::uint(row, "created")?,
        created_by: db::id(row, "created_by")?,
        complete: is_complete(&items),
        items,
    })
}

fn items_text(items: &[ReviewItem]) -> anyhow::Result<String> {
    Ok(serde_json::to_string(items)?)
}

impl ReviewStorage for Db {
    async fn reviews(&self, org: Id) -> StorageResult<Vec<Review>> {
        let rows = sqlx::query(self.sql("SELECT id, store, reviewers, due, created, created_by, items FROM reviews WHERE org = $1 ORDER BY created"))
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows.iter().map(review).collect::<anyhow::Result<_>>()?)
    }

    async fn put_review(&self, org: Id, review: &Review) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO reviews (id, org, store, reviewers, due, created, created_by, items) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"))
            .bind(review.id.to_string())
            .bind(org.to_string())
            .bind(review.store.to_string())
            .bind(serde_json::to_string(&review.reviewers).map_err(anyhow::Error::from)?)
            .bind(to_i64(review.due))
            .bind(to_i64(review.created))
            .bind(review.created_by.to_string())
            .bind(items_text(&review.items)?)
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn update_review<F>(&self, org: Id, id: Id, update: F) -> ApiResult<Option<Review>>
    where
        F: FnOnce(&mut Review) -> ApiResult<()>,
    {
        let mut transaction = self.begin().await.map_err(StorageError::from)?;
        let statement = if self.is_sqlite() {
            self.sql("SELECT id, store, reviewers, due, created, created_by, items FROM reviews WHERE id = $1 AND org = $2")
        } else {
            "SELECT id, store, reviewers, due, created, created_by, items FROM reviews WHERE id = $1 AND org = $2 FOR UPDATE"
        };
        let Some(row) = sqlx::query(statement)
            .bind(id.to_string())
            .bind(org.to_string())
            .fetch_optional(&mut *transaction)
            .await
            .map_err(StorageError::from)?
        else {
            return Ok(None);
        };
        let mut review = review(&row).map_err(StorageError::from)?;
        update(&mut review)?;
        sqlx::query(self.sql("UPDATE reviews SET items = $1 WHERE id = $2"))
            .bind(items_text(&review.items).map_err(StorageError::from)?)
            .bind(id.to_string())
            .execute(&mut *transaction)
            .await
            .map_err(StorageError::from)?;
        transaction.commit().await.map_err(StorageError::from)?;
        Ok(Some(review))
    }
}
