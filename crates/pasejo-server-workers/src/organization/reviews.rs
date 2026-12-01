// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`ReviewStorage`] of an organization object.

use pasejo_protocol::Id;
use pasejo_protocol::api::{Review, ReviewItem};
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::reviews::is_complete;
use pasejo_server_core::storage::{ReviewStorage, StorageError, StorageResult};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::{Connection, Row};

fn review(row: &Row) -> anyhow::Result<Review> {
    let items: Vec<ReviewItem> = row.json("items")?;
    Ok(Review {
        id: row.id("id")?,
        store: row.id("store")?,
        reviewers: row.json("reviewers")?,
        due: row.uint("due")?,
        created: row.uint("created")?,
        created_by: row.id("created_by")?,
        complete: is_complete(&items),
        items,
    })
}

fn items_text(items: &[ReviewItem]) -> anyhow::Result<String> {
    Ok(serde_json::to_string(items)?)
}

impl<C: Connection> ReviewStorage for OrganizationDatabase<C> {
    async fn reviews(&self, org: Id) -> StorageResult<Vec<Review>> {
        Ok(self
            .db
            .query(
                "SELECT id, store, reviewers, due, created, created_by, items FROM reviews WHERE org = $1 ORDER BY created",
                params![org],
            )?
            .iter()
            .map(review)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn put_review(&self, org: Id, review: &Review) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO reviews (id, org, store, reviewers, due, created, created_by, items) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            params![
                review.id,
                org,
                review.store,
                serde_json::to_string(&review.reviewers).map_err(anyhow::Error::from)?,
                review.due,
                review.created,
                review.created_by,
                items_text(&review.items)?
            ],
        )?)
    }

    async fn update_review<F>(&self, org: Id, id: Id, update: F) -> ApiResult<Option<Review>>
    where
        F: FnOnce(&mut Review) -> ApiResult<()>,
    {
        let storage = |error: anyhow::Error| ApiError::from(StorageError::from(error));
        self.db.transaction(|| {
            let Some(row) = self
                .db
                .optional(
                    "SELECT id, store, reviewers, due, created, created_by, items FROM reviews WHERE id = $1 AND org = $2",
                    params![id, org],
                )
                .map_err(storage)?
            else {
                return Ok(None);
            };
            let mut review = review(&row).map_err(storage)?;
            update(&mut review)?;
            self.db
                .run(
                    "UPDATE reviews SET items = $1 WHERE id = $2",
                    params![items_text(&review.items).map_err(storage)?, id],
                )
                .map_err(storage)?;
            Ok(Some(review))
        })
    }
}
