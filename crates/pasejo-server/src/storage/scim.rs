// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`ScimStorage`].

use pasejo_protocol::api::ScimTokenInfo;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::storage::{
    ScimGroup, ScimGroupWrite, ScimStorage, ScimUser, ScimUserWrite, StorageResult,
};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn user(row: &AnyRow) -> anyhow::Result<ScimUser> {
    let resource: String = row.try_get("resource")?;
    Ok(ScimUser {
        user: db::id(row, "user_id")?,
        user_name: row.try_get("user_name")?,
        active: db::uint(row, "active")? != 0,
        deleted: db::uint(row, "deleted")? != 0,
        resource: serde_json::from_str(&resource)?,
        created: db::uint(row, "created")?,
        modified: db::uint(row, "modified")?,
    })
}

fn group(row: &AnyRow) -> anyhow::Result<ScimGroup> {
    let members: String = row.try_get("members")?;
    Ok(ScimGroup {
        id: db::id(row, "id")?,
        display_name: row.try_get("display_name")?,
        external_id: row.try_get("external_id")?,
        members: serde_json::from_str(&members)?,
        deleted: db::uint(row, "deleted")? != 0,
        created: db::uint(row, "created")?,
        modified: db::uint(row, "modified")?,
    })
}

fn members_text(members: &[Id]) -> anyhow::Result<String> {
    Ok(serde_json::to_string(members)?)
}

impl ScimStorage for Db {
    async fn scim_token(&self, org: Id, hash: &[u8]) -> StorageResult<Option<Id>> {
        Ok(sqlx::query(
            self.sql("SELECT id FROM scim_tokens WHERE hash = $1 AND org = $2 AND revoked = 0"),
        )
        .bind(hash.to_vec())
        .bind(org.to_string())
        .fetch_optional(self.pool())
        .await?
        .map(|row| db::id(&row, "id"))
        .transpose()?)
    }

    async fn put_scim_token(
        &self,
        org: Id,
        id: Id,
        hash: &[u8],
        created: Millis,
    ) -> StorageResult<()> {
        sqlx::query(self.sql(
            "INSERT INTO scim_tokens (id, org, hash, created, revoked) VALUES ($1, $2, $3, $4, 0)",
        ))
        .bind(id.to_string())
        .bind(org.to_string())
        .bind(hash.to_vec())
        .bind(to_i64(created))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn scim_tokens(&self, org: Id) -> StorageResult<Vec<ScimTokenInfo>> {
        let rows = sqlx::query(self.sql(
            "SELECT id, created FROM scim_tokens WHERE org = $1 AND revoked = 0 ORDER BY created",
        ))
        .bind(org.to_string())
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| {
                Ok(ScimTokenInfo {
                    id: db::id(row, "id")?,
                    created: db::uint(row, "created")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn revoke_scim_token(&self, org: Id, id: Id) -> StorageResult<bool> {
        Ok(sqlx::query(
            self.sql(
                "UPDATE scim_tokens SET revoked = 1 WHERE id = $1 AND org = $2 AND revoked = 0",
            ),
        )
        .bind(id.to_string())
        .bind(org.to_string())
        .execute(self.pool())
        .await?
        .rows_affected()
            != 0)
    }

    async fn person_by_email(&self, email: &str) -> StorageResult<Option<Id>> {
        Ok(sqlx::query(
            self.sql(
                "SELECT id FROM users WHERE email = $1 AND machine = 0 ORDER BY created LIMIT 1",
            ),
        )
        .bind(email.to_owned())
        .fetch_optional(self.pool())
        .await?
        .map(|row| db::id(&row, "id"))
        .transpose()?)
    }

    async fn scim_users(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimUser>> {
        let statement = if deleted {
            "SELECT user_id, user_name, active, deleted, resource, created, modified FROM scim_users WHERE org = $1 ORDER BY created"
        } else {
            "SELECT user_id, user_name, active, deleted, resource, created, modified FROM scim_users WHERE org = $1 AND deleted = 0 ORDER BY created"
        };
        let rows = sqlx::query(self.sql(statement))
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows.iter().map(user).collect::<anyhow::Result<_>>()?)
    }

    async fn scim_user(&self, org: Id, user_id: Id) -> StorageResult<Option<ScimUser>> {
        Ok(sqlx::query(self.sql("SELECT user_id, user_name, active, deleted, resource, created, modified FROM scim_users WHERE org = $1 AND user_id = $2 AND deleted = 0"))
            .bind(org.to_string())
            .bind(user_id.to_string())
            .fetch_optional(self.pool())
            .await?
            .map(|row| user(&row))
            .transpose()?)
    }

    async fn scim_suspended(&self, org: Id, user_id: Id) -> StorageResult<bool> {
        let row = sqlx::query(
            self.sql("SELECT active, deleted FROM scim_users WHERE org = $1 AND user_id = $2"),
        )
        .bind(org.to_string())
        .bind(user_id.to_string())
        .fetch_optional(self.pool())
        .await?;
        Ok(match row {
            Some(row) => db::uint(&row, "active")? == 0 || db::uint(&row, "deleted")? != 0,
            None => false,
        })
    }

    async fn create_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
        created: Millis,
    ) -> StorageResult<()> {
        let inserted = sqlx::query(self.sql("INSERT INTO scim_users (org, user_id, external_id, user_name, active, deleted, resource, created, modified) VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8)"))
            .bind(org.to_string())
            .bind(user.to_string())
            .bind(write.external_id.map(ToOwned::to_owned))
            .bind(write.user_name.to_owned())
            .bind(i64::from(write.active))
            .bind(write.resource.to_string())
            .bind(to_i64(created))
            .bind(to_i64(write.modified))
            .execute(self.pool())
            .await;
        match inserted {
            Ok(_) => Ok(()),
            // A deleted SCIM record of the same user is revived.
            Err(error) if is_unique_violation(&error) => {
                sqlx::query(self.sql("UPDATE scim_users SET external_id = $1, user_name = $2, active = $3, deleted = 0, resource = $4, modified = $5 WHERE org = $6 AND user_id = $7"))
                    .bind(write.external_id.map(ToOwned::to_owned))
                    .bind(write.user_name.to_owned())
                    .bind(i64::from(write.active))
                    .bind(write.resource.to_string())
                    .bind(to_i64(write.modified))
                    .bind(org.to_string())
                    .bind(user.to_string())
                    .execute(self.pool())
                    .await?;
                Ok(())
            }
            Err(error) => Err(error.into()),
        }
    }

    async fn update_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
    ) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE scim_users SET external_id = $1, user_name = $2, active = $3, resource = $4, modified = $5 WHERE org = $6 AND user_id = $7"))
            .bind(write.external_id.map(ToOwned::to_owned))
            .bind(write.user_name.to_owned())
            .bind(i64::from(write.active))
            .bind(write.resource.to_string())
            .bind(to_i64(write.modified))
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn delete_scim_user(&self, org: Id, user: Id, modified: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE scim_users SET deleted = 1, active = 0, modified = $1 WHERE org = $2 AND user_id = $3"))
            .bind(to_i64(modified))
            .bind(org.to_string())
            .bind(user.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn scim_groups(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimGroup>> {
        let statement = if deleted {
            "SELECT id, display_name, external_id, members, deleted, created, modified FROM scim_groups WHERE org = $1 ORDER BY created"
        } else {
            "SELECT id, display_name, external_id, members, deleted, created, modified FROM scim_groups WHERE org = $1 AND deleted = 0 ORDER BY created"
        };
        let rows = sqlx::query(self.sql(statement))
            .bind(org.to_string())
            .fetch_all(self.pool())
            .await?;
        Ok(rows.iter().map(group).collect::<anyhow::Result<_>>()?)
    }

    async fn scim_group(&self, org: Id, id: Id) -> StorageResult<Option<ScimGroup>> {
        Ok(sqlx::query(self.sql("SELECT id, display_name, external_id, members, deleted, created, modified FROM scim_groups WHERE org = $1 AND id = $2 AND deleted = 0"))
            .bind(org.to_string())
            .bind(id.to_string())
            .fetch_optional(self.pool())
            .await?
            .map(|row| group(&row))
            .transpose()?)
    }

    async fn create_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO scim_groups (org, id, display_name, external_id, members, deleted, created, modified) VALUES ($1, $2, $3, $4, $5, 0, $6, $6)"))
            .bind(org.to_string())
            .bind(id.to_string())
            .bind(write.display_name.to_owned())
            .bind(write.external_id.map(ToOwned::to_owned))
            .bind(members_text(write.members)?)
            .bind(to_i64(write.modified))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn update_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE scim_groups SET display_name = $1, external_id = $2, members = $3, modified = $4 WHERE org = $5 AND id = $6"))
            .bind(write.display_name.to_owned())
            .bind(write.external_id.map(ToOwned::to_owned))
            .bind(members_text(write.members)?)
            .bind(to_i64(write.modified))
            .bind(org.to_string())
            .bind(id.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn delete_scim_group(&self, org: Id, id: Id, modified: Millis) -> StorageResult<()> {
        sqlx::query(
            self.sql(
                "UPDATE scim_groups SET deleted = 1, modified = $1 WHERE org = $2 AND id = $3",
            ),
        )
        .bind(to_i64(modified))
        .bind(org.to_string())
        .bind(id.to_string())
        .execute(self.pool())
        .await?;
        Ok(())
    }
}
