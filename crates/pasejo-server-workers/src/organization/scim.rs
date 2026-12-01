// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`ScimStorage`] of an organization object.

use pasejo_protocol::api::ScimTokenInfo;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{
    ScimGroup, ScimGroupWrite, ScimStorage, ScimUser, ScimUserWrite, StorageResult,
};

use super::OrganizationDatabase;
use crate::params;
use crate::sql::{Connection, Row};

fn user(row: &Row) -> anyhow::Result<ScimUser> {
    Ok(ScimUser {
        user: row.id("user_id")?,
        user_name: row.text("user_name")?,
        active: row.flag("active")?,
        deleted: row.flag("deleted")?,
        resource: row.json("resource")?,
        created: row.uint("created")?,
        modified: row.uint("modified")?,
    })
}

fn group(row: &Row) -> anyhow::Result<ScimGroup> {
    Ok(ScimGroup {
        id: row.id("id")?,
        display_name: row.text("display_name")?,
        external_id: row.optional_text("external_id")?,
        members: row.json("members")?,
        deleted: row.flag("deleted")?,
        created: row.uint("created")?,
        modified: row.uint("modified")?,
    })
}

fn members_text(members: &[Id]) -> anyhow::Result<String> {
    Ok(serde_json::to_string(members)?)
}

impl<C: Connection> ScimStorage for OrganizationDatabase<C> {
    async fn scim_token(&self, org: Id, hash: &[u8]) -> StorageResult<Option<Id>> {
        Ok(self
            .db
            .optional(
                "SELECT id FROM scim_tokens WHERE hash = $1 AND org = $2 AND revoked = 0",
                params![hash, org],
            )?
            .map(|row| row.id("id"))
            .transpose()?)
    }

    async fn put_scim_token(
        &self,
        org: Id,
        id: Id,
        hash: &[u8],
        created: Millis,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO scim_tokens (id, org, hash, created, revoked) VALUES ($1, $2, $3, $4, 0)",
            params![id, org, hash, created],
        )?)
    }

    async fn scim_tokens(&self, org: Id) -> StorageResult<Vec<ScimTokenInfo>> {
        Ok(self
            .db
            .query(
                "SELECT id, created FROM scim_tokens WHERE org = $1 AND revoked = 0 ORDER BY created",
                params![org],
            )?
            .iter()
            .map(|row| {
                Ok(ScimTokenInfo {
                    id: row.id("id")?,
                    created: row.uint("created")?,
                })
            })
            .collect::<anyhow::Result<_>>()?)
    }

    async fn revoke_scim_token(&self, org: Id, id: Id) -> StorageResult<bool> {
        Ok(self.db.exists(
            "UPDATE scim_tokens SET revoked = 1 WHERE id = $1 AND org = $2 AND revoked = 0 RETURNING id",
            params![id, org],
        )?)
    }

    async fn person_by_email(&self, email: &str) -> StorageResult<Option<Id>> {
        Ok(self
            .db
            .optional(
                "SELECT id FROM users WHERE email = $1 AND machine = 0 ORDER BY created LIMIT 1",
                params![email],
            )?
            .map(|row| row.id("id"))
            .transpose()?)
    }

    async fn scim_users(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimUser>> {
        Ok(self
            .db
            .query(
                "SELECT user_id, user_name, active, deleted, resource, created, modified FROM scim_users WHERE org = $1 AND (deleted = 0 OR $2 = 1) ORDER BY created",
                params![org, deleted],
            )?
            .iter()
            .map(user)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn scim_user(&self, org: Id, user_id: Id) -> StorageResult<Option<ScimUser>> {
        Ok(self
            .db
            .optional(
                "SELECT user_id, user_name, active, deleted, resource, created, modified FROM scim_users WHERE org = $1 AND user_id = $2 AND deleted = 0",
                params![org, user_id],
            )?
            .map(|row| user(&row))
            .transpose()?)
    }

    async fn scim_suspended(&self, org: Id, user_id: Id) -> StorageResult<bool> {
        Ok(
            match self.db.optional(
                "SELECT active, deleted FROM scim_users WHERE org = $1 AND user_id = $2",
                params![org, user_id],
            )? {
                Some(row) => !row.flag("active")? || row.flag("deleted")?,
                None => false,
            },
        )
    }

    async fn create_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
        created: Millis,
    ) -> StorageResult<()> {
        // A deleted SCIM record of the same user is revived.
        Ok(self.db.run(
            "INSERT INTO scim_users (org, user_id, external_id, user_name, active, deleted, resource, created, modified) VALUES ($1, $2, $3, $4, $5, 0, $6, $7, $8) ON CONFLICT (org, user_id) DO UPDATE SET external_id = excluded.external_id, user_name = excluded.user_name, active = excluded.active, deleted = 0, resource = excluded.resource, modified = excluded.modified",
            params![
                org,
                user,
                write.external_id,
                write.user_name,
                write.active,
                write.resource.to_string(),
                created,
                write.modified
            ],
        )?)
    }

    async fn update_scim_user(
        &self,
        org: Id,
        user: Id,
        write: ScimUserWrite<'_>,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE scim_users SET external_id = $1, user_name = $2, active = $3, resource = $4, modified = $5 WHERE org = $6 AND user_id = $7",
            params![
                write.external_id,
                write.user_name,
                write.active,
                write.resource.to_string(),
                write.modified,
                org,
                user
            ],
        )?)
    }

    async fn delete_scim_user(&self, org: Id, user: Id, modified: Millis) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE scim_users SET deleted = 1, active = 0, modified = $1 WHERE org = $2 AND user_id = $3",
            params![modified, org, user],
        )?)
    }

    async fn scim_groups(&self, org: Id, deleted: bool) -> StorageResult<Vec<ScimGroup>> {
        Ok(self
            .db
            .query(
                "SELECT id, display_name, external_id, members, deleted, created, modified FROM scim_groups WHERE org = $1 AND (deleted = 0 OR $2 = 1) ORDER BY created",
                params![org, deleted],
            )?
            .iter()
            .map(group)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn scim_group(&self, org: Id, id: Id) -> StorageResult<Option<ScimGroup>> {
        Ok(self
            .db
            .optional(
                "SELECT id, display_name, external_id, members, deleted, created, modified FROM scim_groups WHERE org = $1 AND id = $2 AND deleted = 0",
                params![org, id],
            )?
            .map(|row| group(&row))
            .transpose()?)
    }

    async fn create_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO scim_groups (org, id, display_name, external_id, members, deleted, created, modified) VALUES ($1, $2, $3, $4, $5, 0, $6, $6)",
            params![
                org,
                id,
                write.display_name,
                write.external_id,
                members_text(write.members)?,
                write.modified
            ],
        )?)
    }

    async fn update_scim_group(
        &self,
        org: Id,
        id: Id,
        write: ScimGroupWrite<'_>,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE scim_groups SET display_name = $1, external_id = $2, members = $3, modified = $4 WHERE org = $5 AND id = $6",
            params![
                write.display_name,
                write.external_id,
                members_text(write.members)?,
                write.modified,
                org,
                id
            ],
        )?)
    }

    async fn delete_scim_group(&self, org: Id, id: Id, modified: Millis) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE scim_groups SET deleted = 1, modified = $1 WHERE org = $2 AND id = $3",
            params![modified, org, id],
        )?)
    }
}
