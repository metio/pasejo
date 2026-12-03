// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The directory in D1: the one place that knows every organization.
//!
//! No query spans Durable Objects, so whatever has to be listed across
//! organizations or looked up before an object is chosen lives here. The
//! directory only ever learns facts an organization object already
//! decided: the front Worker writes an organization after its object
//! stored the genesis, and an enrollment after its object stored the
//! request. A failed directory write therefore leaves a fact missing from
//! the listing, never a fact the organization does not hold. The operator's
//! founding grants live here too, since they belong to no organization. The
//! schema is the files in `migrations/`, applied in order with `wrangler d1
//! migrations apply`.

use std::collections::BTreeSet;

use pasejo_protocol::api::OrgSummary;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::storage::{Directory, FoundingGrant, StorageResult};

use crate::params;
use crate::sql::{AsyncConnection, query_async};

const EMERGENCY_UNTIL: &str = "emergency_until";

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

    /// Records whether `user` has a pending enrollment in `org`, as the
    /// organization's object last answered.
    pub async fn set_enrolling(&self, user: Id, org: Id, enrolling: bool) -> StorageResult<()> {
        let statement = if enrolling {
            "INSERT INTO enrolling (user_id, org) VALUES ($1, $2) ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM enrolling WHERE user_id = $1 AND org = $2"
        };
        query_async(&self.db, statement, params![user, org]).await?;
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

    async fn orgs_enrolling(&self, user: Id) -> StorageResult<BTreeSet<Id>> {
        Ok(query_async(
            &self.db,
            "SELECT org FROM enrolling WHERE user_id = $1",
            params![user],
        )
        .await?
        .iter()
        .map(|row| row.id("org"))
        .collect::<anyhow::Result<_>>()?)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{Memory, ready};
    use crate::sql::Connection;

    const MIGRATIONS: [&str; 2] = [
        include_str!("../migrations/0001_directory.sql"),
        include_str!("../migrations/0002_founding_grants.sql"),
    ];

    fn open() -> DirectoryDatabase<Memory> {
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
        DirectoryDatabase::new(memory)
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
    fn enrollments_are_recorded_until_the_organization_decides() {
        let directory = open();
        let (user, org) = (Id::random(), Id::random());
        ready(directory.set_enrolling(user, org, true)).unwrap();
        ready(directory.set_enrolling(user, org, true)).unwrap();
        assert_eq!(
            ready(directory.orgs_enrolling(user)).unwrap(),
            BTreeSet::from([org])
        );
        ready(directory.set_enrolling(user, org, false)).unwrap();
        assert!(ready(directory.orgs_enrolling(user)).unwrap().is_empty());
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
}
