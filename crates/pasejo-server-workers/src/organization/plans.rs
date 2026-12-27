// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The organization's copy of the plan record its subscription gives it,
//! which the directory pushes whenever the record changes and once a day.

use pasejo_protocol::Id;
use pasejo_server_core::plans::PlanRecord;

use super::OrganizationDatabase;
use crate::params;
use crate::sql::Connection;

impl<C: Connection> OrganizationDatabase<C> {
    /// The plan record of `org`, if the directory pushed one.
    ///
    /// # Errors
    ///
    /// Fails when the database does or the stored record does not parse.
    pub fn plan_record(&self, org: Id) -> anyhow::Result<Option<PlanRecord>> {
        self.db
            .optional(
                "SELECT record FROM plan_records WHERE org = $1",
                params![org],
            )?
            .map(|row| Ok(serde_json::from_str(&row.text("record")?)?))
            .transpose()
    }

    /// Stores `record` as the plan record of `org` unless the stored one
    /// was updated later, so a push that arrives late cannot undo a newer
    /// one. Answers whether `record` is the stored record now.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn put_plan_record(&self, org: Id, record: &PlanRecord) -> anyhow::Result<bool> {
        let text = serde_json::to_string(record)?;
        self.db.run(
            "INSERT INTO plan_records (org, record, updated) VALUES ($1, $2, $3) ON CONFLICT (org) DO UPDATE SET record = excluded.record, updated = excluded.updated WHERE excluded.updated >= plan_records.updated",
            params![org, text.as_str(), record.updated],
        )?;
        Ok(self.plan_record(org)?.as_ref() == Some(record))
    }

    /// The bytes of every stored object version of `org`'s stores.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn storage_bytes(&self, org: Id) -> anyhow::Result<u64> {
        self.db
            .one(
                "SELECT COALESCE(SUM(LENGTH(o.ciphertext)), 0) AS bytes FROM objects o JOIN stores s ON s.id = o.store WHERE s.org = $1",
                params![org],
            )?
            .uint("bytes")
    }
}

#[cfg(test)]
mod tests {
    use pasejo_server_core::plans::Status;

    use super::*;
    use crate::memory::Memory;

    #[test]
    fn storage_counts_every_kept_version_of_the_organizations_stores() {
        let db = OrganizationDatabase::open(Memory::new()).unwrap();
        let (org, other) = (Id::random(), Id::random());
        assert_eq!(db.storage_bytes(org).unwrap(), 0);
        let object = Id::random();
        for (owner, sizes) in [(org, &[3_usize, 5][..]), (other, &[100])] {
            let store = Id::random();
            db.db
                .run(
                    "INSERT INTO stores (id, org, version, created) VALUES ($1, $2, 0, 1)",
                    params![store, owner],
                )
                .unwrap();
            for (version, size) in (1_u64..).zip(sizes) {
                db.db
                    .run(
                        "INSERT INTO objects (store, id, version, epoch, ciphertext, created) VALUES ($1, $2, $3, 0, $4, 1)",
                        params![store, object, version, vec![0_u8; *size]],
                    )
                    .unwrap();
            }
        }
        assert_eq!(db.storage_bytes(org).unwrap(), 8);
        assert_eq!(db.storage_bytes(other).unwrap(), 100);
    }

    #[test]
    fn a_late_push_does_not_undo_a_newer_record() {
        let db = OrganizationDatabase::open(Memory::new()).unwrap();
        let org = Id::random();
        assert_eq!(db.plan_record(org).unwrap(), None);
        let active = PlanRecord::active("team", 10);
        let lapsed = active.with_status(Status::Lapsed, 20);
        assert!(db.put_plan_record(org, &lapsed).unwrap());
        assert!(!db.put_plan_record(org, &active).unwrap());
        assert_eq!(db.plan_record(org).unwrap(), Some(lapsed.clone()));
        assert!(db.put_plan_record(org, &lapsed).unwrap());
        assert_eq!(db.plan_record(Id::random()).unwrap(), None);
    }
}
