// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The calls to account objects an organization object still has to
//! deliver.
//!
//! What a change of the organization asks of an account (ending sessions,
//! the organizations it lists) is stored as a row of `account_effects` in
//! the transaction that stores the change, and delivered after the object
//! answered and again from its alarm until the account object accepts it.
//! A call whose answer was lost is delivered again, so the account
//! object's handlers must tolerate repeats: a membership is set rather
//! than toggled, and revoking a revoked session changes nothing.
//!
//! Calls to one account and path are delivered in the order they were
//! stored: a membership retried after a later one was delivered would
//! overwrite it. Session revocations are delivered before memberships.

use std::collections::BTreeSet;

use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::analytics::Metric;
use pasejo_server_core::api::Effect;
use pasejo_server_core::maintenance::MINUTE;
use pasejo_server_core::storage::{NewOrg, StorageResult};

use super::OrganizationDatabase;
use crate::params;
use crate::serving::{REVOKE_SESSIONS_PATH, account_call};
use crate::sql::Connection;

/// How many stored calls one round of delivery looks at.
pub const BATCH: u64 = 50;

/// How many rounds one delivery runs at most, which bounds the
/// subrequests of one invocation.
pub const ROUNDS: usize = 10;

/// The wait before the first retry of a call that failed; every further
/// failure doubles it up to [`MAX_RETRY`].
pub const FIRST_RETRY: Millis = 10_000;

/// The longest wait between two attempts of a call.
pub const MAX_RETRY: Millis = 30 * MINUTE;

/// Every this many failed attempts of one call, a delivery reports it as
/// stuck. The call is retried regardless.
pub const STUCK_EVERY: u64 = 10;

/// How long a call waits after its `attempts`-th failure.
#[must_use]
pub fn retry_after(attempts: u64) -> Millis {
    let doublings = u32::try_from(attempts.saturating_sub(1)).unwrap_or(u32::MAX);
    FIRST_RETRY
        .saturating_mul(2_u64.saturating_pow(doublings))
        .min(MAX_RETRY)
}

/// Delivers internal calls to account objects.
#[allow(async_fn_in_trait)]
pub trait AccountTransport {
    /// Posts `body` to `path` at `account`'s object. Answers whether the
    /// object accepted the call; an error means it could not be reached.
    async fn deliver(&self, account: Id, path: &str, body: &[u8]) -> anyhow::Result<bool>;
}

/// What a delivery did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Delivered {
    /// Calls the account objects accepted.
    pub accepted: usize,
    /// Calls that failed and wait for a retry.
    pub failed: usize,
    /// One metric per call whose failed attempts reached a multiple of
    /// [`STUCK_EVERY`] in this delivery.
    pub stuck: Vec<Metric>,
}

/// Session revocations first.
fn priority(path: &str) -> i64 {
    i64::from(path != REVOKE_SESSIONS_PATH)
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Stores the account calls of `effects`, due at `now`, inside the
    /// caller's transaction.
    fn store_effects(&self, effects: &[Effect], now: Millis) -> StorageResult<()> {
        for effect in effects {
            let (account, path, body) = account_call(effect)?;
            self.db.run(
                "INSERT INTO account_effects (account, path, body, priority, created, attempts, next_attempt) VALUES ($1, $2, $3, $4, $5, 0, $5)",
                params![account, path, body, priority(path), now],
            )?;
        }
        Ok(())
    }

    /// Stores the account calls of `effects` for delivery.
    ///
    /// # Errors
    ///
    /// Fails when the database does; nothing is stored then.
    pub fn enqueue_effects(&self, effects: &[Effect], now: Millis) -> StorageResult<()> {
        self.db.transaction(|| self.store_effects(effects, now))
    }

    /// Stores an entry at `seq` and the account calls of `effects` in one
    /// transaction. Answers `false` and stores nothing when another entry
    /// holds `seq`.
    ///
    /// # Errors
    ///
    /// Fails when the database does; nothing is stored then.
    pub fn append_with_effects(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        effects: &[Effect],
        now: Millis,
    ) -> StorageResult<bool> {
        self.db.transaction(|| {
            if !self.insert_entry(org, seq, envelope, time)? {
                return Ok(false);
            }
            self.store_effects(effects, now)?;
            Ok(true)
        })
    }

    /// Creates the organization with its genesis and stores the account
    /// calls of `effects` in one transaction. Answers `false` and stores
    /// nothing when the organization exists.
    ///
    /// # Errors
    ///
    /// Fails when the database does; nothing is stored then.
    pub fn create_org_with_effects(
        &self,
        org: &NewOrg<'_>,
        effects: &[Effect],
        now: Millis,
    ) -> StorageResult<bool> {
        self.db.transaction(|| {
            if !self.insert_org(org)? {
                return Ok(false);
            }
            self.store_effects(effects, now)?;
            Ok(true)
        })
    }

    /// When the next stored call may be attempted: the earliest attempt
    /// time among the oldest calls of each account and path, since a call
    /// waits for the ones stored before it. `None` when nothing waits.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn effects_due(&self) -> anyhow::Result<Option<Millis>> {
        self.db
            .one(
                "SELECT MIN(next_attempt) AS due FROM account_effects e WHERE NOT EXISTS (SELECT 1 FROM account_effects o WHERE o.account = e.account AND o.path = e.path AND o.id < e.id)",
                &[],
            )?
            .optional_uint("due")
    }

    /// How many calls wait for delivery.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn effects_waiting(&self) -> anyhow::Result<u64> {
        self.db
            .one("SELECT COUNT(*) AS waiting FROM account_effects", &[])?
            .uint("waiting")
    }

    /// One round: attempts each due call among the next [`BATCH`] in
    /// delivery order, unless an older call to the same account and path
    /// still waits.
    async fn deliver_round<T: AccountTransport>(
        &self,
        transport: &T,
        now: Millis,
    ) -> anyhow::Result<Delivered> {
        let rows = self.db.query(
            "SELECT id, account, path, body, attempts, next_attempt FROM account_effects ORDER BY priority, id LIMIT $1",
            params![BATCH],
        )?;
        let mut waiting = BTreeSet::new();
        let mut delivered = Delivered::default();
        for row in rows {
            let id = row.uint("id")?;
            let key = (row.id("account")?, row.text("path")?);
            if waiting.contains(&key) {
                continue;
            }
            if row.uint("next_attempt")? > now {
                waiting.insert(key);
                continue;
            }
            let (account, path) = &key;
            let accepted = transport
                .deliver(*account, path, &row.blob("body")?)
                .await
                .unwrap_or(false);
            if accepted {
                self.db
                    .run("DELETE FROM account_effects WHERE id = $1", params![id])?;
                delivered.accepted += 1;
            } else {
                let attempts = row.uint("attempts")? + 1;
                self.db.run(
                    "UPDATE account_effects SET attempts = $2, next_attempt = $3 WHERE id = $1",
                    params![id, attempts, now.saturating_add(retry_after(attempts))],
                )?;
                delivered.failed += 1;
                if attempts % STUCK_EVERY == 0 {
                    delivered.stuck.push(Metric::StuckEffect {
                        revocation: path == REVOKE_SESSIONS_PATH,
                        attempts,
                    });
                }
                waiting.insert(key);
            }
        }
        Ok(delivered)
    }

    /// Delivers the due calls, round after round while a round got one
    /// accepted (so calls stored meanwhile go out too), at most
    /// [`ROUNDS`] rounds. A call that fails waits with backoff.
    ///
    /// Two deliveries of one object must not run at once: the second could
    /// deliver a call the first is still waiting on and then a later call
    /// to the same account, which the first's retry would overwrite.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub async fn deliver_effects<T: AccountTransport>(
        &self,
        transport: &T,
        now: Millis,
    ) -> anyhow::Result<Delivered> {
        let mut total = Delivered::default();
        for _ in 0..ROUNDS {
            let round = self.deliver_round(transport, now).await?;
            total.accepted += round.accepted;
            total.failed += round.failed;
            total.stuck.extend(round.stuck);
            if round.accepted == 0 {
                break;
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_back_off_up_to_a_limit() {
        assert_eq!(retry_after(1), FIRST_RETRY);
        assert_eq!(retry_after(2), 2 * FIRST_RETRY);
        assert_eq!(retry_after(4), 8 * FIRST_RETRY);
        assert_eq!(retry_after(20), MAX_RETRY);
        assert_eq!(retry_after(u64::MAX), MAX_RETRY);
    }
}
