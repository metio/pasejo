// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! [`PasskeyStorage`] of an account object.

use pasejo_protocol::encoding::b64;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::passkeys::{
    AccountEvent, AccountEventDraft, StoredCredential, cose_algorithm,
};
use pasejo_server_core::storage::passkeys::{
    NewAccount, NewPasskey, PasskeyStorage, PasskeySummary, Removal,
};
use pasejo_server_core::storage::{StorageError, StorageResult};

use super::AccountDatabase;
use crate::params;
use crate::sql::{Connection, Row};

/// What a transaction that writes nothing answers, so that it rolls back.
enum Refused {
    Nothing,
    Storage(StorageError),
}

impl From<StorageError> for Refused {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

impl From<anyhow::Error> for Refused {
    fn from(error: anyhow::Error) -> Self {
        Self::Storage(error.into())
    }
}

/// Answers `None` for a refused transaction, which wrote nothing.
fn unless_refused<T>(result: Result<T, Refused>) -> StorageResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Refused::Nothing) => Ok(None),
        Err(Refused::Storage(error)) => Err(error),
    }
}

fn summary(row: &Row) -> anyhow::Result<PasskeySummary> {
    Ok(PasskeySummary {
        id: row.blob("credential_id")?,
        algorithm: cose_algorithm(&row.blob("static_state")?),
        label: row.text("label")?,
        created: row.uint("created")?,
        last_used: row.optional_uint("last_used")?,
    })
}

impl<C: Connection> AccountDatabase<C> {
    /// Appends `draft` to `user`'s chain. Callers run it inside a
    /// transaction; the primary key `(user_id, seq)` refuses a second
    /// event at the same place.
    fn append(&self, user: Id, draft: &AccountEventDraft) -> anyhow::Result<AccountEvent> {
        let previous: Option<AccountEvent> = self
            .db
            .optional(
                "SELECT event FROM account_events WHERE user_id = $1 ORDER BY seq DESC LIMIT 1",
                params![user],
            )?
            .map(|row| row.json("event"))
            .transpose()?;
        let event = AccountEvent::next(user, previous.as_ref(), draft);
        self.db.run(
            "INSERT INTO account_events (user_id, seq, event) VALUES ($1, $2, $3)",
            params![user, event.seq, serde_json::to_string(&event)?],
        )?;
        Ok(event)
    }

    /// Inserts a passkey; answers `false` when its credential identifier
    /// is taken.
    fn insert_passkey(&self, passkey: &NewPasskey<'_>) -> anyhow::Result<bool> {
        self.db.exists(
            "INSERT INTO passkeys (credential_id, user_id, static_state, dynamic_state, transports, label, created, last_used) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL) ON CONFLICT DO NOTHING RETURNING credential_id",
            params![
                passkey.id,
                passkey.user,
                passkey.static_state,
                passkey.dynamic_state,
                u64::from(passkey.transports),
                passkey.label,
                passkey.created
            ],
        )
    }

    fn insert_codes(&self, user: Id, codes: &[[u8; 32]], created: Millis) -> anyhow::Result<()> {
        for code in codes {
            self.db.run(
                "INSERT INTO recovery_codes (code_hash, user_id, created, spent) VALUES ($1, $2, $3, NULL)",
                params![code.as_slice(), user, created],
            )?;
        }
        Ok(())
    }
}

impl<C: Connection> PasskeyStorage for AccountDatabase<C> {
    async fn create_account(&self, account: NewAccount<'_>) -> StorageResult<Option<AccountEvent>> {
        unless_refused(self.db.transaction(|| {
            if !self.insert_passkey(&account.passkey)? {
                return Err(Refused::Nothing);
            }
            let user = account.user;
            self.insert_user_row(user)?;
            self.insert_codes(user.id, account.recovery_codes, user.created)?;
            Ok(self.append(user.id, account.event)?)
        }))
    }

    async fn add_passkey(
        &self,
        passkey: NewPasskey<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Option<AccountEvent>> {
        unless_refused(self.db.transaction(|| {
            if !self.insert_passkey(&passkey)? {
                return Err(Refused::Nothing);
            }
            Ok(self.append(passkey.user, event)?)
        }))
    }

    async fn remove_passkey(
        &self,
        user: Id,
        id: &[u8],
        event: &AccountEventDraft,
    ) -> StorageResult<Removal> {
        let outcome = self.db.transaction(|| -> Result<Removal, Refused> {
            let held = self.db.query(
                "SELECT credential_id FROM passkeys WHERE user_id = $1",
                params![user],
            )?;
            let held = held
                .iter()
                .map(|row| row.blob("credential_id"))
                .collect::<anyhow::Result<Vec<_>>>()?;
            if !held.iter().any(|held| held == id) {
                return Ok(Removal::Unknown);
            }
            if held.len() < 2 {
                return Ok(Removal::Last);
            }
            self.db.query(
                "DELETE FROM passkeys WHERE user_id = $1 AND credential_id = $2 RETURNING credential_id",
                params![user, id],
            )?;
            Ok(Removal::Removed(self.append(user, event)?))
        });
        match outcome {
            Ok(removal) => Ok(removal),
            Err(Refused::Nothing) => Ok(Removal::Unknown),
            Err(Refused::Storage(error)) => Err(error),
        }
    }

    async fn passkey(&self, id: &[u8]) -> StorageResult<Option<StoredCredential>> {
        Ok(self
            .db
            .optional(
                "SELECT user_id, static_state, dynamic_state FROM passkeys WHERE credential_id = $1",
                params![id],
            )?
            .map(|row| -> anyhow::Result<_> {
                Ok(StoredCredential {
                    id: id.to_vec(),
                    user: row.id("user_id")?,
                    static_state: row.blob("static_state")?,
                    dynamic_state: row.blob("dynamic_state")?,
                })
            })
            .transpose()?)
    }

    async fn passkeys_of(&self, user: Id) -> StorageResult<Vec<PasskeySummary>> {
        Ok(self
            .db
            .query(
                "SELECT credential_id, static_state, label, created, last_used FROM passkeys WHERE user_id = $1 ORDER BY created, credential_id",
                params![user],
            )?
            .iter()
            .map(summary)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn record_passkey_use(
        &self,
        id: &[u8],
        dynamic_state: Option<&[u8]>,
        time: Millis,
    ) -> StorageResult<()> {
        match dynamic_state {
            Some(state) => self.db.run(
                "UPDATE passkeys SET dynamic_state = $1, last_used = $2 WHERE credential_id = $3",
                params![state, time, id],
            )?,
            None => self.db.run(
                "UPDATE passkeys SET last_used = $1 WHERE credential_id = $2",
                params![time, id],
            )?,
        }
        Ok(())
    }

    async fn replace_recovery_codes(
        &self,
        user: Id,
        codes: &[[u8; 32]],
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<AccountEvent> {
        self.db.transaction(|| {
            self.db.run(
                "DELETE FROM recovery_codes WHERE user_id = $1",
                params![user],
            )?;
            self.insert_codes(user, codes, time)?;
            Ok(self.append(user, event)?)
        })
    }

    async fn spend_recovery_code(
        &self,
        hash: &[u8; 32],
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<Option<Id>> {
        unless_refused(self.db.transaction(|| {
            let Some(row) = self.db.optional(
                "UPDATE recovery_codes SET spent = $1 WHERE code_hash = $2 AND spent IS NULL RETURNING user_id",
                params![time, hash.as_slice()],
            )?
            else {
                return Err(Refused::Nothing);
            };
            let user = row.id("user_id")?;
            self.append(user, event)?;
            Ok(user)
        }))
    }

    async fn recovery_codes_left(&self, user: Id) -> StorageResult<u64> {
        Ok(self
            .db
            .one(
                "SELECT COUNT(*) AS left_codes FROM recovery_codes WHERE user_id = $1 AND spent IS NULL",
                params![user],
            )?
            .uint("left_codes")?)
    }

    /// Spent challenges share the request nonces' table under a prefix of
    /// their own, as in the self-hosted backend, so expiry prunes both.
    async fn spend_challenge(&self, challenge: &[u8], expires: Millis) -> StorageResult<bool> {
        Ok(self.db.exists(
            "INSERT INTO nonces (nonce, expires) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING nonce",
            params![format!("webauthn:{}", b64(challenge)), expires],
        )?)
    }

    async fn append_account_event(
        &self,
        user: Id,
        event: &AccountEventDraft,
    ) -> StorageResult<AccountEvent> {
        self.db
            .transaction(|| Ok::<_, StorageError>(self.append(user, event)?))
    }

    async fn account_events(&self, user: Id) -> StorageResult<Vec<AccountEvent>> {
        Ok(self
            .db
            .query(
                "SELECT event FROM account_events WHERE user_id = $1 ORDER BY seq",
                params![user],
            )?
            .iter()
            .map(|row| row.json("event"))
            .collect::<anyhow::Result<_>>()?)
    }
}
