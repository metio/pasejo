// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`PasskeyStorage`].

use pasejo_protocol::encoding::b64;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::passkeys::{
    AccountEvent, AccountEventDraft, AccountKeys, AccountRefusal, Authority, HeldPasskey,
    StoredCredential, cose_algorithm,
};
use pasejo_server_core::storage::StorageResult;
use pasejo_server_core::storage::passkeys::{
    NewAccount, NewPasskey, PasskeyStorage, PasskeySummary,
};
use sqlx::any::AnyRow;
use sqlx::{Any, AnyConnection, Row, Transaction};

use crate::db::{self, Db, to_i64};

/// Locks the account of `user` until `transaction` ends, so that concurrent
/// changes of one account run one after the other. SQLite's transactions hold
/// the whole database already.
async fn lock_account(
    db: &Db,
    transaction: &mut Transaction<'static, Any>,
    user: Id,
) -> anyhow::Result<()> {
    if !db.is_sqlite() {
        sqlx::query("SELECT id FROM users WHERE id = $1 FOR UPDATE")
            .bind(user.to_string())
            .fetch_optional(&mut **transaction)
            .await?;
    }
    Ok(())
}

/// The passkeys of `user` and its refusal of classic ones, as `connection`
/// sees them.
async fn read_keys(
    db: &Db,
    connection: &mut AnyConnection,
    user: Id,
) -> anyhow::Result<AccountKeys> {
    let refuses_classic = sqlx::query(db.sql("SELECT refuse_classic FROM users WHERE id = $1"))
        .bind(user.to_string())
        .fetch_optional(&mut *connection)
        .await?
        .map(|row| row.try_get::<i64, _>("refuse_classic"))
        .transpose()?
        .is_some_and(|refuses| refuses != 0);
    let held = sqlx::query(db.sql(
        "SELECT credential_id, static_state FROM passkeys WHERE user_id = $1 ORDER BY created, credential_id",
    ))
    .bind(user.to_string())
    .fetch_all(&mut *connection)
    .await?
    .iter()
    .map(|row| {
        Ok(HeldPasskey {
            id: row.try_get("credential_id")?,
            algorithm: cose_algorithm(&row.try_get::<Vec<u8>, _>("static_state")?),
        })
    })
    .collect::<anyhow::Result<_>>()?;
    Ok(AccountKeys {
        refuses_classic,
        held,
    })
}

/// Locks the account of `user` and reads its keys for a change that
/// `transaction` makes.
async fn locked_keys(
    db: &Db,
    transaction: &mut Transaction<'static, Any>,
    user: Id,
) -> anyhow::Result<AccountKeys> {
    lock_account(db, transaction, user).await?;
    read_keys(db, transaction, user).await
}

/// Appends `draft` to `user`'s chain inside `transaction`. The primary key
/// `(user_id, seq)` refuses a second event at the same place.
async fn append(
    db: &Db,
    transaction: &mut Transaction<'static, Any>,
    user: Id,
    draft: &AccountEventDraft,
) -> anyhow::Result<AccountEvent> {
    // A concurrent append waits for this one instead of failing on the taken
    // sequence number.
    lock_account(db, transaction, user).await?;
    let head = sqlx::query(
        db.sql("SELECT event FROM account_events WHERE user_id = $1 ORDER BY seq DESC LIMIT 1"),
    )
    .bind(user.to_string())
    .fetch_optional(&mut **transaction)
    .await?;
    let previous: Option<AccountEvent> = head
        .map(|row| -> anyhow::Result<AccountEvent> {
            let text: String = row.try_get("event")?;
            Ok(serde_json::from_str(&text)?)
        })
        .transpose()?;
    let event = AccountEvent::next(user, previous.as_ref(), draft);
    sqlx::query(db.sql("INSERT INTO account_events (user_id, seq, event) VALUES ($1, $2, $3)"))
        .bind(user.to_string())
        .bind(to_i64(event.seq))
        .bind(serde_json::to_string(&event)?)
        .execute(&mut **transaction)
        .await?;
    Ok(event)
}

/// Inserts a passkey inside `transaction`; answers `false` when its
/// credential identifier is taken.
async fn insert_passkey(
    db: &Db,
    transaction: &mut Transaction<'static, Any>,
    passkey: &NewPasskey<'_>,
) -> anyhow::Result<bool> {
    let taken = sqlx::query(db.sql("SELECT 1 AS taken FROM passkeys WHERE credential_id = $1"))
        .bind(passkey.id.to_vec())
        .fetch_optional(&mut **transaction)
        .await?
        .is_some();
    if taken {
        return Ok(false);
    }
    sqlx::query(db.sql("INSERT INTO passkeys (credential_id, user_id, static_state, dynamic_state, transports, label, created, last_used) VALUES ($1, $2, $3, $4, $5, $6, $7, NULL)"))
        .bind(passkey.id.to_vec())
        .bind(passkey.user.to_string())
        .bind(passkey.static_state.to_vec())
        .bind(passkey.dynamic_state.to_vec())
        .bind(i64::from(passkey.transports))
        .bind(passkey.label.to_owned())
        .bind(to_i64(passkey.created))
        .execute(&mut **transaction)
        .await?;
    Ok(true)
}

async fn insert_codes(
    db: &Db,
    transaction: &mut Transaction<'static, Any>,
    user: Id,
    codes: &[[u8; 32]],
    created: Millis,
) -> anyhow::Result<()> {
    for code in codes {
        sqlx::query(db.sql(
            "INSERT INTO recovery_codes (code_hash, user_id, created, spent) VALUES ($1, $2, $3, NULL)",
        ))
        .bind(code.to_vec())
        .bind(user.to_string())
        .bind(to_i64(created))
        .execute(&mut **transaction)
        .await?;
    }
    Ok(())
}

fn summary(row: &AnyRow) -> anyhow::Result<PasskeySummary> {
    Ok(PasskeySummary {
        id: row.try_get("credential_id")?,
        algorithm: cose_algorithm(&row.try_get::<Vec<u8>, _>("static_state")?),
        label: row.try_get("label")?,
        created: db::uint(row, "created")?,
        last_used: row.try_get::<Option<i64>, _>("last_used")?.map(db::to_u64),
    })
}

impl PasskeyStorage for Db {
    async fn create_account(&self, account: NewAccount<'_>) -> StorageResult<Option<AccountEvent>> {
        let mut transaction = self.begin().await?;
        if !insert_passkey(self, &mut transaction, &account.passkey).await? {
            return Ok(None);
        }
        let user = account.user;
        sqlx::query(self.sql("INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, $4, $5, $6, 1, $7)"))
            .bind(user.id.to_string())
            .bind(user.issuer.to_owned())
            .bind(user.subject.to_owned())
            .bind(user.email.to_owned())
            .bind(user.name.to_owned())
            .bind(i64::from(user.machine))
            .bind(to_i64(user.created))
            .execute(&mut *transaction)
            .await?;
        insert_codes(
            self,
            &mut transaction,
            user.id,
            account.recovery_codes,
            user.created,
        )
        .await?;
        let event = append(self, &mut transaction, user.id, account.event).await?;
        transaction.commit().await?;
        Ok(Some(event))
    }

    async fn add_passkey(
        &self,
        passkey: NewPasskey<'_>,
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>> {
        let mut transaction = self.begin().await?;
        let keys = locked_keys(self, &mut transaction, passkey.user).await?;
        if let Err(refusal) = keys.may_add(by, cose_algorithm(passkey.static_state)) {
            return Ok(Err(refusal));
        }
        if !insert_passkey(self, &mut transaction, &passkey).await? {
            return Ok(Err(AccountRefusal::Registered));
        }
        let event = append(self, &mut transaction, passkey.user, event).await?;
        transaction.commit().await?;
        Ok(Ok(event))
    }

    async fn remove_passkey(
        &self,
        user: Id,
        id: &[u8],
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>> {
        let mut transaction = self.begin().await?;
        let keys = locked_keys(self, &mut transaction, user).await?;
        if let Err(refusal) = keys.may_remove(by, id) {
            return Ok(Err(refusal));
        }
        sqlx::query(self.sql("DELETE FROM passkeys WHERE user_id = $1 AND credential_id = $2"))
            .bind(user.to_string())
            .bind(id.to_vec())
            .execute(&mut *transaction)
            .await?;
        let event = append(self, &mut transaction, user, event).await?;
        transaction.commit().await?;
        Ok(Ok(event))
    }

    async fn account_keys(&self, user: Id) -> StorageResult<AccountKeys> {
        let mut connection = self.pool().acquire().await?;
        Ok(read_keys(self, &mut connection, user).await?)
    }

    async fn set_classic_refusal(
        &self,
        user: Id,
        refuse: bool,
        by: Authority<'_>,
        event: &AccountEventDraft,
    ) -> StorageResult<Result<Option<AccountEvent>, AccountRefusal>> {
        let mut transaction = self.begin().await?;
        let keys = locked_keys(self, &mut transaction, user).await?;
        if let Err(refusal) = keys.may_set_refusal(by, refuse) {
            return Ok(Err(refusal));
        }
        if keys.refuses_classic == refuse {
            return Ok(Ok(None));
        }
        sqlx::query(self.sql("UPDATE users SET refuse_classic = $1 WHERE id = $2"))
            .bind(i64::from(refuse))
            .bind(user.to_string())
            .execute(&mut *transaction)
            .await?;
        let event = append(self, &mut transaction, user, event).await?;
        transaction.commit().await?;
        Ok(Ok(Some(event)))
    }

    async fn passkey(&self, id: &[u8]) -> StorageResult<Option<StoredCredential>> {
        let row = sqlx::query(self.sql(
            "SELECT user_id, static_state, dynamic_state FROM passkeys WHERE credential_id = $1",
        ))
        .bind(id.to_vec())
        .fetch_optional(self.pool())
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(StoredCredential {
            id: id.to_vec(),
            user: db::id(&row, "user_id")?,
            static_state: row.try_get("static_state")?,
            dynamic_state: row.try_get("dynamic_state")?,
        }))
    }

    async fn passkeys_of(&self, user: Id) -> StorageResult<Vec<PasskeySummary>> {
        let rows = sqlx::query(self.sql(
            "SELECT credential_id, static_state, label, created, last_used FROM passkeys WHERE user_id = $1 ORDER BY created, credential_id",
        ))
        .bind(user.to_string())
        .fetch_all(self.pool())
        .await?;
        Ok(rows.iter().map(summary).collect::<anyhow::Result<_>>()?)
    }

    async fn record_passkey_use(
        &self,
        id: &[u8],
        dynamic_state: Option<&[u8]>,
        time: Millis,
    ) -> StorageResult<()> {
        match dynamic_state {
            Some(state) => {
                sqlx::query(self.sql(
                    "UPDATE passkeys SET dynamic_state = $1, last_used = $2 WHERE credential_id = $3",
                ))
                .bind(state.to_vec())
                .bind(to_i64(time))
                .bind(id.to_vec())
                .execute(self.pool())
                .await?;
            }
            None => {
                sqlx::query(
                    self.sql("UPDATE passkeys SET last_used = $1 WHERE credential_id = $2"),
                )
                .bind(to_i64(time))
                .bind(id.to_vec())
                .execute(self.pool())
                .await?;
            }
        }
        Ok(())
    }

    async fn replace_recovery_codes(
        &self,
        user: Id,
        codes: &[[u8; 32]],
        by: Authority<'_>,
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<Result<AccountEvent, AccountRefusal>> {
        let mut transaction = self.begin().await?;
        let keys = locked_keys(self, &mut transaction, user).await?;
        if let Err(refusal) = keys.may_replace_codes(by) {
            return Ok(Err(refusal));
        }
        sqlx::query(self.sql("DELETE FROM recovery_codes WHERE user_id = $1"))
            .bind(user.to_string())
            .execute(&mut *transaction)
            .await?;
        insert_codes(self, &mut transaction, user, codes, time).await?;
        let event = append(self, &mut transaction, user, event).await?;
        transaction.commit().await?;
        Ok(Ok(event))
    }

    async fn spend_recovery_code(
        &self,
        hash: &[u8; 32],
        event: &AccountEventDraft,
        time: Millis,
    ) -> StorageResult<Option<Id>> {
        let mut transaction = self.begin().await?;
        let row = sqlx::query(
            self.sql("SELECT user_id FROM recovery_codes WHERE code_hash = $1 AND spent IS NULL"),
        )
        .bind(hash.to_vec())
        .fetch_optional(&mut *transaction)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let user = db::id(&row, "user_id")?;
        // Before the code's row, the order a replacement of the codes takes the
        // two in; the other order could deadlock with it.
        lock_account(self, &mut transaction, user).await?;
        let spent = sqlx::query(
            self.sql("UPDATE recovery_codes SET spent = $1 WHERE code_hash = $2 AND spent IS NULL"),
        )
        .bind(to_i64(time))
        .bind(hash.to_vec())
        .execute(&mut *transaction)
        .await?
        .rows_affected();
        if spent == 0 {
            return Ok(None);
        }
        append(self, &mut transaction, user, event).await?;
        transaction.commit().await?;
        Ok(Some(user))
    }

    async fn recovery_codes_left(&self, user: Id) -> StorageResult<u64> {
        let row = sqlx::query(self.sql(
            "SELECT COUNT(*) AS left_codes FROM recovery_codes WHERE user_id = $1 AND spent IS NULL",
        ))
        .bind(user.to_string())
        .fetch_one(self.pool())
        .await?;
        Ok(db::uint(&row, "left_codes")?)
    }

    async fn spend_challenge(&self, challenge: &[u8], expires: Millis) -> StorageResult<bool> {
        let result = sqlx::query(self.sql("INSERT INTO nonces (nonce, expires) VALUES ($1, $2)"))
            .bind(format!("webauthn:{}", b64(challenge)))
            .bind(to_i64(expires))
            .execute(self.pool())
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(error) if is_unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn append_account_event(
        &self,
        user: Id,
        event: &AccountEventDraft,
    ) -> StorageResult<AccountEvent> {
        let mut transaction = self.begin().await?;
        let event = append(self, &mut transaction, user, event).await?;
        transaction.commit().await?;
        Ok(event)
    }

    async fn account_events(&self, user: Id) -> StorageResult<Vec<AccountEvent>> {
        let rows = sqlx::query(
            self.sql("SELECT event FROM account_events WHERE user_id = $1 ORDER BY seq"),
        )
        .bind(user.to_string())
        .fetch_all(self.pool())
        .await?;
        Ok(rows
            .iter()
            .map(|row| -> anyhow::Result<AccountEvent> {
                let text: String = row.try_get("event")?;
                Ok(serde_json::from_str(&text)?)
            })
            .collect::<anyhow::Result<_>>()?)
    }
}
