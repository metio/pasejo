// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The storage of one account object.
//!
//! Every account has one Durable Object, whose database holds the person,
//! their sessions and request nonces, the sign-ins in progress and their
//! passkeys. Routing a call to the object of the right account is the
//! front Worker's; the object answers from whatever rows it holds.

mod passkeys;

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::auth::{SessionKind, SessionRecord, SessionSource};
use pasejo_server_core::flows::DeviceGrant;
use pasejo_server_core::storage::{
    AccountStorage, AppLogin, AppReturn, ApprovalFlow, ExpiryCutoffs, NewDeviceGrant, NewSession,
    NewUser, PendingGrant, SessionSummary, SignInFlow, StorageError, StorageResult, WebLogin,
};

use crate::grant::Grants;
use crate::params;
use crate::schema;
use crate::sql::{Connection, Database, Row, Value};

/// The storage of one account, over its object's database.
#[derive(Debug, Clone)]
pub struct AccountDatabase<C> {
    pub(crate) db: Database<C>,
}

impl<C: Connection> AccountDatabase<C> {
    /// Opens the account's database over `connection`, migrating its
    /// schema first.
    ///
    /// # Errors
    ///
    /// Fails when the schema cannot be applied.
    pub fn open(connection: C) -> anyhow::Result<Self> {
        let db = Database::new(connection);
        schema::apply(&db, schema::ACCOUNT)?;
        Ok(Self { db })
    }

    /// Inserts an active user.
    fn insert_user_row(&self, user: NewUser<'_>) -> anyhow::Result<()> {
        self.db.run(
            "INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, $4, $5, $6, 1, $7)",
            params![
                user.id,
                user.issuer,
                user.subject,
                user.email,
                user.name,
                user.machine,
                user.created
            ],
        )
    }

    /// Runs an `UPDATE … RETURNING` and answers how many rows it changed.
    fn changed(&self, sql: &str, params: &[Value]) -> anyhow::Result<u64> {
        Ok(u64::try_from(self.db.query(sql, params)?.len()).unwrap_or(u64::MAX))
    }

    /// Ends the live sessions bound to `signing_key` and answers how many.
    ///
    /// # Errors
    ///
    /// Fails when the database does.
    pub fn end_sessions_of_key(&self, signing_key: &PublicKey) -> StorageResult<u64> {
        Ok(self.changed(
            "UPDATE sessions SET revoked = 1 WHERE signing_key = $1 AND revoked = 0 RETURNING token_hash",
            params![signing_key.bytes()],
        )?)
    }
}

fn summary(row: &Row) -> anyhow::Result<UserSummary> {
    Ok(UserSummary {
        id: row.id("id")?,
        name: row.text("name")?,
        email: row.text("email")?,
        machine: row.flag("machine")?,
        active: row.flag("active")?,
    })
}

fn session_kind(row: &Row) -> anyhow::Result<SessionKind> {
    let kind = row.text("kind")?;
    SessionKind::parse(&kind).ok_or_else(|| anyhow::anyhow!("unknown session kind {kind}"))
}

fn session_summary(row: &Row) -> anyhow::Result<SessionSummary> {
    Ok(SessionSummary {
        token_hash: row.blob("token_hash")?,
        signing_key: row.signing_key("signing_key")?,
        kind: session_kind(row)?,
        source: row
            .optional_text("source")?
            .and_then(|source| SessionSource::parse(&source)),
        created: row.uint("created")?,
        expires: row.uint("expires")?,
        last_used: row.optional_uint("last_used")?,
    })
}

impl<C: Connection> AccountStorage for AccountDatabase<C> {
    async fn user_by_identity(&self, issuer: &str, subject: &str) -> StorageResult<Option<Id>> {
        Ok(self
            .db
            .optional(
                "SELECT id FROM users WHERE issuer = $1 AND subject = $2",
                params![issuer, subject],
            )?
            .map(|row| row.id("id"))
            .transpose()?)
    }

    async fn user_by_email(&self, issuer: &str, email: &str) -> StorageResult<Option<Id>> {
        Ok(self
            .db
            .optional(
                "SELECT id FROM users WHERE issuer = $1 AND email = $2 ORDER BY created LIMIT 1",
                params![issuer, email],
            )?
            .map(|row| row.id("id"))
            .transpose()?)
    }

    async fn insert_user(&self, user: NewUser<'_>) -> StorageResult<()> {
        Ok(self.insert_user_row(user)?)
    }

    async fn update_user(&self, user: Id, email: &str, name: &str) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE users SET email = $1, name = $2 WHERE id = $3",
            params![email, name, user],
        )?)
    }

    async fn link_user(
        &self,
        user: Id,
        from_issuer: &str,
        issuer: &str,
        subject: &str,
        name: &str,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE users SET issuer = $1, subject = $2, name = $3 WHERE id = $4 AND issuer = $5",
            params![issuer, subject, name, user, from_issuer],
        )?)
    }

    async fn user_has_issuer(&self, user: Id, issuer: &str) -> StorageResult<bool> {
        Ok(self.db.exists(
            "SELECT 1 AS present FROM users WHERE id = $1 AND issuer = $2",
            params![user, issuer],
        )?)
    }

    async fn set_user_active(&self, user: Id, active: bool) -> StorageResult<bool> {
        Ok(self.db.exists(
            "UPDATE users SET active = $1 WHERE id = $2 RETURNING id",
            params![active, user],
        )?)
    }

    async fn user_summary(&self, user: Id) -> StorageResult<Option<UserSummary>> {
        Ok(self
            .db
            .optional(
                "SELECT id, name, email, machine, active FROM users WHERE id = $1",
                params![user],
            )?
            .map(|row| summary(&row))
            .transpose()?)
    }

    async fn user_summaries(&self) -> StorageResult<Vec<UserSummary>> {
        Ok(self
            .db
            .query(
                "SELECT id, name, email, machine, active FROM users ORDER BY created",
                &[],
            )?
            .iter()
            .map(summary)
            .collect::<anyhow::Result<_>>()?)
    }

    /// Refuses a session confined to an organization: the table has no
    /// columns for its binding, and without them it would reach every
    /// organization of the account.
    async fn insert_session(&self, session: NewSession<'_>) -> StorageResult<()> {
        if session.binding.is_some() {
            return Err(anyhow::anyhow!("an account object stores no session of a binding").into());
        }
        Ok(self.db.run(
            "INSERT INTO sessions (token_hash, user_id, signing_key, kind, source, created, expires, revoked) VALUES ($1, $2, $3, $4, $5, $6, $7, 0)",
            params![
                session.token_hash,
                session.user,
                session.signing_key.bytes(),
                session.kind.label(),
                session.source.map(|source| source.label().to_owned()),
                session.created,
                session.expires
            ],
        )?)
    }

    async fn session(&self, token_hash: &[u8]) -> StorageResult<Option<SessionRecord>> {
        let Some(row) = self.db.optional(
            "SELECT s.user_id, s.signing_key, s.kind, s.expires, s.last_used, s.revoked, u.active FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1",
            params![token_hash],
        )?
        else {
            return Ok(None);
        };
        Ok(Some(SessionRecord {
            token_hash: token_hash.to_vec(),
            user: row.optional_id("user_id")?,
            signing_key: row.signing_key("signing_key")?,
            kind: session_kind(&row)?,
            expires: row.uint("expires")?,
            last_used: row.optional_uint("last_used")?,
            revoked: row.flag("revoked")?,
            user_active: row.optional_int("active")?.map(|active| active == 1),
            binding: None,
        }))
    }

    async fn touch_session(&self, token_hash: &[u8], now: Millis) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE sessions SET last_used = $1 WHERE token_hash = $2",
            params![now, token_hash],
        )?)
    }

    async fn sessions_of_user(&self, user: Id, now: Millis) -> StorageResult<Vec<SessionSummary>> {
        Ok(self
            .db
            .query(
                "SELECT token_hash, signing_key, kind, source, created, expires, last_used FROM sessions WHERE user_id = $1 AND revoked = 0 AND expires > $2 ORDER BY created DESC",
                params![user, now],
            )?
            .iter()
            .map(session_summary)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn revoke_other_sessions(
        &self,
        user: Id,
        keep: &[u8],
        now: Millis,
    ) -> StorageResult<u64> {
        Ok(self.changed(
            "UPDATE sessions SET revoked = 1 WHERE user_id = $1 AND token_hash <> $2 AND revoked = 0 AND expires > $3 RETURNING token_hash",
            params![user, keep, now],
        )?)
    }

    async fn revoke_session(&self, token_hash: &[u8]) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE sessions SET revoked = 1 WHERE token_hash = $1",
            params![token_hash],
        )?)
    }

    async fn revoke_sessions_of_user(&self, user: Id) -> StorageResult<u64> {
        Ok(self.changed(
            "UPDATE sessions SET revoked = 1 WHERE user_id = $1 AND revoked = 0 RETURNING token_hash",
            params![user],
        )?)
    }

    /// Every session here spans the account's organizations, so the
    /// organization narrows nothing.
    async fn revoke_sessions_of_key(
        &self,
        signing_key: &PublicKey,
        _org: Id,
    ) -> StorageResult<u64> {
        self.end_sessions_of_key(signing_key)
    }

    /// Counts every session of the kind, revoked before or not, as the
    /// self-hosted backend's statement does.
    async fn revoke_sessions_of_kind(&self, kind: SessionKind) -> StorageResult<u64> {
        Ok(self.changed(
            "UPDATE sessions SET revoked = 1 WHERE kind = $1 RETURNING token_hash",
            params![kind.label()],
        )?)
    }

    async fn remember_nonce(&self, nonce: &str, expires: Millis) -> StorageResult<bool> {
        Ok(self.db.exists(
            "INSERT INTO nonces (nonce, expires) VALUES ($1, $2) ON CONFLICT DO NOTHING RETURNING nonce",
            params![nonce, expires],
        )?)
    }

    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool> {
        Grants(&self.db).user_code_taken(user_code).await
    }

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()> {
        Grants(&self.db).insert_device_grant(grant).await
    }

    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>> {
        Grants(&self.db).device_grant(code_hash).await
    }

    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()> {
        Grants(&self.db).record_grant_poll(code_hash, time).await
    }

    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool> {
        Grants(&self.db).consume_device_grant(code_hash).await
    }

    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>> {
        Grants(&self.db).pending_grant(user_code, now).await
    }

    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool> {
        Grants(&self.db)
            .decide_device_grant(user_code, user, approved, now)
            .await
    }

    async fn insert_flow(&self, flow: &SignInFlow) -> StorageResult<()> {
        let app = flow.app.as_ref();
        Ok(self.db.run(
            "INSERT INTO oidc_flows (state, nonce, verifier, purpose, user_code, created, user_id, approval, app_challenge, app_redirect, app_state) VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, $7, $8, $9)",
            params![
                flow.state.as_str(),
                flow.nonce.as_str(),
                flow.verifier.as_str(),
                flow.purpose.as_str(),
                flow.user_code.clone(),
                flow.created,
                app.map(|app| app.challenge.clone()),
                app.map(|app| app.redirect.clone()),
                app.map(|app| app.state.clone())
            ],
        )?)
    }

    async fn unclaimed_flow(&self, state: &str) -> StorageResult<Option<SignInFlow>> {
        let Some(row) = self.db.optional(
            "SELECT nonce, verifier, purpose, user_code, created, app_challenge, app_redirect, app_state FROM oidc_flows WHERE state = $1 AND user_id IS NULL",
            params![state],
        )?
        else {
            return Ok(None);
        };
        let app = match (
            row.optional_text("app_challenge")?,
            row.optional_text("app_redirect")?,
            row.optional_text("app_state")?,
        ) {
            (Some(challenge), Some(redirect), Some(state)) => Some(AppReturn {
                challenge,
                redirect,
                state,
            }),
            _ => None,
        };
        Ok(Some(SignInFlow {
            state: state.to_owned(),
            nonce: row.text("nonce")?,
            verifier: row.text("verifier")?,
            purpose: row.text("purpose")?,
            user_code: row.optional_text("user_code")?,
            created: row.uint("created")?,
            app,
        }))
    }

    async fn claim_flow(&self, state: &str, user: Id, approval: &str) -> StorageResult<()> {
        Ok(self.db.run(
            "UPDATE oidc_flows SET user_id = $1, approval = $2 WHERE state = $3",
            params![user, approval, state],
        )?)
    }

    async fn flow_by_approval(&self, approval: &str) -> StorageResult<Option<ApprovalFlow>> {
        Ok(self
            .db
            .optional(
                "SELECT state, user_id, user_code, created FROM oidc_flows WHERE approval = $1",
                params![approval],
            )?
            .map(|row| -> anyhow::Result<_> {
                Ok(ApprovalFlow {
                    state: row.text("state")?,
                    user: row.optional_id("user_id")?,
                    user_code: row.optional_text("user_code")?,
                    created: row.uint("created")?,
                })
            })
            .transpose()?)
    }

    async fn delete_flow(&self, state: &str) -> StorageResult<()> {
        Ok(self
            .db
            .run("DELETE FROM oidc_flows WHERE state = $1", params![state])?)
    }

    async fn insert_web_login(
        &self,
        cookie_hash: &[u8],
        user: Id,
        expires: Millis,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO web_logins (cookie_hash, user_id, expires) VALUES ($1, $2, $3)",
            params![cookie_hash, user, expires],
        )?)
    }

    async fn take_web_login(&self, cookie_hash: &[u8]) -> StorageResult<Option<WebLogin>> {
        Ok(self
            .db
            .optional(
                "DELETE FROM web_logins WHERE cookie_hash = $1 RETURNING user_id, expires",
                params![cookie_hash],
            )?
            .map(|row| -> anyhow::Result<_> {
                Ok(WebLogin {
                    user: row.id("user_id")?,
                    expires: row.uint("expires")?,
                })
            })
            .transpose()?)
    }

    async fn insert_app_login(
        &self,
        code_hash: &[u8],
        challenge: &str,
        user: Id,
        expires: Millis,
    ) -> StorageResult<()> {
        Ok(self.db.run(
            "INSERT INTO app_logins (code_hash, challenge, user_id, expires) VALUES ($1, $2, $3, $4)",
            params![code_hash, challenge, user, expires],
        )?)
    }

    async fn take_app_login(&self, code_hash: &[u8]) -> StorageResult<Option<AppLogin>> {
        Ok(self
            .db
            .optional(
                "DELETE FROM app_logins WHERE code_hash = $1 RETURNING challenge, user_id, expires",
                params![code_hash],
            )?
            .map(|row| -> anyhow::Result<_> {
                Ok(AppLogin {
                    challenge: row.text("challenge")?,
                    user: row.id("user_id")?,
                    expires: row.uint("expires")?,
                })
            })
            .transpose()?)
    }

    async fn prune_expired(&self, cutoffs: ExpiryCutoffs) -> StorageResult<()> {
        let statements: [(&str, Millis); 6] = [
            ("DELETE FROM nonces WHERE expires < $1", cutoffs.nonces),
            (
                "DELETE FROM device_grants WHERE expires < $1",
                cutoffs.device_grants,
            ),
            ("DELETE FROM oidc_flows WHERE created < $1", cutoffs.flows),
            (
                "DELETE FROM web_logins WHERE expires < $1",
                cutoffs.web_logins,
            ),
            (
                "DELETE FROM app_logins WHERE expires < $1",
                cutoffs.app_logins,
            ),
            ("DELETE FROM sessions WHERE expires < $1", cutoffs.sessions),
        ];
        self.db.transaction(|| {
            for (statement, cutoff) in statements {
                self.db.run(statement, params![cutoff])?;
            }
            Ok::<_, StorageError>(())
        })
    }
}

#[cfg(test)]
mod tests;
