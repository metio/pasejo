// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The sqlx backend of [`AccountStorage`].

use pasejo_protocol::api::UserSummary;
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::spiffe::SpiffeId;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::auth::{Binding, SessionKind, SessionRecord, SessionSource};
use pasejo_server_core::error::is_unique_violation;
use pasejo_server_core::flows::{DeviceGrant, GrantStatus};
use pasejo_server_core::storage::{
    AccountStorage, AppLogin, AppReturn, ApprovalFlow, ExpiryCutoffs, NewDeviceGrant, NewSession,
    NewUser, PendingGrant, SessionSummary, SignInFlow, StorageResult, WebLogin,
};
use sqlx::Row;
use sqlx::any::AnyRow;

use crate::db::{self, Db, to_i64};

fn summary(row: &AnyRow) -> anyhow::Result<UserSummary> {
    Ok(UserSummary {
        id: db::id(row, "id")?,
        name: row.try_get("name")?,
        email: row.try_get("email")?,
        machine: db::uint(row, "machine")? != 0,
        active: db::uint(row, "active")? != 0,
    })
}

fn session_kind(row: &AnyRow) -> anyhow::Result<SessionKind> {
    let kind: String = row.try_get("kind")?;
    SessionKind::parse(&kind).ok_or_else(|| anyhow::anyhow!("unknown session kind {kind}"))
}

fn last_used(row: &AnyRow) -> anyhow::Result<Option<Millis>> {
    Ok(row.try_get::<Option<i64>, _>("last_used")?.map(db::to_u64))
}

fn session_summary(row: &AnyRow) -> anyhow::Result<SessionSummary> {
    Ok(SessionSummary {
        token_hash: row.try_get("token_hash")?,
        signing_key: db::public_key(row, "signing_key")?,
        kind: session_kind(row)?,
        source: row
            .try_get::<Option<String>, _>("source")?
            .and_then(|source| SessionSource::parse(&source)),
        created: db::uint(row, "created")?,
        expires: db::uint(row, "expires")?,
        last_used: last_used(row)?,
    })
}

/// The binding of a session's row, which has all three columns or none.
fn binding(row: &AnyRow) -> anyhow::Result<Option<Binding>> {
    let org = db::optional_id(row, "org")?;
    let spiffe_id: Option<String> = row.try_get("spiffe_id")?;
    let seq: Option<i64> = row.try_get("bound_seq")?;
    match (org, spiffe_id, seq) {
        (None, None, None) => Ok(None),
        (Some(org), Some(spiffe_id), Some(seq)) => Ok(Some(Binding {
            org,
            spiffe_id: SpiffeId::parse(&spiffe_id)?,
            seq: db::to_u64(seq),
        })),
        _ => anyhow::bail!("incomplete binding of a session"),
    }
}

impl AccountStorage for Db {
    async fn user_by_identity(&self, issuer: &str, subject: &str) -> StorageResult<Option<Id>> {
        let row = sqlx::query(self.sql("SELECT id FROM users WHERE issuer = $1 AND subject = $2"))
            .bind(issuer.to_owned())
            .bind(subject.to_owned())
            .fetch_optional(self.pool())
            .await?;
        Ok(row.map(|row| db::id(&row, "id")).transpose()?)
    }

    async fn user_by_email(&self, issuer: &str, email: &str) -> StorageResult<Option<Id>> {
        let row =
            sqlx::query(self.sql(
                "SELECT id FROM users WHERE issuer = $1 AND email = $2 ORDER BY created LIMIT 1",
            ))
            .bind(issuer.to_owned())
            .bind(email.to_owned())
            .fetch_optional(self.pool())
            .await?;
        Ok(row.map(|row| db::id(&row, "id")).transpose()?)
    }

    async fn insert_user(&self, user: NewUser<'_>) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO users (id, issuer, subject, email, name, machine, active, created) VALUES ($1, $2, $3, $4, $5, $6, 1, $7)"))
            .bind(user.id.to_string())
            .bind(user.issuer.to_owned())
            .bind(user.subject.to_owned())
            .bind(user.email.to_owned())
            .bind(user.name.to_owned())
            .bind(i64::from(user.machine))
            .bind(to_i64(user.created))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn update_user(&self, user: Id, email: &str, name: &str) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE users SET email = $1, name = $2 WHERE id = $3"))
            .bind(email.to_owned())
            .bind(name.to_owned())
            .bind(user.to_string())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn link_user(
        &self,
        user: Id,
        from_issuer: &str,
        issuer: &str,
        subject: &str,
        name: &str,
    ) -> StorageResult<()> {
        sqlx::query(self.sql(
            "UPDATE users SET issuer = $1, subject = $2, name = $3 WHERE id = $4 AND issuer = $5",
        ))
        .bind(issuer.to_owned())
        .bind(subject.to_owned())
        .bind(name.to_owned())
        .bind(user.to_string())
        .bind(from_issuer.to_owned())
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn user_has_issuer(&self, user: Id, issuer: &str) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("SELECT 1 AS present FROM users WHERE id = $1 AND issuer = $2"))
                .bind(user.to_string())
                .bind(issuer.to_owned())
                .fetch_optional(self.pool())
                .await?
                .is_some(),
        )
    }

    async fn set_user_active(&self, user: Id, active: bool) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("UPDATE users SET active = $1 WHERE id = $2"))
                .bind(i64::from(active))
                .bind(user.to_string())
                .execute(self.pool())
                .await?
                .rows_affected()
                > 0,
        )
    }

    async fn user_summary(&self, user: Id) -> StorageResult<Option<UserSummary>> {
        let row = sqlx::query(
            self.sql("SELECT id, name, email, machine, active FROM users WHERE id = $1"),
        )
        .bind(user.to_string())
        .fetch_optional(self.pool())
        .await?;
        Ok(row.map(|row| summary(&row)).transpose()?)
    }

    async fn user_summaries(&self) -> StorageResult<Vec<UserSummary>> {
        let rows =
            sqlx::query("SELECT id, name, email, machine, active FROM users ORDER BY created")
                .fetch_all(self.pool())
                .await?;
        Ok(rows.iter().map(summary).collect::<anyhow::Result<_>>()?)
    }

    async fn insert_session(&self, session: NewSession<'_>) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO sessions (token_hash, user_id, signing_key, kind, source, created, expires, revoked, org, spiffe_id, bound_seq) VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8, $9, $10)"))
            .bind(session.token_hash.to_vec())
            .bind(session.user.map(|user| user.to_string()))
            .bind(session.signing_key.bytes().to_vec())
            .bind(session.kind.label())
            .bind(session.source.map(|source| source.label().to_owned()))
            .bind(to_i64(session.created))
            .bind(to_i64(session.expires))
            .bind(session.binding.map(|binding| binding.org.to_string()))
            .bind(session.binding.map(|binding| binding.spiffe_id.to_string()))
            .bind(session.binding.map(|binding| to_i64(binding.seq)))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn session(&self, token_hash: &[u8]) -> StorageResult<Option<SessionRecord>> {
        let Some(row) = sqlx::query(self.sql("SELECT s.user_id, s.signing_key, s.kind, s.expires, s.last_used, s.revoked, s.org, s.spiffe_id, s.bound_seq, u.active FROM sessions s LEFT JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1"))
            .bind(token_hash.to_vec())
            .fetch_optional(self.pool())
            .await?
        else {
            return Ok(None);
        };
        Ok(Some(SessionRecord {
            token_hash: token_hash.to_vec(),
            user: db::optional_id(&row, "user_id")?,
            signing_key: db::public_key(&row, "signing_key")?,
            kind: session_kind(&row)?,
            expires: db::uint(&row, "expires")?,
            last_used: last_used(&row)?,
            revoked: db::uint(&row, "revoked")? != 0,
            user_active: row
                .try_get::<Option<i64>, _>("active")?
                .map(|active| active == 1),
            binding: binding(&row)?,
        }))
    }

    async fn touch_session(&self, token_hash: &[u8], now: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE sessions SET last_used = $1 WHERE token_hash = $2"))
            .bind(to_i64(now))
            .bind(token_hash.to_vec())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn sessions_of_user(&self, user: Id, now: Millis) -> StorageResult<Vec<SessionSummary>> {
        let rows = sqlx::query(self.sql("SELECT token_hash, signing_key, kind, source, created, expires, last_used FROM sessions WHERE user_id = $1 AND revoked = 0 AND expires > $2 ORDER BY created DESC"))
            .bind(user.to_string())
            .bind(to_i64(now))
            .fetch_all(self.pool())
            .await?;
        Ok(rows
            .iter()
            .map(session_summary)
            .collect::<anyhow::Result<_>>()?)
    }

    async fn revoke_session(&self, token_hash: &[u8]) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE sessions SET revoked = 1 WHERE token_hash = $1"))
            .bind(token_hash.to_vec())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn revoke_other_sessions(
        &self,
        user: Id,
        keep: &[u8],
        now: Millis,
    ) -> StorageResult<u64> {
        Ok(sqlx::query(self.sql(
            "UPDATE sessions SET revoked = 1 WHERE user_id = $1 AND token_hash <> $2 AND revoked = 0 AND expires > $3",
        ))
        .bind(user.to_string())
        .bind(keep.to_vec())
        .bind(to_i64(now))
        .execute(self.pool())
        .await?
        .rows_affected())
    }

    async fn revoke_sessions_of_user(&self, user: Id) -> StorageResult<u64> {
        Ok(sqlx::query(
            self.sql("UPDATE sessions SET revoked = 1 WHERE user_id = $1 AND revoked = 0"),
        )
        .bind(user.to_string())
        .execute(self.pool())
        .await?
        .rows_affected())
    }

    async fn revoke_sessions_of_key(&self, signing_key: &PublicKey, org: Id) -> StorageResult<u64> {
        Ok(sqlx::query(self.sql(
            "UPDATE sessions SET revoked = 1 WHERE signing_key = $1 AND revoked = 0 AND (org IS NULL OR org = $2)",
        ))
        .bind(signing_key.bytes().to_vec())
        .bind(org.to_string())
        .execute(self.pool())
        .await?
        .rows_affected())
    }

    async fn revoke_sessions_of_kind(&self, kind: SessionKind) -> StorageResult<u64> {
        Ok(
            sqlx::query(self.sql("UPDATE sessions SET revoked = 1 WHERE kind = $1"))
                .bind(kind.label())
                .execute(self.pool())
                .await?
                .rows_affected(),
        )
    }

    async fn remember_nonce(&self, nonce: &str, expires: Millis) -> StorageResult<bool> {
        let result = sqlx::query(self.sql("INSERT INTO nonces (nonce, expires) VALUES ($1, $2)"))
            .bind(nonce.to_owned())
            .bind(to_i64(expires))
            .execute(self.pool())
            .await;
        match result {
            Ok(_) => Ok(true),
            Err(error) if is_unique_violation(&error) => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    async fn user_code_taken(&self, user_code: &str) -> StorageResult<bool> {
        Ok(
            sqlx::query(self.sql("SELECT 1 AS taken FROM device_grants WHERE user_code = $1"))
                .bind(user_code.to_owned())
                .fetch_optional(self.pool())
                .await?
                .is_some(),
        )
    }

    async fn insert_device_grant(&self, grant: NewDeviceGrant<'_>) -> StorageResult<()> {
        sqlx::query(self.sql("INSERT INTO device_grants (code_hash, user_code, signing_key, label, created, expires, user_id, status, last_poll) VALUES ($1, $2, $3, $4, $5, $6, NULL, 'pending', 0)"))
            .bind(grant.code_hash.to_vec())
            .bind(grant.user_code.to_owned())
            .bind(grant.signing_key.bytes().to_vec())
            .bind(grant.label.to_owned())
            .bind(to_i64(grant.created))
            .bind(to_i64(grant.expires))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn device_grant(&self, code_hash: &[u8]) -> StorageResult<Option<DeviceGrant>> {
        let Some(row) = sqlx::query(self.sql("SELECT signing_key, expires, user_id, status, last_poll FROM device_grants WHERE code_hash = $1"))
            .bind(code_hash.to_vec())
            .fetch_optional(self.pool())
            .await?
        else {
            return Ok(None);
        };
        let status: String = row.try_get("status")?;
        Ok(Some(DeviceGrant {
            signing_key: db::public_key(&row, "signing_key")?,
            expires: db::uint(&row, "expires")?,
            user: db::optional_id(&row, "user_id")?,
            status: GrantStatus::parse(&status),
            last_poll: db::uint(&row, "last_poll")?,
        }))
    }

    async fn record_grant_poll(&self, code_hash: &[u8], time: Millis) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE device_grants SET last_poll = $1 WHERE code_hash = $2"))
            .bind(to_i64(time))
            .bind(code_hash.to_vec())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn consume_device_grant(&self, code_hash: &[u8]) -> StorageResult<bool> {
        Ok(sqlx::query(self.sql(
            "UPDATE device_grants SET status = 'consumed' WHERE code_hash = $1 AND status = 'approved'",
        ))
        .bind(code_hash.to_vec())
        .execute(self.pool())
        .await?
        .rows_affected()
            > 0)
    }

    async fn pending_grant(
        &self,
        user_code: &str,
        now: Millis,
    ) -> StorageResult<Option<PendingGrant>> {
        let row = sqlx::query(self.sql("SELECT label, signing_key FROM device_grants WHERE user_code = $1 AND status = 'pending' AND expires > $2"))
            .bind(user_code.to_owned())
            .bind(to_i64(now))
            .fetch_optional(self.pool())
            .await?;
        Ok(row
            .map(|row| -> anyhow::Result<_> {
                Ok(PendingGrant {
                    label: row.try_get("label")?,
                    signing_key: db::public_key(&row, "signing_key")?,
                })
            })
            .transpose()?)
    }

    async fn decide_device_grant(
        &self,
        user_code: &str,
        user: Id,
        approved: bool,
        now: Millis,
    ) -> StorageResult<bool> {
        let status = if approved {
            GrantStatus::Approved
        } else {
            GrantStatus::Denied
        };
        Ok(sqlx::query(self.sql("UPDATE device_grants SET status = $1, user_id = $2 WHERE user_code = $3 AND status = 'pending' AND expires > $4"))
            .bind(status.label())
            .bind(user.to_string())
            .bind(user_code.to_owned())
            .bind(to_i64(now))
            .execute(self.pool())
            .await?
            .rows_affected()
            > 0)
    }

    async fn insert_flow(&self, flow: &SignInFlow) -> StorageResult<()> {
        let app = flow.app.as_ref();
        sqlx::query(self.sql("INSERT INTO oidc_flows (state, nonce, verifier, purpose, user_code, created, user_id, approval, app_challenge, app_redirect, app_state) VALUES ($1, $2, $3, $4, $5, $6, NULL, NULL, $7, $8, $9)"))
            .bind(flow.state.clone())
            .bind(flow.nonce.clone())
            .bind(flow.verifier.clone())
            .bind(flow.purpose.clone())
            .bind(flow.user_code.clone())
            .bind(to_i64(flow.created))
            .bind(app.map(|app| app.challenge.clone()))
            .bind(app.map(|app| app.redirect.clone()))
            .bind(app.map(|app| app.state.clone()))
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn unclaimed_flow(&self, state: &str) -> StorageResult<Option<SignInFlow>> {
        let Some(row) = sqlx::query(self.sql("SELECT nonce, verifier, purpose, user_code, created, app_challenge, app_redirect, app_state FROM oidc_flows WHERE state = $1 AND user_id IS NULL"))
            .bind(state.to_owned())
            .fetch_optional(self.pool())
            .await?
        else {
            return Ok(None);
        };
        let challenge: Option<String> = row.try_get("app_challenge")?;
        let redirect: Option<String> = row.try_get("app_redirect")?;
        let app_state: Option<String> = row.try_get("app_state")?;
        let app = match (challenge, redirect, app_state) {
            (Some(challenge), Some(redirect), Some(state)) => Some(AppReturn {
                challenge,
                redirect,
                state,
            }),
            _ => None,
        };
        Ok(Some(SignInFlow {
            state: state.to_owned(),
            nonce: row.try_get("nonce")?,
            verifier: row.try_get("verifier")?,
            purpose: row.try_get("purpose")?,
            user_code: row.try_get("user_code")?,
            created: db::uint(&row, "created")?,
            app,
        }))
    }

    async fn claim_flow(&self, state: &str, user: Id, approval: &str) -> StorageResult<()> {
        sqlx::query(self.sql("UPDATE oidc_flows SET user_id = $1, approval = $2 WHERE state = $3"))
            .bind(user.to_string())
            .bind(approval.to_owned())
            .bind(state.to_owned())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn flow_by_approval(&self, approval: &str) -> StorageResult<Option<ApprovalFlow>> {
        let row =
            sqlx::query(self.sql(
                "SELECT state, user_id, user_code, created FROM oidc_flows WHERE approval = $1",
            ))
            .bind(approval.to_owned())
            .fetch_optional(self.pool())
            .await?;
        Ok(row
            .map(|row| -> anyhow::Result<_> {
                Ok(ApprovalFlow {
                    state: row.try_get("state")?,
                    user: db::optional_id(&row, "user_id")?,
                    user_code: row.try_get("user_code")?,
                    created: db::uint(&row, "created")?,
                })
            })
            .transpose()?)
    }

    async fn delete_flow(&self, state: &str) -> StorageResult<()> {
        sqlx::query(self.sql("DELETE FROM oidc_flows WHERE state = $1"))
            .bind(state.to_owned())
            .execute(self.pool())
            .await?;
        Ok(())
    }

    async fn insert_web_login(
        &self,
        cookie_hash: &[u8],
        user: Id,
        expires: Millis,
    ) -> StorageResult<()> {
        sqlx::query(
            self.sql("INSERT INTO web_logins (cookie_hash, user_id, expires) VALUES ($1, $2, $3)"),
        )
        .bind(cookie_hash.to_vec())
        .bind(user.to_string())
        .bind(to_i64(expires))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn take_web_login(&self, cookie_hash: &[u8]) -> StorageResult<Option<WebLogin>> {
        let Some(row) =
            sqlx::query(self.sql("SELECT user_id, expires FROM web_logins WHERE cookie_hash = $1"))
                .bind(cookie_hash.to_vec())
                .fetch_optional(self.pool())
                .await?
        else {
            return Ok(None);
        };
        sqlx::query(self.sql("DELETE FROM web_logins WHERE cookie_hash = $1"))
            .bind(cookie_hash.to_vec())
            .execute(self.pool())
            .await?;
        Ok(Some(WebLogin {
            user: db::id(&row, "user_id")?,
            expires: db::uint(&row, "expires")?,
        }))
    }

    async fn insert_app_login(
        &self,
        code_hash: &[u8],
        challenge: &str,
        user: Id,
        expires: Millis,
    ) -> StorageResult<()> {
        sqlx::query(self.sql(
            "INSERT INTO app_logins (code_hash, challenge, user_id, expires) VALUES ($1, $2, $3, $4)",
        ))
        .bind(code_hash.to_vec())
        .bind(challenge.to_owned())
        .bind(user.to_string())
        .bind(to_i64(expires))
        .execute(self.pool())
        .await?;
        Ok(())
    }

    async fn take_app_login(&self, code_hash: &[u8]) -> StorageResult<Option<AppLogin>> {
        let Some(row) = sqlx::query(
            self.sql("SELECT challenge, user_id, expires FROM app_logins WHERE code_hash = $1"),
        )
        .bind(code_hash.to_vec())
        .fetch_optional(self.pool())
        .await?
        else {
            return Ok(None);
        };
        sqlx::query(self.sql("DELETE FROM app_logins WHERE code_hash = $1"))
            .bind(code_hash.to_vec())
            .execute(self.pool())
            .await?;
        Ok(Some(AppLogin {
            challenge: row.try_get("challenge")?,
            user: db::id(&row, "user_id")?,
            expires: db::uint(&row, "expires")?,
        }))
    }

    async fn prune_expired(&self, cutoffs: ExpiryCutoffs) -> StorageResult<()> {
        let statements: [(&'static str, Millis); 6] = [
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
        for (statement, cutoff) in statements {
            sqlx::query(self.sql(statement))
                .bind(to_i64(cutoff))
                .execute(self.pool())
                .await?;
        }
        Ok(())
    }
}
