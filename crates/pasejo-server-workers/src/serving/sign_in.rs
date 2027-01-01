// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The internal calls of hosted sign-in: device grants at their grant
//! object, sessions and logout at the account object.
//!
//! The front Worker sends these calls; no client reaches an object
//! directly. Every call answers a [`Reply`], so the front passes a refusal
//! through as the object wrote it.

use std::net::IpAddr;

use pasejo_protocol::api::{AccountSessions, Me, OrgSummary, SessionsEnded, TokenResponse};
use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::Backend;
use pasejo_server_core::api::Reply;
use pasejo_server_core::api::grants::{self, GrantStorage};
use pasejo_server_core::api::logins;
use pasejo_server_core::api::passkeys::verify_sign_in;
use pasejo_server_core::api::sessions;
use pasejo_server_core::auth::{
    PERSON_LIFETIME, SessionGrant, SessionKind, SessionSource, account_token, start_session,
};
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::passkeys::{AccountEventDraft, Assertion, RelyingParty, action};
use pasejo_server_core::policy::{OperatorTable, require_network};
use pasejo_server_core::storage::AccountStorage;
use pasejo_server_core::storage::passkeys::PasskeyStorage;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::pages::{
    APP_EXCHANGE_PATH, AppExchange, Continuation, DEVICE_DECISION_PATH, DeviceDecision,
    GRANT_PENDING_PATH, Issued, PASSKEY_SIGN_IN_PATH, PasskeySignIn, Pending, PendingQuery,
    SignedIn, WEB_EXCHANGE_PATH, WebExchange,
};
use super::{AUTHENTICATE_PATH, Check, LogCache, ObjectBackend, unavailable};
use crate::grant::GrantDatabase;
use crate::plans::Catalog;
use crate::sql::Connection;
use crate::{AccountDatabase, OrganizationDatabase, params};

/// Opens a device grant at its grant object.
pub const GRANT_OPEN_PATH: &str = "/_pasejo/grant/open";
/// Redeems an approved device grant at its grant object.
pub const GRANT_REDEEM_PATH: &str = "/_pasejo/grant/redeem";
/// Approves or denies a device grant at its grant object.
pub const GRANT_DECIDE_PATH: &str = "/_pasejo/grant/decide";
/// Starts a session at the account object of its user.
pub const SESSION_PATH: &str = "/_pasejo/session";
/// Ends the session a [`Check`] proves, at its account object.
pub const LOGOUT_PATH: &str = "/_pasejo/logout";
/// Lists the account's live sessions for the session a [`SessionsCall`]
/// proves.
pub const SESSIONS_PATH: &str = "/_pasejo/sessions";
/// Ends the session a [`SessionsCall`] names.
pub const SESSION_END_PATH: &str = "/_pasejo/sessions/end";
/// Ends every session of the account but the one a [`SessionsCall`] proves.
pub const SESSIONS_END_OTHERS_PATH: &str = "/_pasejo/sessions/end-others";
/// Answers `GET /v1/me` for the session a [`Check`] proves.
pub const ME_PATH: &str = "/_pasejo/me";
/// Records or removes an organization of the account.
pub const MEMBERSHIP_PATH: &str = "/_pasejo/membership";
/// Lists the organizations of the account.
pub const MEMBERSHIPS_PATH: &str = "/_pasejo/memberships";
/// Ends the account's sessions bound to given device keys.
pub const REVOKE_SESSIONS_PATH: &str = "/_pasejo/revoke-sessions";
/// Asks an organization object whether it admits a sign-in.
pub const SIGN_IN_NETWORK_PATH: &str = "/_pasejo/sign-in-network";

/// A device grant to open under `user_code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenGrant {
    pub user_code: String,
    pub device_code: String,
    pub signing_key: PublicKey,
    pub label: String,
}

/// A poll of a device grant by the device holding `signing_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeem {
    pub device_code: String,
    pub signing_key: PublicKey,
}

/// A person's decision on the grant under `user_code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decide {
    pub user_code: String,
    pub user: Id,
    pub approved: bool,
}

/// A person session to start for `user`, bound to `signing_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonSession {
    pub user: Id,
    pub signing_key: PublicKey,
    /// The sign-in route the session comes from.
    #[serde(default)]
    pub source: Option<SessionSource>,
}

/// A request about the account's own sessions, and the identifier of the
/// session it names, if any.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionsCall {
    pub check: Check,
    #[serde(default)]
    pub id: Option<String>,
}

/// The session identifier in `path`, when it is
/// `/v1/me/sessions/<identifier>`.
#[must_use]
pub fn session_in_path(path: &str) -> Option<&str> {
    path.strip_prefix("/v1/me/sessions/")
        .filter(|id| !id.is_empty() && !id.contains('/'))
}

/// An organization of the account: one it is a member of, or one it is
/// enrolling in. `present: false` removes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub org: Id,
    pub name: String,
    pub member: bool,
    pub present: bool,
}

/// The device keys whose sessions an account object ends, because an
/// organization revoked the devices or removed their user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevokeSessions {
    pub signing_keys: Vec<PublicKey>,
}

/// A question to an organization object: whether `user` is a member and
/// whether the organization admits a sign-in from `ip`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkQuery {
    pub org: Id,
    pub user: Id,
    pub ip: IpAddr,
}

/// The answer to a [`NetworkQuery`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkVerdict {
    pub member: bool,
    pub admitted: bool,
}

/// The answer to a redeemed grant: the user who approved it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeemed {
    pub user: Id,
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    Ok(serde_json::from_slice(body)?)
}

/// An answer without a body.
const fn no_content() -> Reply {
    Reply {
        status: 204,
        body: Vec::new(),
        code: None,
    }
}

impl<C: Connection> GrantDatabase<C> {
    /// Answers one internal call to the grant object.
    pub async fn serve(&self, path: &str, body: &[u8], now: Millis) -> Reply {
        match path {
            GRANT_OPEN_PATH => match self.open_call(body, now).await {
                Ok(()) => no_content(),
                Err(error) => Reply::error(error),
            },
            GRANT_REDEEM_PATH => Reply::from_result(self.redeem_call(body, now).await),
            GRANT_DECIDE_PATH => match self.decide_call(body, now).await {
                Ok(()) => no_content(),
                Err(error) => Reply::error(error),
            },
            GRANT_PENDING_PATH => Reply::from_result(self.pending_call(body, now).await),
            _ => unavailable(),
        }
    }

    async fn open_call(&self, body: &[u8], now: Millis) -> ApiResult<()> {
        let request: OpenGrant = parse(body)?;
        grants::open_grant(
            self,
            &request.user_code,
            &request.device_code,
            &request.signing_key,
            &request.label,
            now,
        )
        .await
    }

    async fn redeem_call(&self, body: &[u8], now: Millis) -> ApiResult<Redeemed> {
        let request: Redeem = parse(body)?;
        let user = grants::redeem(self, &request.device_code, &request.signing_key, now).await?;
        Ok(Redeemed { user })
    }

    async fn pending_call(&self, body: &[u8], now: Millis) -> ApiResult<Pending> {
        let query: PendingQuery = parse(body)?;
        let grant = self
            .pending_grant(&query.user_code, now)
            .await?
            .ok_or_else(|| ApiError::not_found("no pending sign-in has this code"))?;
        Ok(Pending {
            label: grant.label,
            signing_key: grant.signing_key,
        })
    }

    async fn decide_call(&self, body: &[u8], now: Millis) -> ApiResult<()> {
        let request: Decide = parse(body)?;
        if self
            .decide_device_grant(&request.user_code, request.user, request.approved, now)
            .await?
        {
            Ok(())
        } else {
            Err(ApiError::not_found("no pending sign-in has this code"))
        }
    }
}

impl<C: Connection> AccountDatabase<C> {
    /// Answers one internal call to the account object.
    pub async fn serve(&self, path: &str, body: &[u8], now: Millis) -> Reply {
        match path {
            AUTHENTICATE_PATH => match parse::<Check>(body) {
                Ok(check) => Reply::from_result(self.authenticate(&check, now).await),
                Err(error) => Reply::error(error),
            },
            SESSION_PATH => match parse::<PersonSession>(body) {
                Ok(request) => Reply::from_result(self.start_person_session(&request, now).await),
                Err(error) => Reply::error(error),
            },
            ME_PATH => match parse::<Check>(body) {
                Ok(check) => Reply::from_result(self.me(&check, now).await),
                Err(error) => Reply::error(error),
            },
            MEMBERSHIP_PATH => match parse::<Membership>(body) {
                Ok(membership) => match self.set_membership(&membership, now) {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
                Err(error) => Reply::error(error),
            },
            MEMBERSHIPS_PATH => Reply::from_result(self.memberships()),
            REVOKE_SESSIONS_PATH => match parse::<RevokeSessions>(body) {
                Ok(request) => match self.revoke_keys(&request).await {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
                Err(error) => Reply::error(error),
            },
            PASSKEY_SIGN_IN_PATH => match parse::<PasskeySignIn>(body) {
                Ok(call) => Reply::from_result(self.passkey_sign_in(&call, now).await),
                Err(error) => Reply::error(error),
            },
            APP_EXCHANGE_PATH => match parse::<AppExchange>(body) {
                Ok(exchange) => Reply::from_result(self.app_exchange(&exchange, now).await),
                Err(error) => Reply::error(error),
            },
            WEB_EXCHANGE_PATH => match parse::<WebExchange>(body) {
                Ok(exchange) => Reply::from_result(self.web_exchange(&exchange, now).await),
                Err(error) => Reply::error(error),
            },
            DEVICE_DECISION_PATH => match parse::<DeviceDecision>(body) {
                Ok(decision) => match self.record_decision(decision, now).await {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
                Err(error) => Reply::error(error),
            },
            LOGOUT_PATH => match parse::<Check>(body) {
                Ok(check) => match self.logout(&check, now).await {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
                Err(error) => Reply::error(error),
            },
            SESSIONS_PATH => match parse::<SessionsCall>(body) {
                Ok(call) => Reply::from_result(self.list_sessions(&call, now).await),
                Err(error) => Reply::error(error),
            },
            SESSION_END_PATH => match parse::<SessionsCall>(body) {
                Ok(call) => match self.end_session(&call, now).await {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
                Err(error) => Reply::error(error),
            },
            SESSIONS_END_OTHERS_PATH => match parse::<SessionsCall>(body) {
                Ok(call) => Reply::from_result(self.end_other_sessions(&call, now).await),
                Err(error) => Reply::error(error),
            },
            _ => unavailable(),
        }
    }

    /// Starts a person session for the account's user, with a token that
    /// names the account, so later requests reach this object.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` when the object does not hold the user and
    /// `forbidden` when the user is suspended.
    pub async fn start_person_session(
        &self,
        request: &PersonSession,
        now: Millis,
    ) -> ApiResult<TokenResponse> {
        match self.user_record(request.user).map_err(ApiError::from)? {
            None => return Err(ApiError::unauthorized("unknown user")),
            Some(record) if !record.active => {
                return Err(ApiError::forbidden("the account is suspended"));
            }
            Some(_) => {}
        }
        let token = account_token(request.user);
        let grant = SessionGrant {
            user: Some(request.user),
            key: &request.signing_key,
            kind: SessionKind::Person,
            source: request.source,
            lifetime: PERSON_LIFETIME,
            ends_by: None,
            binding: None,
        };
        let expires = start_session(self, &token, grant, now).await?;
        self.append_account_event(
            request.user,
            &AccountEventDraft {
                time: now,
                action: action::SESSION,
                credential: None,
            },
        )
        .await?;
        Ok(TokenResponse {
            token,
            expires,
            user: Some(request.user),
            org: None,
        })
    }

    /// Verifies a passkey sign-in against the passkey this object holds,
    /// for an active account, and records it in the account's chain.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` for an unknown passkey or an answer that
    /// does not verify, and `forbidden` for a suspended account.
    pub async fn passkey_sign_in(&self, call: &PasskeySignIn, now: Millis) -> ApiResult<SignedIn> {
        // The front built the same relying party before it called.
        let party = RelyingParty::new(&call.rp_id, call.origins.clone())
            .map_err(|_| ApiError::internal())?;
        let state = unb64(&call.state).map_err(|_| ApiError::bad_request("malformed ceremony"))?;
        let credential = serde_json::to_vec(&call.credential)?;
        let assertion = Assertion::parse(&credential)?;
        let user = verify_sign_in(self, &party, &state, &assertion, now).await?;
        let record = self
            .user_record(user)
            .map_err(ApiError::from)?
            .ok_or_else(|| ApiError::unauthorized("unknown user"))?;
        if !record.active {
            return Err(ApiError::forbidden("this account is suspended"));
        }
        self.append_account_event(
            user,
            &AccountEventDraft {
                time: now,
                action: action::SIGN_IN,
                credential: Some(b64(&assertion.credential_id())),
            },
        )
        .await?;
        let login = match &call.then {
            Continuation::Device { .. } => None,
            Continuation::App(app) => {
                let code = account_token(user);
                Some(Issued {
                    location: logins::issue_app_login(self, &code, app, user, now).await?,
                    cookie: None,
                })
            }
            Continuation::Web => {
                let cookie = account_token(user);
                logins::issue_web_login(self, &cookie, user, now).await?;
                Some(Issued {
                    location: logins::CONSOLE.to_owned(),
                    cookie: Some(cookie),
                })
            }
        };
        Ok(SignedIn {
            user,
            name: record.name,
            login,
        })
    }

    /// Spends the app login `exchange` names and answers its user.
    ///
    /// # Errors
    ///
    /// Fails as [`logins::redeem_app_login`] does.
    pub async fn app_exchange(&self, exchange: &AppExchange, now: Millis) -> ApiResult<Redeemed> {
        let user =
            logins::redeem_app_login(self, &exchange.code, exchange.verifier.as_deref(), now)
                .await?;
        Ok(Redeemed { user })
    }

    /// Spends the console login `exchange` names and answers its user.
    ///
    /// # Errors
    ///
    /// Fails as [`logins::redeem_web_login`] does.
    pub async fn web_exchange(&self, exchange: &WebExchange, now: Millis) -> ApiResult<Redeemed> {
        let user = logins::redeem_web_login(self, &exchange.cookie, now).await?;
        Ok(Redeemed { user })
    }

    /// Records the decision the account took on a device grant.
    ///
    /// # Errors
    ///
    /// Fails with `unauthorized` when the object does not hold the user.
    pub async fn record_decision(&self, decision: DeviceDecision, now: Millis) -> ApiResult<()> {
        if self
            .user_record(decision.user)
            .map_err(ApiError::from)?
            .is_none()
        {
            return Err(ApiError::unauthorized("unknown user"));
        }
        self.append_account_event(
            decision.user,
            &AccountEventDraft {
                time: now,
                action: if decision.approved {
                    action::DEVICE_APPROVE
                } else {
                    action::DEVICE_DENY
                },
                credential: None,
            },
        )
        .await?;
        Ok(())
    }

    /// Ends the session `check` proves.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] does.
    pub async fn logout(&self, check: &Check, now: Millis) -> ApiResult<()> {
        let authenticated = self.authenticate(check, now).await?;
        self.revoke_session(&authenticated.token_hash.0).await?;
        self.record_ending(authenticated.user, action::LOGOUT, now)
            .await
    }

    /// Records `action` in the chain of the session's user, if it has one.
    async fn record_ending(
        &self,
        user: Option<Id>,
        action: &'static str,
        now: Millis,
    ) -> ApiResult<()> {
        if let Some(user) = user {
            self.append_account_event(
                user,
                &AccountEventDraft {
                    time: now,
                    action,
                    credential: None,
                },
            )
            .await?;
        }
        Ok(())
    }

    /// The account's live sessions, for the session `call` proves.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] and [`sessions::list`]
    /// do.
    pub async fn list_sessions(
        &self,
        call: &SessionsCall,
        now: Millis,
    ) -> ApiResult<AccountSessions> {
        let session = self.authenticate(&call.check, now).await?.session()?;
        sessions::list(self, &session, now).await
    }

    /// Ends the session `call` names and records it.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] and [`sessions::end`] do.
    pub async fn end_session(&self, call: &SessionsCall, now: Millis) -> ApiResult<()> {
        let session = self.authenticate(&call.check, now).await?.session()?;
        let id = call.id.as_deref().unwrap_or_default();
        let ended = sessions::end(self, &session, id, now).await?;
        let action = if ended.current {
            action::LOGOUT
        } else {
            action::SESSION_END
        };
        self.record_ending(session.user, action, now).await
    }

    /// Ends every session of the account but the one `call` proves, and
    /// records it.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] and
    /// [`sessions::end_others`] do.
    pub async fn end_other_sessions(
        &self,
        call: &SessionsCall,
        now: Millis,
    ) -> ApiResult<SessionsEnded> {
        let session = self.authenticate(&call.check, now).await?.session()?;
        let ended = sessions::end_others(self, &session, now).await?;
        self.record_ending(session.user, action::SESSION_END, now)
            .await?;
        Ok(ended)
    }

    /// Ends the live sessions bound to the keys `request` names.
    ///
    /// # Errors
    ///
    /// Fails with `internal` when the database does.
    pub async fn revoke_keys(&self, request: &RevokeSessions) -> ApiResult<()> {
        for signing_key in &request.signing_keys {
            self.end_sessions_of_key(signing_key)?;
        }
        Ok(())
    }

    /// Records or removes an organization of the account, as its
    /// organization object reports a change of membership or enrollment.
    ///
    /// # Errors
    ///
    /// Fails with `internal` when the database does.
    pub fn set_membership(&self, membership: &Membership, now: Millis) -> ApiResult<()> {
        if membership.present {
            self.db.run(
                "INSERT INTO memberships (org, name, member, since) VALUES ($1, $2, $3, $4) ON CONFLICT (org) DO UPDATE SET name = excluded.name, member = excluded.member",
                params![membership.org, membership.name.as_str(), membership.member, now],
            )?;
        } else {
            self.db.run(
                "DELETE FROM memberships WHERE org = $1",
                params![membership.org],
            )?;
        }
        Ok(())
    }

    /// The organizations of the account, oldest first.
    ///
    /// # Errors
    ///
    /// Fails with `internal` when the database does.
    pub fn memberships(&self) -> ApiResult<Vec<Membership>> {
        self.db
            .query(
                "SELECT org, name, member FROM memberships ORDER BY since, org",
                &[],
            )?
            .iter()
            .map(|row| {
                Ok(Membership {
                    org: row.id("org")?,
                    name: row.text("name")?,
                    member: row.flag("member")?,
                    present: true,
                })
            })
            .collect::<anyhow::Result<_>>()
            .map_err(ApiError::from)
    }

    /// `GET /v1/me` for the session `check` proves: the user and every
    /// organization they belong to or are enrolling in.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] does, and with
    /// `forbidden` for a session without a user.
    pub async fn me(&self, check: &Check, now: Millis) -> ApiResult<Me> {
        let authenticated = self.authenticate(check, now).await?;
        let user = authenticated
            .user
            .ok_or_else(|| ApiError::forbidden("this session has no user"))?;
        let record = authenticated
            .record
            .ok_or_else(|| ApiError::unauthorized("unknown user"))?;
        Ok(Me {
            user,
            name: record.name,
            email: record.email,
            machine: record.machine,
            orgs: self
                .memberships()?
                .into_iter()
                .map(|membership| OrgSummary {
                    id: membership.org,
                    name: membership.name,
                })
                .collect(),
            org_creation: None,
            founding_request: None,
            invite_only: false,
        })
    }
}

impl<C: Connection> OrganizationDatabase<C> {
    /// Answers whether the organization holds `query.user` as a member and
    /// admits a sign-in from `query.ip` under its `allowed_networks`.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` when the object holds no organization.
    pub async fn sign_in_network(
        &self,
        logs: &LogCache,
        operator: &OperatorTable,
        anchors: &Anchors,
        query: &NetworkQuery,
        now: Millis,
    ) -> ApiResult<NetworkVerdict> {
        let backend = ObjectBackend {
            db: self,
            logs,
            operator,
            now,
            keys: None,
            anchors,
            catalog: &Catalog::default(),
        };
        let log = backend.log(query.org).await?;
        Ok(NetworkVerdict {
            member: log.state().members.contains_key(&query.user),
            admitted: require_network(operator, &log, query.ip).is_ok(),
        })
    }
}
