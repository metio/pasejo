// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The internal calls of hosted sign-in: device grants at their grant
//! object, sessions and logout at the account object.
//!
//! The front Worker sends these calls; no client reaches an object
//! directly. Every call answers a [`Reply`], so the front passes a refusal
//! through as the object wrote it.

use pasejo_protocol::api::TokenResponse;
use pasejo_protocol::encoding::{Bytes, Fixed};
use pasejo_protocol::envelope::PublicKeys;
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::Reply;
use pasejo_server_core::api::grants::{self, GrantStorage};
use pasejo_server_core::auth::{
    PERSON_LIFETIME, SessionGrant, SessionKind, account_token, start_session,
};
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::storage::AccountStorage;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::{AUTHENTICATE_PATH, Check, unavailable};
use crate::AccountDatabase;
use crate::grant::GrantDatabase;
use crate::sql::Connection;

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

/// A device grant to open under `user_code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenGrant {
    pub user_code: String,
    pub device_code: String,
    pub signing_key: Fixed<32>,
    pub label: String,
}

/// A poll of a device grant by the device holding `signing_key`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redeem {
    pub device_code: String,
    pub signing_key: Fixed<32>,
}

/// A person's decision on the grant under `user_code`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decide {
    pub user_code: String,
    pub user: Id,
    pub approved: bool,
}

/// A person session to start for `user`, bound to `signing_key` and, for
/// a hybrid key, its ML-DSA-65 half.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersonSession {
    pub user: Id,
    pub signing_key: Fixed<32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_key: Option<Bytes>,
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
        let user = grants::redeem(self, &request.device_code, &request.signing_key.0, now).await?;
        Ok(Redeemed { user })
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
            LOGOUT_PATH => match parse::<Check>(body) {
                Ok(check) => match self.logout(&check, now).await {
                    Ok(()) => no_content(),
                    Err(error) => Reply::error(error),
                },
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
        let keys = PublicKeys {
            ed25519: request.signing_key,
            ml_dsa: request.ml_dsa_key.clone(),
        };
        let grant = SessionGrant {
            user: Some(request.user),
            keys: &keys,
            kind: SessionKind::Person,
            lifetime: PERSON_LIFETIME,
            ends_by: None,
        };
        let expires = start_session(self, &token, grant, now).await?;
        Ok(TokenResponse {
            token,
            expires,
            user: Some(request.user),
        })
    }

    /// Ends the session `check` proves.
    ///
    /// # Errors
    ///
    /// Fails as [`AccountDatabase::authenticate`] does.
    pub async fn logout(&self, check: &Check, now: Millis) -> ApiResult<()> {
        let authenticated = self.authenticate(check, now).await?;
        self.revoke_session(&authenticated.token_hash.0).await?;
        Ok(())
    }
}
