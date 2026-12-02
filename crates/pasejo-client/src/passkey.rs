// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Passkey sign-up and sign-in for a client that is its own WebAuthn client,
//! such as an app holding the account passkey in a local store.
//!
//! The ceremonies run against the same endpoints the server's passkey page
//! uses. The options request names an app sign-in (the PKCE challenge,
//! redirect URI and state of [`AppLogin`]) in place of a page's flow, so a
//! verified passkey ends with that sign-in's redirect, which
//! [`Client::finish_app_login`] exchanges for a session bound to this
//! device's key. The server must list the client's origin among its app
//! origins. Building the client data and the authenticator's answer is the
//! caller's part.

use pasejo_protocol::encoding::{b64, sha256};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::session::AppLogin;
use crate::transport::{Client, Session};

/// Options for a WebAuthn ceremony, as the server's JSON for
/// `PublicKeyCredential.parse…OptionsFromJSON`, and the sealed token that
/// carries the ceremony's state back.
#[derive(Debug, Clone, Deserialize)]
pub struct PasskeyCeremony {
    pub options: Value,
    pub token: String,
}

/// A created account, before the app sign-in its ceremony ends with: its
/// recovery codes, which the server shows only this once, and the redirect
/// [`Client::finish_app_login`] exchanges for the first session.
#[derive(Debug)]
pub struct Registered {
    pub recovery_codes: Vec<String>,
    pub redirect: String,
}

#[derive(Serialize)]
struct AppRequest<'a> {
    challenge: String,
    redirect_uri: &'a str,
    state: &'a str,
}

impl<'a> AppRequest<'a> {
    fn of(login: &'a AppLogin, redirect_uri: &'a str) -> Self {
        Self {
            challenge: b64(&sha256(login.verifier.as_bytes())),
            redirect_uri,
            state: &login.state,
        }
    }
}

#[derive(Serialize)]
struct SignUpOptions<'a> {
    name: &'a str,
    app: AppRequest<'a>,
}

#[derive(Serialize)]
struct SignInOptions<'a> {
    app: AppRequest<'a>,
}

#[derive(Serialize)]
struct Answer<'a> {
    token: &'a str,
    credential: &'a Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<&'a str>,
}

#[derive(Deserialize)]
struct Finished {
    #[serde(default)]
    recovery_codes: Option<Vec<String>>,
    next: Value,
}

impl Finished {
    /// The redirect the ceremony's app sign-in ends with.
    fn redirect(&self) -> Result<&str> {
        self.next
            .get("redirect")
            .and_then(|redirect| redirect.get("location"))
            .and_then(Value::as_str)
            .ok_or_else(|| Error::verification("the passkey ceremony did not end the app sign-in"))
    }
}

impl Client {
    /// Starts creating an account named `name` whose first sign-in is
    /// `login`, returning to `redirect_uri`, one of the server's `[apps]
    /// redirect_uris`.
    ///
    /// # Errors
    ///
    /// Fails when the server takes no sign-ups or refuses the name.
    pub fn passkey_sign_up_options(
        &self,
        name: &str,
        login: &AppLogin,
        redirect_uri: &str,
    ) -> Result<PasskeyCeremony> {
        self.anonymous(
            "POST",
            "/auth/passkey/sign-up/options",
            Some(&SignUpOptions {
                name,
                app: AppRequest::of(login, redirect_uri),
            }),
        )
    }

    /// Starts signing in with a passkey as `login`, returning to
    /// `redirect_uri`.
    ///
    /// # Errors
    ///
    /// Fails when the server does not sign in with passkeys.
    pub fn passkey_sign_in_options(
        &self,
        login: &AppLogin,
        redirect_uri: &str,
    ) -> Result<PasskeyCeremony> {
        self.anonymous(
            "POST",
            "/auth/passkey/sign-in/options",
            Some(&SignInOptions {
                app: AppRequest::of(login, redirect_uri),
            }),
        )
    }

    /// Creates the account with `credential`, the registration answering
    /// `ceremony`, labelled `label`. The account exists once this returns;
    /// [`Client::finish_app_login`] with the answer's redirect signs this
    /// device in. The two steps are apart so a caller can tell a refused
    /// registration, after which no account exists, from a sign-in that
    /// failed after the account was created.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the registration or its origin, and
    /// when the answer ends no app sign-in.
    pub fn passkey_sign_up(
        &self,
        ceremony: &PasskeyCeremony,
        credential: &Value,
        label: Option<&str>,
    ) -> Result<Registered> {
        let finished: Finished = self.anonymous(
            "POST",
            "/auth/passkey/sign-up",
            Some(&Answer {
                token: &ceremony.token,
                credential,
                label,
            }),
        )?;
        Ok(Registered {
            redirect: finished.redirect()?.to_owned(),
            recovery_codes: finished.recovery_codes.unwrap_or_default(),
        })
    }

    /// Signs this device in with `credential`, the assertion answering
    /// `ceremony`. On success the client keeps the session.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the assertion or its origin, and when
    /// the answer ends no app sign-in.
    pub fn passkey_sign_in(
        &mut self,
        login: &AppLogin,
        ceremony: &PasskeyCeremony,
        credential: &Value,
    ) -> Result<Session> {
        let finished: Finished = self.anonymous(
            "POST",
            "/auth/passkey/sign-in",
            Some(&Answer {
                token: &ceremony.token,
                credential,
                label: None,
            }),
        )?;
        self.finish_app_login(login, finished.redirect()?)
    }
}
