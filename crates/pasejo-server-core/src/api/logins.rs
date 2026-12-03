// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The single-use logins a browser sign-in ends with: the code an app
//! exchanges with its PKCE verifier, and the cookie the console exchanges.
//!
//! Both are stored by their SHA-256 at the account's storage, which is the
//! self-hosted server's database or the Worker's account object, and live
//! for [`FLOW_LIFETIME`].

use pasejo_protocol::encoding::{sha256, unb64};
use pasejo_protocol::{Id, Millis};

use crate::error::{ApiError, ApiResult};
use crate::flows::{FLOW_LIFETIME, pkce_challenge, unreserved, valid_verifier};
use crate::storage::{AccountStorage, AppReturn};

/// The cookie carrying a console sign-in to `POST /v1/auth/web`.
pub const WEB_COOKIE: &str = "pasejo_web";

/// Where the console continues after a browser sign-in.
pub const CONSOLE: &str = "/console/";

/// The return of an app sign-in from `GET /auth/app/start`'s query: a
/// base64url SHA-256 `challenge`, a `redirect_uri` among `allowed` and the
/// app's `state`.
///
/// # Errors
///
/// Fails with `bad_request` naming the first value that is missing or not
/// acceptable.
pub fn app_return(
    challenge: Option<&str>,
    redirect_uri: Option<&str>,
    state: Option<&str>,
    allowed: &[String],
) -> ApiResult<AppReturn> {
    let challenge = challenge
        .filter(|challenge| unb64(challenge).is_ok_and(|bytes| bytes.len() == 32))
        .ok_or_else(|| ApiError::bad_request("the challenge must be a base64url SHA-256"))?;
    let redirect = redirect_uri
        .filter(|redirect| allowed.iter().any(|allowed| allowed == redirect))
        .ok_or_else(|| ApiError::bad_request("the redirect URI is not allowed"))?;
    let state = state
        .filter(|value| unreserved(value, 128))
        .ok_or_else(|| ApiError::bad_request("the state must be 1 to 128 URL-safe characters"))?;
    Ok(AppReturn {
        challenge: challenge.to_owned(),
        redirect: redirect.to_owned(),
        state: state.to_owned(),
    })
}

/// The `Set-Cookie` value of a console sign-in, `Secure` when the server
/// is reached over HTTPS.
#[must_use]
pub fn web_cookie(value: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "{WEB_COOKIE}={value}; Path=/v1/auth/web; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
        FLOW_LIFETIME / 1_000
    )
}

/// Stores the app login `code` for `user` and answers where the browser
/// returns to the app.
///
/// # Errors
///
/// Fails with `internal` when the storage does.
pub async fn issue_app_login<S: AccountStorage>(
    storage: &S,
    code: &str,
    app: &AppReturn,
    user: Id,
    now: Millis,
) -> ApiResult<String> {
    storage
        .insert_app_login(
            &sha256(code.as_bytes()),
            &app.challenge,
            user,
            now + FLOW_LIFETIME,
        )
        .await?;
    let separator = if app.redirect.contains('?') { '&' } else { '?' };
    Ok(format!(
        "{}{separator}code={code}&state={}",
        app.redirect, app.state
    ))
}

/// Stores the console login `cookie` for `user`.
///
/// # Errors
///
/// Fails with `internal` when the storage does.
pub async fn issue_web_login<S: AccountStorage>(
    storage: &S,
    cookie: &str,
    user: Id,
    now: Millis,
) -> ApiResult<()> {
    Ok(storage
        .insert_web_login(&sha256(cookie.as_bytes()), user, now + FLOW_LIFETIME)
        .await?)
}

/// Spends the app login `code` whose challenge `verifier` answers, and
/// answers its user.
///
/// # Errors
///
/// Fails with `bad_request` for a malformed verifier, which spends
/// nothing, and `unauthorized` for an unknown, used or expired code and a
/// verifier that does not match.
pub async fn redeem_app_login<S: AccountStorage>(
    storage: &S,
    code: &str,
    verifier: Option<&str>,
    now: Millis,
) -> ApiResult<Id> {
    let verifier = verifier
        .filter(|verifier| valid_verifier(verifier))
        .ok_or_else(|| {
            ApiError::bad_request("the verifier must be 43 to 128 URL-safe characters")
        })?;
    let login = storage
        .take_app_login(&sha256(code.as_bytes()))
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown or used app sign-in"))?;
    if login.expires <= now {
        return Err(ApiError::unauthorized("the app sign-in expired"));
    }
    if pkce_challenge(verifier) != login.challenge {
        return Err(ApiError::unauthorized(
            "the verifier does not match the challenge",
        ));
    }
    Ok(login.user)
}

/// Spends the console login `cookie` and answers its user.
///
/// # Errors
///
/// Fails with `unauthorized` for an unknown, used or expired cookie.
pub async fn redeem_web_login<S: AccountStorage>(
    storage: &S,
    cookie: &str,
    now: Millis,
) -> ApiResult<Id> {
    let login = storage
        .take_web_login(&sha256(cookie.as_bytes()))
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown console sign-in"))?;
    if login.expires <= now {
        return Err(ApiError::unauthorized("the console sign-in expired"));
    }
    Ok(login.user)
}
