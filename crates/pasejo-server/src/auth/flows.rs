// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Sign-in flows: the OAuth 2.0 device authorization grant for the CLI,
//! the console's cookie exchange, workload tokens and the emergency window.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Form, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    DeviceAuthorization, DeviceAuthorizationRequest, ErrorCode, SessionKeys, TokenRequest,
    TokenResponse, purpose,
};
use pasejo_protocol::encoding::{b64, random, sha256, unb64};
use pasejo_protocol::envelope::PublicKeys;
pub use pasejo_server_core::flows::key_fingerprint;
use pasejo_server_core::flows::{
    FLOW_LIFETIME, GRANT_LIFETIME, POLL_INTERVAL, Poll, normalize_user_code, pkce_challenge, poll,
    unreserved, used, user_code, valid_verifier,
};
use pasejo_server_core::storage::{
    AccountStorage, AppReturn, Directory, NewDeviceGrant, PendingGrant, SignInFlow,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::{
    Authed, EMERGENCY_LIFETIME, PERSON_LIFETIME, SessionKind, check_claim, create_session,
};
use crate::audit::{self, Event};
use crate::error::{ApiError, ApiResult};
use crate::html::{escape, message, page};
use crate::state::{AppState, RequestCtx};
use crate::users;

const WEB_COOKIE: &str = "pasejo_web";

/// Parses a JSON request body into a stable error on failure.
///
/// # Errors
///
/// Fails with `bad_request`.
pub fn parse<T: DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    Ok(serde_json::from_slice(body)?)
}

/// Counts a request against the authentication rate limit.
///
/// # Errors
///
/// Fails with `rate_limited` above the limit.
pub fn limit(state: &AppState, ctx: &RequestCtx, bucket: &'static str) -> ApiResult<()> {
    if state.limiter.allow(
        bucket,
        ctx.ip,
        state.config.limits.auth_per_minute,
        state.now(),
    ) {
        Ok(())
    } else {
        Err(ApiError::new(ErrorCode::RateLimited, "too many attempts"))
    }
}

/// `POST /v1/auth/device`
pub async fn device(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<DeviceAuthorization>> {
    limit(&state, &ctx, "auth")?;
    let request: DeviceAuthorizationRequest = parse(&body)?;
    ed25519_dalek::VerifyingKey::from_bytes(&request.signing_key.0)
        .map_err(|_| ApiError::bad_request("invalid signing key"))?;
    let label = request.label.trim();
    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
        return Err(ApiError::bad_request("invalid label"));
    }
    if state.oidc.is_none() && state.passkeys.is_none() {
        return Err(ApiError::new(
            ErrorCode::Unavailable,
            "no identity provider is configured",
        ));
    }
    let device_code = b64(&random::<32>());
    let now = state.now();
    let code = loop {
        let code = user_code();
        if !state.db.user_code_taken(&code).await? {
            break code;
        }
    };
    state
        .db
        .insert_device_grant(NewDeviceGrant {
            code_hash: &sha256(device_code.as_bytes()),
            user_code: &code,
            signing_key: &request.signing_key.0,
            label,
            created: now,
            expires: now + GRANT_LIFETIME,
        })
        .await?;
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.device").detail(label.to_owned()),
    )
    .await?;
    let verification_uri = state.config.url("/auth/verify");
    Ok(Json(DeviceAuthorization {
        device_code,
        verification_uri_complete: format!("{verification_uri}?user_code={code}"),
        verification_uri,
        user_code: code,
        expires_in: GRANT_LIFETIME / 1_000,
        interval: POLL_INTERVAL / 1_000,
    }))
}

/// `POST /v1/auth/token`
pub async fn token(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = check_claim(&request.claim, purpose::DEVICE, now)?;
    let hash = sha256(claim.value.as_bytes());
    let grant = state
        .db
        .device_grant(&hash)
        .await?
        .ok_or_else(|| ApiError::new(ErrorCode::ExpiredToken, "unknown device code"))?;
    match poll(&grant, &claim.signing_key.0, now)? {
        Poll::Pending { slow_down } => {
            state.db.record_grant_poll(&hash, now).await?;
            Err(Poll::pending_error(slow_down))
        }
        Poll::Approved(user) => {
            if !state.db.consume_device_grant(&hash).await? {
                return Err(used());
            }
            crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
            let (token, expires) = create_session(
                &state,
                Some(user),
                &claim.keys(),
                SessionKind::Person,
                PERSON_LIFETIME,
                None,
            )
            .await?;
            ctx.set_user(Some(user), SessionKind::Person.label());
            audit::record(
                &state,
                Some(&ctx),
                Event::ok("auth.session").detail("device grant"),
            )
            .await?;
            Ok(Json(TokenResponse {
                token,
                expires,
                user: Some(user),
            }))
        }
    }
}

/// Starts a browser sign-in at the identity provider and redirects there.
///
/// # Errors
///
/// Fails with `unavailable` without a reachable identity provider.
pub async fn start_flow(
    state: &AppState,
    purpose: &str,
    user_code: Option<String>,
    app: Option<AppReturn>,
) -> ApiResult<Response> {
    let oidc = state.oidc.as_ref().ok_or_else(|| {
        ApiError::new(ErrorCode::Unavailable, "no identity provider is configured")
    })?;
    let flow = oidc.start().await.map_err(|error| {
        tracing::warn!(error = %format!("{error:#}"), "OIDC discovery failed");
        ApiError::new(
            ErrorCode::Unavailable,
            "the identity provider is unavailable",
        )
    })?;
    state
        .db
        .insert_flow(&SignInFlow {
            state: flow.state,
            nonce: flow.nonce,
            verifier: flow.verifier,
            purpose: purpose.to_owned(),
            user_code,
            created: state.now(),
            app,
        })
        .await?;
    Ok(Redirect::to(&flow.url).into_response())
}

/// Starts a browser sign-in: on the passkey page when passkeys are
/// enabled, which offers the identity provider too when one is configured,
/// and at the identity provider otherwise.
async fn begin(
    state: &AppState,
    purpose: &str,
    user_code: Option<String>,
    app: Option<AppReturn>,
) -> ApiResult<Response> {
    if state.passkeys.is_some() {
        super::passkeys::flow_page(state, purpose, user_code, app).await
    } else {
        start_flow(state, purpose, user_code, app).await
    }
}

async fn pending_grant(state: &AppState, user_code: &str) -> ApiResult<Option<PendingGrant>> {
    Ok(state.db.pending_grant(user_code, state.now()).await?)
}

/// `GET /auth/verify`
pub async fn verify(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    let Some(code) = query.get("user_code").map(|code| normalize_user_code(code)) else {
        return page(
            StatusCode::OK,
            "Sign in a device",
            "<form method=\"get\" action=\"/auth/verify\"><label>Code shown on the device <input name=\"user_code\" autocomplete=\"off\" autofocus required></label> <button type=\"submit\">Continue</button></form>",
        );
    };
    if limit(&state, &ctx, "verify").is_err() {
        return message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            "Wait a minute and try again.",
        );
    }
    match pending_grant(&state, &code).await {
        Ok(Some(_)) => match begin(&state, "device", Some(code), None).await {
            Ok(response) => response,
            Err(error) => message(
                StatusCode::SERVICE_UNAVAILABLE,
                "Sign-in unavailable",
                &error.message,
            ),
        },
        Ok(None) => message(
            StatusCode::NOT_FOUND,
            "Unknown code",
            "This code is unknown or expired. Start the sign-in on the device again.",
        ),
        Err(_) => message(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Error",
            "The server could not look up the code.",
        ),
    }
}

/// `GET /auth/web/start`
pub async fn web_start(State(state): State<AppState>) -> Response {
    match begin(&state, "web", None, None).await {
        Ok(response) => response,
        Err(error) => message(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in unavailable",
            &error.message,
        ),
    }
}

/// The return of an app sign-in from the `challenge`, `redirect_uri` and
/// `state` the app sent: a base64url SHA-256, one of `[apps]
/// redirect_uris`, and 1 to 128 URL-safe characters.
///
/// # Errors
///
/// Fails with `bad_request` naming the first value that does not hold.
pub fn app_return(
    state: &AppState,
    challenge: Option<&str>,
    redirect: Option<&str>,
    app_state: Option<&str>,
) -> ApiResult<AppReturn> {
    let challenge = challenge
        .filter(|challenge| unb64(challenge).is_ok_and(|bytes| bytes.len() == 32))
        .ok_or_else(|| ApiError::bad_request("the challenge must be a base64url SHA-256"))?;
    let redirect = redirect
        .filter(|redirect| {
            state
                .config
                .apps
                .redirect_uris
                .iter()
                .any(|allowed| allowed == redirect)
        })
        .ok_or_else(|| ApiError::bad_request("the redirect URI is not allowed"))?;
    let app_state = app_state
        .filter(|value| unreserved(value, 128))
        .ok_or_else(|| ApiError::bad_request("the state must be 1 to 128 URL-safe characters"))?;
    Ok(AppReturn {
        challenge: challenge.to_owned(),
        redirect: redirect.to_owned(),
        state: app_state.to_owned(),
    })
}

/// `GET /auth/app/start`: an app's sign-in through the system browser, with
/// PKCE (RFC 7636) and a redirect URI from `[apps] redirect_uris`.
pub async fn app_start(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    if limit(&state, &ctx, "verify").is_err() {
        return message(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            "Wait a minute and try again.",
        );
    }
    let app = match app_return(
        &state,
        query.get("challenge").map(String::as_str),
        query.get("redirect_uri").map(String::as_str),
        query.get("state").map(String::as_str),
    ) {
        Ok(app) => app,
        Err(error) => return message(StatusCode::BAD_REQUEST, "Sign-in failed", &error.message),
    };
    match begin(&state, "app", None, Some(app)).await {
        Ok(response) => response,
        Err(error) => message(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in unavailable",
            &error.message,
        ),
    }
}

/// `GET /auth/callback`
pub async fn callback(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    Query(query): Query<HashMap<String, String>>,
) -> Response {
    match finish_callback(&state, &ctx, &query).await {
        Ok(response) => response,
        Err(error) => {
            let _ = audit::record(
                &state,
                Some(&ctx),
                Event::denied("auth.oidc").detail(error.message.clone()),
            )
            .await;
            message(StatusCode::BAD_REQUEST, "Sign-in failed", &error.message)
        }
    }
}

async fn finish_callback(
    state: &AppState,
    ctx: &RequestCtx,
    query: &HashMap<String, String>,
) -> ApiResult<Response> {
    if let Some(error) = query.get("error") {
        return Err(ApiError::bad_request(format!(
            "the identity provider reported {error}"
        )));
    }
    let flow_state = query
        .get("state")
        .ok_or_else(|| ApiError::bad_request("missing state"))?;
    let code = query
        .get("code")
        .ok_or_else(|| ApiError::bad_request("missing code"))?;
    let flow = state
        .db
        .unclaimed_flow(flow_state)
        .await?
        .filter(|flow| !flow.is_passkey())
        .ok_or_else(|| ApiError::bad_request("unknown or used sign-in state"))?;
    let now = state.now();
    if flow.created + FLOW_LIFETIME <= now {
        return Err(ApiError::bad_request("the sign-in took too long"));
    }
    let SignInFlow {
        nonce,
        verifier,
        purpose,
        user_code,
        app,
        ..
    } = flow;
    let oidc = state.oidc.as_ref().ok_or_else(ApiError::internal)?;
    let identity = oidc
        .finish(code, &verifier, &nonce, now)
        .await
        .map_err(|error| {
            tracing::warn!(error = %format!("{error:#}"), "OIDC sign-in failed");
            ApiError::bad_request("the identity provider's answer did not verify")
        })?;
    let user = users::sign_in(state, &identity).await?;
    let name = if identity.email.is_empty() {
        identity.name.clone()
    } else {
        identity.email.clone()
    };
    let next = complete(
        state,
        ctx,
        Completion {
            flow_state,
            purpose: &purpose,
            user_code,
            app,
            user,
            name,
        },
        Event::ok("auth.oidc").detail(purpose.clone()),
    )
    .await?;
    next.into_response()
}

/// Where a browser sign-in continues once its person is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Next {
    /// A device grant waits for the person to approve or deny it on the
    /// decision page `approval` names.
    Approve {
        name: String,
        label: String,
        fingerprint: String,
        approval: String,
    },
    /// The browser continues at `location`, after storing `cookie` when
    /// one is set.
    Redirect {
        location: String,
        cookie: Option<String>,
    },
}

impl Next {
    /// The server-rendered answer of the identity provider's callback.
    ///
    /// # Errors
    ///
    /// Fails with `internal` for a cookie that is no header value.
    pub fn into_response(self) -> ApiResult<Response> {
        match self {
            Self::Approve {
                name,
                label,
                fingerprint,
                approval,
            } => Ok(page(
                StatusCode::OK,
                "Approve this device?",
                &format!(
                    "<p>Signed in as {}.</p><dl><dt>Device</dt><dd>{}</dd><dt>Fingerprint</dt><dd><code>{}</code></dd></dl><p>Approve only if the device shows the same fingerprint.</p><form method=\"post\" action=\"/auth/verify/approve\"><input type=\"hidden\" name=\"approval\" value=\"{}\"><button type=\"submit\" name=\"decision\" value=\"approve\">Approve</button> <button type=\"submit\" name=\"decision\" value=\"deny\">Deny</button></form>",
                    escape(&name),
                    escape(&label),
                    escape(&fingerprint),
                    escape(&approval),
                ),
            )),
            Self::Redirect { location, cookie } => {
                let mut response = Redirect::to(&location).into_response();
                if let Some(cookie) = cookie {
                    response.headers_mut().insert(
                        header::SET_COOKIE,
                        HeaderValue::from_str(&cookie).map_err(|_| ApiError::internal())?,
                    );
                }
                Ok(response)
            }
        }
    }
}

/// A browser sign-in whose person is known: the flow it continues and
/// who signed in.
#[derive(Debug, Clone)]
pub struct Completion<'a> {
    pub flow_state: &'a str,
    pub purpose: &'a str,
    pub user_code: Option<String>,
    pub app: Option<AppReturn>,
    pub user: Id,
    /// How the decision page names the person.
    pub name: String,
}

/// Continues a browser sign-in once its person is known, however they
/// signed in: a suspended account ends the flow, and otherwise `event` is
/// recorded and the flow's purpose decides what follows.
///
/// # Errors
///
/// Fails with `forbidden` for a suspended account and `bad_request` for a
/// device code that expired meanwhile.
pub async fn complete(
    state: &AppState,
    ctx: &RequestCtx,
    completion: Completion<'_>,
    event: Event,
) -> ApiResult<Next> {
    let Completion {
        flow_state,
        purpose,
        user_code,
        app,
        user,
        name,
    } = completion;
    let now = state.now();
    ctx.set_user(Some(user), SessionKind::Person.label());
    let active = users::summary(state, user)
        .await?
        .is_some_and(|summary| summary.active);
    if !active {
        state.db.delete_flow(flow_state).await?;
        return Err(ApiError::forbidden("this account is suspended"));
    }
    audit::record(state, Some(ctx), event).await?;
    match purpose {
        "device" => {
            let user_code = user_code.ok_or_else(ApiError::internal)?;
            let PendingGrant {
                label,
                signing_key: key,
            } = pending_grant(state, &user_code)
                .await?
                .ok_or_else(|| ApiError::bad_request("the device code expired"))?;
            let approval = b64(&random::<24>());
            state.db.claim_flow(flow_state, user, &approval).await?;
            Ok(Next::Approve {
                name,
                label,
                fingerprint: key_fingerprint(&key),
                approval,
            })
        }
        "web" => {
            state.db.delete_flow(flow_state).await?;
            let cookie = b64(&random::<32>());
            state
                .db
                .insert_web_login(&sha256(cookie.as_bytes()), user, now + FLOW_LIFETIME)
                .await?;
            let secure = if state.config.https() { "; Secure" } else { "" };
            Ok(Next::Redirect {
                location: "/console/".to_owned(),
                cookie: Some(format!(
                    "{WEB_COOKIE}={cookie}; Path=/v1/auth/web; HttpOnly; SameSite=Strict; Max-Age=600{secure}"
                )),
            })
        }
        "app" => {
            state.db.delete_flow(flow_state).await?;
            let AppReturn {
                challenge,
                redirect,
                state: app_state,
            } = app.ok_or_else(ApiError::internal)?;
            let code = b64(&random::<32>());
            state
                .db
                .insert_app_login(
                    &sha256(code.as_bytes()),
                    &challenge,
                    user,
                    now + FLOW_LIFETIME,
                )
                .await?;
            let separator = if redirect.contains('?') { '&' } else { '?' };
            Ok(Next::Redirect {
                location: format!("{redirect}{separator}code={code}&state={app_state}"),
                cookie: None,
            })
        }
        _ => Err(ApiError::internal()),
    }
}

#[derive(Debug, Deserialize)]
pub struct Approval {
    approval: String,
    decision: String,
}

/// `POST /auth/verify/approve`
pub async fn approve(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    Form(form): Form<Approval>,
) -> Response {
    match finish_approval(&state, &ctx, &form).await {
        Ok(true) => message(
            StatusCode::OK,
            "Device approved",
            "Return to the device; it signs in within a few seconds.",
        ),
        Ok(false) => message(
            StatusCode::OK,
            "Device denied",
            "The device was not signed in.",
        ),
        Err(error) => message(StatusCode::BAD_REQUEST, "Approval failed", &error.message),
    }
}

async fn finish_approval(state: &AppState, ctx: &RequestCtx, form: &Approval) -> ApiResult<bool> {
    let flow = state
        .db
        .flow_by_approval(&form.approval)
        .await?
        .ok_or_else(|| ApiError::bad_request("unknown or used approval"))?;
    state.db.delete_flow(&flow.state).await?;
    if flow.created + FLOW_LIFETIME <= state.now() {
        return Err(ApiError::bad_request("the approval took too long"));
    }
    let user = flow.user.ok_or_else(ApiError::internal)?;
    let user_code = flow.user_code.ok_or_else(ApiError::internal)?;
    let approved = form.decision == "approve";
    if !state
        .db
        .decide_device_grant(&user_code, user, approved, state.now())
        .await?
    {
        return Err(ApiError::bad_request("the device code expired"));
    }
    ctx.set_user(Some(user), SessionKind::Person.label());
    audit::record(
        state,
        Some(ctx),
        if approved {
            Event::ok("auth.device.approve")
        } else {
            Event::denied("auth.device.approve")
        },
    )
    .await?;
    Ok(approved)
}

/// The value of cookie `name`.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// `POST /v1/auth/web`
pub async fn web(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    limit(&state, &ctx, "auth")?;
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = check_claim(&request.claim, purpose::WEB, now)?;
    let value =
        cookie(&headers, WEB_COOKIE).ok_or_else(|| ApiError::unauthorized("no console sign-in"))?;
    let login = state
        .db
        .take_web_login(&sha256(value.as_bytes()))
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown console sign-in"))?;
    if login.expires <= now {
        return Err(ApiError::unauthorized("the console sign-in expired"));
    }
    let user = login.user;
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.keys(),
        SessionKind::Person,
        PERSON_LIFETIME,
        None,
    )
    .await?;
    ctx.set_user(Some(user), SessionKind::Person.label());
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.session").detail("console"),
    )
    .await?;
    Ok(Json(TokenResponse {
        token,
        expires,
        user: Some(user),
    }))
}

/// `POST /v1/auth/app`: exchanges an app sign-in's code and PKCE verifier,
/// with a claim signed by the device key, for a session bound to that key.
pub async fn app(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    limit(&state, &ctx, "auth")?;
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = check_claim(&request.claim, purpose::APP, now)?;
    let verifier = request
        .verifier
        .filter(|verifier| valid_verifier(verifier))
        .ok_or_else(|| {
            ApiError::bad_request("the verifier must be 43 to 128 URL-safe characters")
        })?;
    let login = state
        .db
        .take_app_login(&sha256(claim.value.as_bytes()))
        .await?
        .ok_or_else(|| ApiError::unauthorized("unknown or used app sign-in"))?;
    if login.expires <= now {
        return Err(ApiError::unauthorized("the app sign-in expired"));
    }
    if pkce_challenge(&verifier) != login.challenge {
        return Err(ApiError::unauthorized(
            "the verifier does not match the challenge",
        ));
    }
    let user = login.user;
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.keys(),
        SessionKind::Person,
        PERSON_LIFETIME,
        None,
    )
    .await?;
    ctx.set_user(Some(user), SessionKind::Person.label());
    audit::record(&state, Some(&ctx), Event::ok("auth.session").detail("app")).await?;
    Ok(Json(TokenResponse {
        token,
        expires,
        user: Some(user),
    }))
}

fn unverified_issuer(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = unb64(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("iss")?.as_str().map(ToOwned::to_owned)
}

/// `POST /v1/auth/workload`
pub async fn workload(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    limit(&state, &ctx, "auth")?;
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = check_claim(&request.claim, purpose::WORKLOAD, now)?;
    let jwt = request
        .jwt
        .ok_or_else(|| ApiError::bad_request("missing workload token"))?;
    if claim.value != b64(&sha256(jwt.as_bytes())) {
        return Err(ApiError::new(
            ErrorCode::InvalidProof,
            "the claim names another token",
        ));
    }
    let issuer = unverified_issuer(&jwt)
        .ok_or_else(|| ApiError::unauthorized("malformed workload token"))?;
    let (config, jwks) = state
        .workload
        .iter()
        .find(|(config, _)| config.issuer == issuer)
        .ok_or_else(|| ApiError::unauthorized("unknown workload issuer"))?;
    let claims = match jwks
        .verify(&jwt, &config.issuer, &config.audience, now)
        .await
    {
        Ok(claims) => claims,
        Err(error) => {
            audit::record(
                &state,
                Some(&ctx),
                Event::denied("auth.workload").detail(format!("{error:#}")),
            )
            .await?;
            return Err(ApiError::unauthorized("the workload token does not verify"));
        }
    };
    let subject = claims
        .get("sub")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let Some(rule) = config.rules.iter().find(|rule| rule.matches(subject)) else {
        audit::record(
            &state,
            Some(&ctx),
            Event::denied("auth.workload").detail(format!("no rule for {subject}")),
        )
        .await?;
        return Err(ApiError::forbidden("no rule admits this workload"));
    };
    let user = users::machine(&state, &rule.machine).await?;
    if !users::summary(&state, user)
        .await?
        .is_some_and(|summary| summary.active)
    {
        return Err(ApiError::unauthorized("this machine is suspended"));
    }
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.keys(),
        SessionKind::Machine,
        PERSON_LIFETIME,
        None,
    )
    .await?;
    ctx.set_user(Some(user), SessionKind::Machine.label());
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.session").detail(format!("workload {subject}")),
    )
    .await?;
    Ok(Json(TokenResponse {
        token,
        expires,
        user: Some(user),
    }))
}

/// The end of the open emergency window, if one is open.
///
/// # Errors
///
/// Fails when the database does.
pub async fn emergency_until(state: &AppState) -> ApiResult<Option<u64>> {
    let until = state.db.emergency_until().await?;
    Ok(until.filter(|until| *until > state.now()))
}

/// `POST /v1/auth/emergency`
pub async fn emergency(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<TokenResponse>> {
    limit(&state, &ctx, "auth")?;
    let request: TokenRequest = parse(&body)?;
    let now = state.now();
    let claim = check_claim(&request.claim, purpose::EMERGENCY, now)?;
    let Some(until) = emergency_until(&state).await? else {
        audit::record(
            &state,
            Some(&ctx),
            Event::denied("auth.emergency").detail("window closed"),
        )
        .await?;
        return Err(ApiError::forbidden("no emergency window is open"));
    };
    let user = device_user(&state, &claim.keys())
        .await?
        .ok_or_else(|| ApiError::unauthorized("no active device has this key"))?;
    if !users::summary(&state, user)
        .await?
        .is_some_and(|summary| summary.active)
    {
        return Err(ApiError::unauthorized("user suspended"));
    }
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.keys(),
        SessionKind::Emergency,
        EMERGENCY_LIFETIME,
        Some(until),
    )
    .await?;
    ctx.set_user(Some(user), SessionKind::Emergency.label());
    audit::record(&state, Some(&ctx), Event::ok("auth.emergency")).await?;
    Ok(Json(TokenResponse {
        token,
        expires,
        user: Some(user),
    }))
}

/// The user owning an active device with `keys` in some organization. A
/// paper device signs in only through its own challenge, so its key names
/// nobody here.
async fn device_user(state: &AppState, keys: &PublicKeys) -> ApiResult<Option<Id>> {
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if let Some(device) = log.state().devices.values().find(|device| {
            device.active && device.record.keys() == *keys && !device.record.is_paper()
        }) {
            return Ok(Some(device.record.user));
        }
    }
    Ok(None)
}

/// `POST /v1/auth/session/keys`: a classic session takes on the ML-DSA-65
/// half of its device's key, proven by a hybrid claim of the same Ed25519
/// key. A session that already has one keeps it.
pub async fn session_keys(State(state): State<AppState>, authed: Authed) -> ApiResult<StatusCode> {
    let request: SessionKeys = authed.json()?;
    let claim = check_claim(&request.claim, purpose::SESSION_KEYS, state.now())?;
    let Some(key) = &claim.ml_dsa_key else {
        return Err(ApiError::bad_request("the claim names no ML-DSA key"));
    };
    if claim.signing_key != authed.session.signing_key || authed.session.ml_dsa_key.is_some() {
        return Err(ApiError::forbidden(
            "the claim must extend this classic session's key",
        ));
    }
    state
        .db
        .set_session_ml_dsa_key(&authed.session.token_hash, &key.0)
        .await?;
    audit::record(&state, Some(&authed.ctx), Event::ok("auth.session-keys")).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/auth/logout`
pub async fn logout(State(state): State<AppState>, authed: Authed) -> ApiResult<StatusCode> {
    state.db.revoke_session(&authed.session.token_hash).await?;
    audit::record(&state, Some(&authed.ctx), Event::ok("auth.logout")).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_are_found_among_others() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; pasejo_web=xyz; b=2"),
        );
        assert_eq!(cookie(&headers, WEB_COOKIE).as_deref(), Some("xyz"));
        assert_eq!(cookie(&headers, "missing"), None);
    }

    #[test]
    fn issuers_are_read_from_unverified_tokens() {
        let payload = b64(br#"{"iss":"https://kubernetes.default.svc"}"#);
        assert_eq!(
            unverified_issuer(&format!("e30.{payload}.sig")).as_deref(),
            Some("https://kubernetes.default.svc")
        );
        assert_eq!(unverified_issuer("garbage"), None);
    }
}
