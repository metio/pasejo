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
use pasejo_protocol::api::{DeviceAuthorization, ErrorCode, TokenRequest, TokenResponse, purpose};
use pasejo_protocol::attestation::hex;
use pasejo_protocol::encoding::{b64, random, sha256, unb64};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::spiffe::{SpiffeId, svid};
use pasejo_server_core::admission::{binding_refusal, operator_requires_binding};
use pasejo_server_core::api::Backend as _;
use pasejo_server_core::api::grants;
use pasejo_server_core::api::logins;
pub use pasejo_server_core::flows::key_fingerprint;
use pasejo_server_core::flows::{FLOW_LIFETIME, normalize_user_code, user_code};
use pasejo_server_core::storage::{
    AccountStorage, AppReturn, Directory, PendingGrant, ScimStorage as _, SignInFlow,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::{
    Authed, Binding, EMERGENCY_LIFETIME, PERSON_LIFETIME, SessionKind, SessionSource, check_claim,
    create_bound_session, create_session,
};
use crate::audit::{self, Event};
use crate::error::{ApiError, ApiResult};
use crate::html::{escape, message, page, user_code_form};
use crate::spiffe::read_bundles;
use crate::state::{AppState, RequestCtx};
use crate::users;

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
    let (signing_key, label) = grants::device_request(&body)?;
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
        match grants::open_grant(&state.db, &code, &device_code, &signing_key, &label, now).await {
            Ok(()) => break code,
            Err(error) if error.code == ErrorCode::Conflict => {}
            Err(error) => return Err(error),
        }
    };
    audit::record(&state, Some(&ctx), Event::ok("auth.device").detail(label)).await?;
    Ok(Json(grants::authorization(
        device_code,
        code,
        state.config.url("/auth/verify"),
    )))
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
    let user = grants::redeem(&state.db, &claim.value, &claim.signing_key, now).await?;
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.signing_key,
        SessionKind::Person,
        SessionSource::DeviceCode,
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
        org: None,
    }))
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
        return user_code_form();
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
/// `state` the app sent, checked against `[apps] redirect_uris`.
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
    logins::app_return(
        challenge,
        redirect,
        app_state,
        &state.config.apps.redirect_uris,
    )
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
            logins::issue_web_login(&state.db, &cookie, user, now).await?;
            Ok(Next::Redirect {
                location: logins::CONSOLE.to_owned(),
                cookie: Some(logins::web_cookie(&cookie, state.config.https())),
            })
        }
        "app" => {
            state.db.delete_flow(flow_state).await?;
            let app = app.ok_or_else(ApiError::internal)?;
            let code = b64(&random::<32>());
            Ok(Next::Redirect {
                location: logins::issue_app_login(&state.db, &code, &app, user, now).await?,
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
    let value = cookie(&headers, logins::WEB_COOKIE)
        .ok_or_else(|| ApiError::unauthorized("no console sign-in"))?;
    let user = logins::redeem_web_login(&state.db, &value, now).await?;
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.signing_key,
        SessionKind::Person,
        SessionSource::Console,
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
        org: None,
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
    let user =
        logins::redeem_app_login(&state.db, &claim.value, request.verifier.as_deref(), now).await?;
    crate::policy::require_sign_in_network(&state, user, ctx.ip).await?;
    let (token, expires) = create_session(
        &state,
        Some(user),
        &claim.signing_key,
        SessionKind::Person,
        SessionSource::App,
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
        org: None,
    }))
}

fn unverified_issuer(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let bytes = unb64(payload).ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    claims.get("iss")?.as_str().map(ToOwned::to_owned)
}

/// Signs the workload of the JWT-SVID `token` in to `org` as the machine
/// user the organization's log binds its SPIFFE ID to.
///
/// Until the token has verified under a domain the organization trusts,
/// every refusal reads the same, whether or not the organization exists,
/// and goes to the operator's chain, so nobody else writes into the
/// organization's by signing in.
async fn bound_workload(
    state: &AppState,
    ctx: &RequestCtx,
    org: Id,
    token: &str,
    signing_key: &PublicKey,
) -> ApiResult<TokenResponse> {
    let now = state.now();
    let verified = match state.log(org).await {
        Ok(log) => {
            let bundles = read_bundles(&state.config.spiffe, &log.state().trust_domains).await;
            let origin = state.config.origin().map_err(ApiError::from)?;
            match svid::verify(token, &bundles.bundles, &origin, signing_key, now) {
                // The verifier's leeway admits tokens that ended already,
                // and a session never outlives its token.
                Ok(svid) if svid.expires <= now => Err(svid::Refusal::Expired.to_string()),
                Ok(svid) => Ok((log, bundles, svid)),
                Err(refusal) if bundles.unusable.is_empty() => Err(refusal.to_string()),
                Err(refusal) => Err(format!("{refusal}; {}", bundles.unusable.join("; "))),
            }
        }
        Err(error) if error.code == ErrorCode::UnknownOrg => Err("unknown organization".into()),
        Err(error) => return Err(error),
    };
    let (log, bundles, svid) = match verified {
        Ok(verified) => verified,
        Err(reason) => {
            let event = Event::denied("auth.workload").detail(format!("for {org}: {reason}"));
            audit::record(state, Some(ctx), event).await?;
            return Err(ApiError::unauthorized("the workload token does not verify"));
        }
    };

    let spiffe_id = &svid.spiffe_id;
    let (user, binding) = match admit_bound(state, ctx, org, &log, spiffe_id).await {
        Ok(admitted) => admitted,
        Err(error) => {
            let detail = format!("{}: {}", spiffe_id.as_str(), error.message);
            let event = Event::denied("auth.workload").org(org).detail(detail);
            audit::record(state, Some(ctx), event).await?;
            return Err(error);
        }
    };
    let (token, expires) =
        create_bound_session(state, user, signing_key, &binding, svid.expires).await?;
    ctx.set_user(Some(user), SessionKind::Workload.label());
    let digest = bundles
        .digests
        .get(&spiffe_id.trust_domain())
        .map(|digest| hex(digest))
        .unwrap_or_default();
    let detail = format!("workload {} bundle sha256:{digest}", spiffe_id.as_str());
    let event = Event::ok("auth.session").org(org).detail(detail);
    audit::record(state, Some(ctx), event).await?;
    Ok(TokenResponse {
        token,
        expires,
        user: Some(user),
        org: Some(org),
    })
}

/// The machine user `log` binds `spiffe_id` to and the binding, when the
/// user may sign in to `org` from this address.
async fn admit_bound(
    state: &AppState,
    ctx: &RequestCtx,
    org: Id,
    log: &OrgLog,
    spiffe_id: &SpiffeId,
) -> ApiResult<(Id, Binding)> {
    let (user, seq) = log
        .state()
        .workloads
        .iter()
        .find(|(_, workload)| workload.spiffe_id.as_ref() == Some(spiffe_id))
        .and_then(|(user, workload)| Some((*user, workload.bound_seq?)))
        .ok_or_else(|| ApiError::forbidden("the organization binds no machine to this workload"))?;
    let summary = users::summary(state, user).await?;
    if !summary.as_ref().is_some_and(|summary| summary.machine) {
        return Err(ApiError::forbidden(
            "the workload is bound to a user who is no machine",
        ));
    }
    let active = summary.is_some_and(|summary| summary.active);
    if !active || state.db.scim_suspended(org, user).await? {
        return Err(ApiError::unauthorized("this machine is suspended"));
    }
    crate::policy::require_network(&state.config, log, ctx.ip)?;
    let binding = Binding {
        org,
        spiffe_id: spiffe_id.clone(),
        seq,
    };
    Ok((user, binding))
}

/// `POST /v1/auth/workload`
///
/// A claim naming an organization signs in by the binding in its log, any
/// other by the `[[workload]]` rules. The token never chooses between them.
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
    if let Some(org) = claim.org {
        return bound_workload(&state, &ctx, org, &jwt, &claim.signing_key)
            .await
            .map(Json);
    }
    if operator_requires_binding(&state.config.policy) {
        return Err(binding_refusal());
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
        &claim.signing_key,
        SessionKind::Machine,
        SessionSource::Workload,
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
        org: None,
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
    let user = device_user(&state, &claim.signing_key)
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
        &claim.signing_key,
        SessionKind::Emergency,
        SessionSource::Emergency,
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
        org: None,
    }))
}

/// The user owning an active device with `key` in some organization. A
/// paper device signs in only through its own challenge, so its key names
/// nobody here.
async fn device_user(state: &AppState, key: &PublicKey) -> ApiResult<Option<Id>> {
    for org in state.db.orgs().await? {
        let log = state.logs.get(&state.db, org.id).await?;
        if let Some(device) = log.state().devices.values().find(|device| {
            device.active && device.record.signing_key == *key && !device.record.is_paper()
        }) {
            return Ok(Some(device.record.user));
        }
    }
    Ok(None)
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
        assert_eq!(cookie(&headers, logins::WEB_COOKIE).as_deref(), Some("xyz"));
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
