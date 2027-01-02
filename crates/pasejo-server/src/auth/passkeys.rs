// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Passkey sign-up and sign-in on the server's own pages.
//!
//! The three browser flows (device grant, app PKCE, console cookie) keep
//! their wire protocol: where the identity provider's redirect stood, the
//! server renders a page whose module runs the WebAuthn ceremony against
//! the JSON endpoints below, and a verified passkey continues the flow
//! through [`flows::complete`]. Ceremony state travels sealed in the page,
//! so issuing a challenge writes nothing; answering one spends it.
//!
//! An app that is its own WebAuthn client, such as the Android app with the
//! account passkey in a local store, calls the same endpoints without a
//! page: its options request names an app sign-in in place of a flow, and
//! the ceremony ends with that sign-in's redirect. Its client data carries
//! the app's origin, which `[passkeys] app_origins` must list.
//!
//! A finished ceremony leaves an account grant in an `HttpOnly` cookie
//! scoped to these endpoints, which lets the page add a passkey or replace
//! the recovery codes. A recovery code signs the account in only through
//! such a grant marked `recovering`: the flow continues once the account
//! holds a new passkey.

use std::sync::Arc;

use axum::Extension;
use axum::Json;
use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pasejo_protocol::Id;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::{b64, random, unb64};
use pasejo_server_core::api::passkeys::verify_sign_in;
use pasejo_server_core::flows::FLOW_LIFETIME;
use pasejo_server_core::pages::Mode;
use pasejo_server_core::pages::passkey_attributes;
use pasejo_server_core::passkeys::page::{
    AccountView, Finished, Options, OptionsView, PasskeyView, Step,
};
use pasejo_server_core::passkeys::{
    self as rules, Accepted, AccountEventDraft, AccountGrant, Assertion, Authority,
    CEREMONY_LIFETIME, Ceremony, CeremonyKind, Purpose, RelyingParty, action, clean_name,
    recovery_code_hash, recovery_codes,
};
use pasejo_server_core::storage::passkeys::{NewAccount, NewPasskey, PasskeyStorage};
use pasejo_server_core::storage::{AccountStorage, AppReturn, NewUser, SignInFlow};
use pasejo_server_core::users::PASSKEY;
use serde::Deserialize;
use serde_json::Value;

use super::flows::{self, Completion, Next, cookie, limit, parse};
use crate::audit::{self, Event};
use crate::error::{ApiError, ApiResult};
use crate::html::module_page;
use crate::state::{AppState, RequestCtx};
use crate::users;

const ACCOUNT_COOKIE: &str = "pasejo_account";
const DEFAULT_LABEL: &str = "Passkey";

fn party(state: &AppState) -> ApiResult<&RelyingParty> {
    state
        .passkeys
        .as_ref()
        .ok_or_else(|| ApiError::new(ErrorCode::Unavailable, "passkeys are not enabled"))
}

/// Whether the server lets someone create an account here, with an
/// invitation when `invited` is set.
fn sign_up_open(state: &AppState, invited: bool) -> bool {
    state.config.passkeys.registration.admits(invited)
}

/// The passkeys the server registers, for an account that refuses classic
/// ones when `refuses_classic` is set.
fn accepted(state: &AppState, refuses_classic: bool) -> Accepted {
    Accepted::under(state.config.passkeys.require_post_quantum, refuses_classic)
}

/// Refuses a sign-up the registration policy does not admit. A sign-up
/// carrying an invitation needs the invitation to be open, whatever the
/// policy, since it redeems it.
async fn admit_sign_up(state: &AppState, invitation: Option<&str>) -> ApiResult<()> {
    if let Some(token) = invitation {
        crate::api::invitations::open(state, token).await?;
    }
    if !sign_up_open(state, invitation.is_some()) {
        return Err(ApiError::forbidden("this server does not take sign-ups"));
    }
    Ok(())
}

/// The page whose module runs passkey ceremonies, continuing `flow` when
/// one is given.
fn render(state: &AppState, mode: Mode, flow: Option<&str>) -> Response {
    render_invited(state, mode, flow, None)
}

/// The page, offering a sign-up that redeems `invitation` when one is
/// given.
fn render_invited(
    state: &AppState,
    mode: Mode,
    flow: Option<&str>,
    invitation: Option<&str>,
) -> Response {
    let mut attributes = passkey_attributes(mode, sign_up_open(state, invitation.is_some()), flow);
    if let Some(invitation) = invitation {
        attributes.push(("data-invitation", invitation.to_owned()));
    }
    if accepted(state, false) == Accepted::PostQuantum {
        attributes.push(("data-post-quantum", "true".to_owned()));
    }
    if let Some(flow) = flow
        && state.oidc.is_some()
    {
        attributes.push(("data-oidc", format!("/auth/oidc?flow={flow}")));
    }
    module_page(&attributes)
}

/// Starts a browser flow that signs in with a passkey and renders its page.
///
/// # Errors
///
/// Fails when the flow cannot be stored.
pub async fn flow_page(
    state: &AppState,
    purpose: &str,
    user_code: Option<String>,
    app: Option<AppReturn>,
) -> ApiResult<Response> {
    let flow = SignInFlow::passkey(b64(&random::<24>()), purpose, user_code, app, state.now());
    state.db.insert_flow(&flow).await?;
    Ok(render(state, Mode::SignIn, Some(&flow.state)))
}

fn standalone(state: &AppState, mode: Mode, invitation: Option<&str>) -> Response {
    if state.passkeys.is_none() {
        return StatusCode::NOT_FOUND.into_response();
    }
    render_invited(state, mode, None, invitation)
}

/// `GET /auth/signup?invitation=…`
pub async fn sign_up_page(
    State(state): State<AppState>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let invitation = query
        .get("invitation")
        .filter(|token| token.starts_with(pasejo_server_core::invitations::TOKEN_PREFIX));
    standalone(&state, Mode::SignUp, invitation.map(String::as_str))
}

/// `GET /auth/account`
pub async fn account_page(State(state): State<AppState>) -> Response {
    standalone(&state, Mode::Account, None)
}

/// `GET /auth/oidc?flow=…`: hands a passkey page's flow to the identity
/// provider instead, on a server that offers both.
pub async fn oidc(
    State(state): State<AppState>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let result = async {
        let flow = live_flow(&state, query.get("flow").map(String::as_str))
            .await?
            .ok_or_else(|| ApiError::bad_request("unknown or used sign-in"))?;
        state.db.delete_flow(&flow.state).await?;
        flows::start_flow(&state, &flow.purpose, flow.user_code, flow.app).await
    }
    .await;
    result.unwrap_or_else(|error| {
        crate::html::message(
            StatusCode::BAD_REQUEST,
            "Sign-in unavailable",
            &error.message,
        )
    })
}

/// The unclaimed passkey flow `state`, when one is named.
async fn live_flow(state: &AppState, flow: Option<&str>) -> ApiResult<Option<SignInFlow>> {
    let Some(flow) = flow else {
        return Ok(None);
    };
    let flow = state
        .db
        .unclaimed_flow(flow)
        .await?
        .filter(SignInFlow::is_passkey)
        .ok_or_else(|| ApiError::bad_request("unknown or used sign-in"))?;
    if flow.created + FLOW_LIFETIME <= state.now() {
        return Err(ApiError::bad_request("the sign-in took too long"));
    }
    Ok(Some(flow))
}

/// An app that runs the ceremony itself as a native WebAuthn client
/// instead of through a page: the PKCE challenge, redirect URI and state of
/// an app sign-in, as `GET /auth/app/start` takes them. The ceremony then
/// ends with the redirect that sign-in would end with.
#[derive(Debug, Deserialize)]
struct AppRequest {
    challenge: String,
    redirect_uri: String,
    state: String,
}

#[derive(Debug, Deserialize)]
struct SignInOptionsRequest {
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    app: Option<AppRequest>,
}

#[derive(Debug, Deserialize)]
struct SignUpOptionsRequest {
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    app: Option<AppRequest>,
    name: String,
    /// The token of the invitation the sign-up redeems.
    #[serde(default)]
    invitation: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CeremonyRequest {
    token: String,
    credential: Value,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RecoverRequest {
    #[serde(default)]
    flow: Option<String>,
    code: String,
}

/// The flow a ceremony continues: the page's `flow`, or a new app sign-in
/// flow for an app that runs the ceremony itself. Naming both is refused.
async fn ceremony_flow(
    state: &AppState,
    flow: Option<String>,
    app: Option<AppRequest>,
) -> ApiResult<Option<String>> {
    match (flow, app) {
        (Some(_), Some(_)) => Err(ApiError::bad_request(
            "a ceremony continues a flow or an app sign-in, not both",
        )),
        (flow, None) => {
            live_flow(state, flow.as_deref()).await?;
            Ok(flow)
        }
        (None, Some(app)) => {
            let app = flows::app_return(
                state,
                Some(&app.challenge),
                Some(&app.redirect_uri),
                Some(&app.state),
            )?;
            let flow =
                SignInFlow::passkey(b64(&random::<24>()), "app", None, Some(app), state.now());
            state.db.insert_flow(&flow).await?;
            Ok(Some(flow.state))
        }
    }
}

fn seal_ceremony(state: &AppState, ceremony: &Ceremony) -> String {
    rules::seal(&state.keys.passkeys, Purpose::Ceremony, ceremony)
}

fn open_ceremony(state: &AppState, token: &str) -> ApiResult<Ceremony> {
    rules::open(&state.keys.passkeys, Purpose::Ceremony, token)
}

fn account_cookie(state: &AppState, grant: &AccountGrant) -> ApiResult<HeaderValue> {
    let secure = if state.config.https() { "; Secure" } else { "" };
    let value = rules::seal(&state.keys.passkeys, Purpose::Account, grant);
    HeaderValue::from_str(&format!(
        "{ACCOUNT_COOKIE}={value}; Path=/auth/passkey; HttpOnly; SameSite=Strict; Max-Age={}{secure}",
        CEREMONY_LIFETIME / 1_000
    ))
    .map_err(|_| ApiError::internal())
}

fn account_grant(state: &AppState, headers: &HeaderMap) -> ApiResult<AccountGrant> {
    let value = cookie(headers, ACCOUNT_COOKIE)
        .ok_or_else(|| ApiError::unauthorized("sign in with a passkey first"))?;
    let grant: AccountGrant = rules::open(&state.keys.passkeys, Purpose::Account, &value)?;
    grant.check(state.now())?;
    Ok(grant)
}

/// Answers `body` with the account grant cookie for `grant` and, for a
/// redirect into the console, the console's sign-in cookie.
fn respond(
    state: &AppState,
    grant: &AccountGrant,
    body: Finished,
    extra_cookie: Option<String>,
) -> ApiResult<Response> {
    let mut response = Json(body).into_response();
    let headers = response.headers_mut();
    headers.append(header::SET_COOKIE, account_cookie(state, grant)?);
    if let Some(extra) = extra_cookie {
        headers.append(
            header::SET_COOKIE,
            HeaderValue::from_str(&extra).map_err(|_| ApiError::internal())?,
        );
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// The account as `grant` shows it.
async fn account_view(state: &AppState, grant: &AccountGrant) -> ApiResult<AccountView> {
    let user = grant.user;
    let current = grant.credential.as_deref();
    let keys = state.db.account_keys(user).await?;
    let name = users::summary(state, user)
        .await?
        .map_or_default(|summary| summary.name);
    let passkeys = state
        .db
        .passkeys_of(user)
        .await?
        .into_iter()
        .map(|passkey| {
            let id = b64(&passkey.id);
            PasskeyView {
                current: current == Some(id.as_str()),
                id,
                algorithm: passkey.algorithm,
                post_quantum: passkey.algorithm.is_some_and(rules::post_quantum),
                label: passkey.label,
                created: passkey.created,
                last_used: passkey.last_used,
            }
        })
        .collect();
    Ok(AccountView {
        name,
        passkeys,
        recovery_codes_left: state.db.recovery_codes_left(user).await?,
        refuses_classic: keys.refuses_classic,
        can_change_classic: keys
            .may_set_refusal(grant.authority(), !keys.refuses_classic)
            .is_ok(),
    })
}

/// Continues `flow` for the account of `grant`, the grant the finished
/// ceremony leaves, or shows the account when the ceremony continues no flow.
/// Answers the step and a cookie the step needs.
async fn proceed(
    state: &AppState,
    ctx: &RequestCtx,
    flow: Option<&str>,
    grant: &AccountGrant,
    event: Event,
) -> ApiResult<(Step, Option<String>)> {
    let user = grant.user;
    let Some(flow) = live_flow(state, flow).await? else {
        ctx.set_user(Some(user), "person");
        if !users::summary(state, user)
            .await?
            .is_some_and(|summary| summary.active)
        {
            return Err(ApiError::forbidden("this account is suspended"));
        }
        audit::record(state, Some(ctx), event).await?;
        return Ok((Step::Account(account_view(state, grant).await?), None));
    };
    let name = users::summary(state, user)
        .await?
        .map_or_default(|summary| summary.name);
    let next = flows::complete(
        state,
        ctx,
        Completion {
            flow_state: &flow.state,
            purpose: &flow.purpose,
            user_code: flow.user_code,
            app: flow.app,
            user,
            name,
        },
        event,
    )
    .await?;
    Ok(match next {
        Next::Approve {
            name,
            label,
            fingerprint,
            approval,
        } => (
            Step::Approve {
                name,
                label,
                fingerprint,
                approval,
            },
            None,
        ),
        Next::Redirect { location, cookie } => (Step::Redirect { location }, cookie),
    })
}

/// Spends the challenge a verified answer named, so it verifies once.
async fn spend(state: &AppState, challenge: &[u8]) -> ApiResult<()> {
    if state
        .db
        .spend_challenge(challenge, state.now() + CEREMONY_LIFETIME)
        .await?
    {
        Ok(())
    } else {
        Err(ApiError::unauthorized("the challenge was answered before"))
    }
}

fn credential_bytes(request: &CeremonyRequest) -> ApiResult<Vec<u8>> {
    serde_json::to_vec(&request.credential).map_err(|_| ApiError::bad_request("bad credential"))
}

/// `POST /auth/passkey/sign-in/options`
pub async fn sign_in_options(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<Options>> {
    limit(&state, &ctx, "passkey")?;
    let party = party(&state)?;
    let request: SignInOptionsRequest = parse(&body)?;
    let flow = ceremony_flow(&state, request.flow, request.app).await?;
    let started = rules::start_assertion(party, state.now())?;
    let token = seal_ceremony(
        &state,
        &Ceremony {
            kind: CeremonyKind::SignIn,
            expires: state.now() + CEREMONY_LIFETIME,
            user: None,
            name: None,
            flow,
            invitation: None,
            state: b64(&started.state),
        },
    );
    Ok(Json(Options {
        options: started.options,
        token,
    }))
}

/// `POST /auth/passkey/sign-in`
pub async fn sign_in(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    let party = party(&state)?;
    let request: CeremonyRequest = parse(&body)?;
    let now = state.now();
    let ceremony = open_ceremony(&state, &request.token)?;
    let server_state = ceremony.state(CeremonyKind::SignIn, now)?;
    let assertion = Assertion::parse(&credential_bytes(&request)?)?;
    let credential_id = assertion.credential_id();
    let result = verify_sign_in(&state.db, party, &server_state, &assertion, now).await;
    let user = match result {
        Ok(user) => user,
        Err(error) => {
            audit::record(
                &state,
                Some(&ctx),
                Event::denied("auth.passkey").detail(error.message.clone()),
            )
            .await?;
            return Err(error);
        }
    };
    let grant = AccountGrant {
        user,
        expires: now + CEREMONY_LIFETIME,
        flow: None,
        recovering: false,
        credential: Some(b64(&credential_id)),
        signed: true,
    };
    let (next, extra) = proceed(
        &state,
        &ctx,
        ceremony.flow.as_deref(),
        &grant,
        Event::ok("auth.passkey").detail("sign-in"),
    )
    .await?;
    state
        .db
        .append_account_event(
            user,
            &AccountEventDraft {
                time: now,
                action: action::SIGN_IN,
                credential: Some(b64(&credential_id)),
            },
        )
        .await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: None,
            next,
        },
        extra,
    )
}

/// `POST /auth/passkey/sign-up/options`
pub async fn sign_up_options(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Json<Options>> {
    limit(&state, &ctx, "passkey")?;
    let party = party(&state)?;
    let request: SignUpOptionsRequest = parse(&body)?;
    admit_sign_up(&state, request.invitation.as_deref()).await?;
    let name = clean_name(&request.name)
        .ok_or_else(|| ApiError::bad_request("the display name must be 1 to 64 characters"))?;
    let flow = ceremony_flow(&state, request.flow, request.app).await?;
    let user = Id::random();
    let started = rules::start_registration(
        party,
        user,
        &name,
        &[],
        accepted(&state, false),
        state.now(),
    )?;
    let token = seal_ceremony(
        &state,
        &Ceremony {
            kind: CeremonyKind::SignUp,
            expires: state.now() + CEREMONY_LIFETIME,
            user: Some(user),
            name: Some(name),
            flow,
            invitation: request.invitation,
            state: b64(&started.state),
        },
    );
    Ok(Json(Options {
        options: started.options,
        token,
    }))
}

/// `POST /auth/passkey/sign-up`
pub async fn sign_up(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    let party = party(&state)?;
    let request: CeremonyRequest = parse(&body)?;
    let now = state.now();
    let ceremony = open_ceremony(&state, &request.token)?;
    admit_sign_up(&state, ceremony.invitation.as_deref()).await?;
    let server_state = ceremony.state(CeremonyKind::SignUp, now)?;
    let user = ceremony.user.ok_or_else(ApiError::internal)?;
    let name = ceremony.name.clone().ok_or_else(ApiError::internal)?;
    let (credential, challenge) = rules::finish_registration(
        party,
        &server_state,
        &credential_bytes(&request)?,
        accepted(&state, false),
        now,
    )?;
    if credential.user != user {
        return Err(ApiError::unauthorized(
            "the passkey belongs to another account",
        ));
    }
    spend(&state, &challenge).await?;
    let codes = recovery_codes();
    let hashes: Vec<[u8; 32]> = codes
        .iter()
        .filter_map(|code| recovery_code_hash(code))
        .collect();
    let label = label(request.label.as_deref());
    let subject = user.to_string();
    let created = state
        .db
        .create_account(NewAccount {
            user: NewUser {
                id: user,
                issuer: PASSKEY,
                subject: &subject,
                email: "",
                name: &name,
                machine: false,
                created: now,
            },
            passkey: NewPasskey {
                id: &credential.id,
                user,
                static_state: &credential.static_state,
                dynamic_state: &credential.dynamic_state,
                transports: credential.transports,
                label: &label,
                created: now,
            },
            recovery_codes: &hashes,
            event: &AccountEventDraft {
                time: now,
                action: action::CREATE,
                credential: Some(b64(&credential.id)),
            },
        })
        .await?;
    if created.is_none() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "this passkey is registered already",
        ));
    }
    // The account exists from here on, and its recovery codes are shown
    // only in this answer. A redemption that another one won in between
    // leaves the account without an organization, as a sign-up without an
    // invitation would, instead of withholding the codes.
    if let Some(invitation) = &ceremony.invitation
        && let Err(error) =
            crate::api::invitations::redeem_token(&state, Some(&ctx), invitation, user).await
    {
        tracing::warn!(message = %error.message, "a sign-up could not redeem its invitation");
    }
    let grant = AccountGrant {
        user,
        expires: now + CEREMONY_LIFETIME,
        flow: None,
        recovering: false,
        credential: Some(b64(&credential.id)),
        signed: false,
    };
    let (next, extra) = proceed(
        &state,
        &ctx,
        ceremony.flow.as_deref(),
        &grant,
        Event::ok("auth.passkey").detail("sign-up"),
    )
    .await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: Some(codes),
            next,
        },
        extra,
    )
}

fn label(requested: Option<&str>) -> String {
    requested
        .and_then(clean_name)
        .unwrap_or_else(|| DEFAULT_LABEL.to_owned())
}

/// Options to register another passkey for the account of a grant with
/// `authority`, excluding the ones it holds.
async fn add_options(
    state: &AppState,
    user: Id,
    authority: Authority<'_>,
    flow: Option<String>,
) -> ApiResult<OptionsView> {
    let party = party(state)?;
    let keys = state.db.account_keys(user).await?;
    keys.admit(authority)?;
    let name = users::summary(state, user)
        .await?
        .map_or_default(|summary| summary.name);
    let exclude: Vec<Vec<u8>> = keys.held.into_iter().map(|held| held.id).collect();
    let started = rules::start_registration(
        party,
        user,
        clean_name(&name).as_deref().unwrap_or(DEFAULT_LABEL),
        &exclude,
        accepted(state, keys.refuses_classic),
        state.now(),
    )?;
    Ok(OptionsView {
        options: started.options,
        token: seal_ceremony(
            state,
            &Ceremony {
                kind: CeremonyKind::AddPasskey,
                expires: state.now() + CEREMONY_LIFETIME,
                user: Some(user),
                name: None,
                flow,
                invitation: None,
                state: b64(&started.state),
            },
        ),
        refuses_classic: keys.refuses_classic,
    })
}

/// `POST /auth/passkey/recover`: signs in with a recovery code, which is
/// spent, and asks for a new passkey before the flow continues.
pub async fn recover(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    party(&state)?;
    let request: RecoverRequest = parse(&body)?;
    live_flow(&state, request.flow.as_deref()).await?;
    let now = state.now();
    let hash = recovery_code_hash(&request.code);
    let user = match hash {
        Some(hash) => {
            state
                .db
                .spend_recovery_code(
                    &hash,
                    &AccountEventDraft {
                        time: now,
                        action: action::RECOVER,
                        credential: None,
                    },
                    now,
                )
                .await?
        }
        None => None,
    };
    let Some(user) = user else {
        audit::record(
            &state,
            Some(&ctx),
            Event::denied("auth.passkey").detail("unknown or spent recovery code"),
        )
        .await?;
        return Err(ApiError::unauthorized("unknown or spent recovery code"));
    };
    ctx.set_user(Some(user), "person");
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.passkey").detail("recovery code"),
    )
    .await?;
    let grant = AccountGrant {
        user,
        expires: now + CEREMONY_LIFETIME,
        flow: request.flow,
        recovering: true,
        credential: None,
        signed: false,
    };
    let options = add_options(&state, user, grant.authority(), grant.flow.clone()).await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: None,
            next: Step::NewPasskey(Box::new(options)),
        },
        None,
    )
}

/// `POST /auth/passkey/add/options`
pub async fn add_passkey_options(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
) -> ApiResult<Json<OptionsView>> {
    limit(&state, &ctx, "passkey")?;
    let grant = account_grant(&state, &headers)?;
    let options = add_options(&state, grant.user, grant.authority(), grant.flow.clone()).await?;
    Ok(Json(options))
}

/// `POST /auth/passkey/add`
pub async fn add_passkey(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    let party = party(&state)?;
    let grant = account_grant(&state, &headers)?;
    let request: CeremonyRequest = parse(&body)?;
    let now = state.now();
    let ceremony = open_ceremony(&state, &request.token)?;
    let server_state = ceremony.state(CeremonyKind::AddPasskey, now)?;
    if ceremony.user != Some(grant.user) {
        return Err(ApiError::unauthorized(
            "the ceremony is for another account",
        ));
    }
    let (credential, challenge) = rules::finish_registration(
        party,
        &server_state,
        &credential_bytes(&request)?,
        accepted(&state, false),
        now,
    )?;
    if credential.user != grant.user {
        return Err(ApiError::unauthorized(
            "the passkey belongs to another account",
        ));
    }
    spend(&state, &challenge).await?;
    let label = label(request.label.as_deref());
    state
        .db
        .add_passkey(
            NewPasskey {
                id: &credential.id,
                user: grant.user,
                static_state: &credential.static_state,
                dynamic_state: &credential.dynamic_state,
                transports: credential.transports,
                label: &label,
                created: now,
            },
            grant.authority(),
            &AccountEventDraft {
                time: now,
                action: action::PASSKEY_ADD,
                credential: Some(b64(&credential.id)),
            },
        )
        .await??;
    let flow = grant.recovering.then_some(grant.flow).flatten();
    // The new passkey has signed nothing yet, so only a grant that a sign-in
    // issued stays one.
    let grant = AccountGrant {
        user: grant.user,
        expires: now + CEREMONY_LIFETIME,
        flow: None,
        recovering: false,
        signed: !grant.recovering && grant.signed,
        credential: grant.credential.or_else(|| Some(b64(&credential.id))),
    };
    let (next, extra) = proceed(
        &state,
        &ctx,
        flow.as_deref(),
        &grant,
        Event::ok("auth.passkey").detail("passkey added"),
    )
    .await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: None,
            next,
        },
        extra,
    )
}

/// `POST /auth/passkey/recovery-codes`: replaces the account's recovery
/// codes with ten new ones, shown once.
pub async fn replace_recovery_codes(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    party(&state)?;
    let grant = account_grant(&state, &headers)?;
    if grant.recovering {
        return Err(ApiError::forbidden("register a new passkey first"));
    }
    let now = state.now();
    let codes = recovery_codes();
    let hashes: Vec<[u8; 32]> = codes
        .iter()
        .filter_map(|code| recovery_code_hash(code))
        .collect();
    state
        .db
        .replace_recovery_codes(
            grant.user,
            &hashes,
            grant.authority(),
            &AccountEventDraft {
                time: now,
                action: action::RECOVERY_CODES,
                credential: None,
            },
            now,
        )
        .await??;
    ctx.set_user(Some(grant.user), "person");
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.passkey").detail("recovery codes replaced"),
    )
    .await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: Some(codes),
            next: Step::Account(account_view(&state, &grant).await?),
        },
        None,
    )
}

#[derive(Debug, Deserialize)]
struct RemoveRequest {
    /// The base64url credential identifier of the passkey to remove.
    credential: String,
}

/// `POST /auth/passkey/remove`: removes one passkey of the signed-in
/// account. The passkey that signed the account in and the last passkey the
/// account accepts stay, so a removal never locks the account out.
pub async fn remove_passkey(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    party(&state)?;
    let grant = account_grant(&state, &headers)?;
    if grant.recovering {
        return Err(ApiError::forbidden("register a new passkey first"));
    }
    let request: RemoveRequest = parse(&body)?;
    let id = unb64(&request.credential).map_err(|_| ApiError::bad_request("malformed passkey"))?;
    let canonical = b64(&id);
    if grant.credential.as_deref() == Some(canonical.as_str()) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "the passkey that signed in stays; sign in with another one to remove it",
        ));
    }
    let now = state.now();
    state
        .db
        .remove_passkey(
            grant.user,
            &id,
            grant.authority(),
            &AccountEventDraft {
                time: now,
                action: action::PASSKEY_REMOVE,
                credential: Some(canonical),
            },
        )
        .await??;
    ctx.set_user(Some(grant.user), "person");
    audit::record(
        &state,
        Some(&ctx),
        Event::ok("auth.passkey").detail("passkey removed"),
    )
    .await?;
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: None,
            next: Step::Account(account_view(&state, &grant).await?),
        },
        None,
    )
}

#[derive(Debug, Deserialize)]
struct ClassicRequest {
    /// Whether the account refuses classic passkeys from here on.
    refuse: bool,
}

/// `POST /auth/passkey/classic`: makes the account refuse sign-ins with its
/// classic passkeys, or accept them again.
///
/// After a recovery code only accepting them is possible. It answers new
/// options, since the ones the recovery gave out offer no classic algorithm,
/// and renews the grant for them when it changed the account.
pub async fn set_classic_refusal(
    State(state): State<AppState>,
    Extension(ctx): Extension<Arc<RequestCtx>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    limit(&state, &ctx, "passkey")?;
    party(&state)?;
    let mut grant = account_grant(&state, &headers)?;
    let ClassicRequest { refuse } = parse(&body)?;
    let now = state.now();
    let changed = state
        .db
        .set_classic_refusal(
            grant.user,
            refuse,
            grant.authority(),
            &AccountEventDraft {
                time: now,
                action: if refuse {
                    action::REFUSE_CLASSIC
                } else {
                    action::ACCEPT_CLASSIC
                },
                credential: grant.credential.clone(),
            },
        )
        .await??
        .is_some();
    ctx.set_user(Some(grant.user), "person");
    if changed {
        audit::record(
            &state,
            Some(&ctx),
            Event::ok("auth.passkey").detail(if refuse {
                "classic passkeys refused"
            } else {
                "classic passkeys accepted"
            }),
        )
        .await?;
    }
    let next = if grant.recovering {
        if changed {
            grant.expires = now + CEREMONY_LIFETIME;
        }
        let options =
            add_options(&state, grant.user, grant.authority(), grant.flow.clone()).await?;
        Step::NewPasskey(Box::new(options))
    } else {
        Step::Account(account_view(&state, &grant).await?)
    };
    respond(
        &state,
        &grant,
        Finished {
            recovery_codes: None,
            next,
        },
        None,
    )
}
