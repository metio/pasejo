// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Worker and its Durable Objects.
//!
//! The front Worker routes each request: `/v1/orgs/{org}/…` to the
//! organization's object in the `eu` jurisdiction, everything else to
//! itself. Each object opens its storage when workerd constructs it, which
//! migrates the object's schema before its first request.
//!
//! Each object keeps one alarm set to the next time its schedule wants it
//! (see [`crate::maintenance`]). Every request an object receives checks the
//! alarm and re-arms it when it stopped, and the cron trigger sends the same
//! check to a page of organizations per run, so an organization nobody uses
//! is reached as well. Account objects have no directory to page through;
//! their own requests keep them armed.
//!
//! An organization whose admins configured a webhook gets its audit events
//! posted to it from its object's alarm, signed as the self-hosted server
//! signs them.
//!
//! With a snapshot bucket bound and the `SNAPSHOT_KEY` secret set, the
//! organization alarm also writes the organization's nightly snapshot to
//! R2, and the operator's routes under `/_operator/orgs/{org}/…`, behind
//! Cloudflare Access, restore an object from a snapshot or from a point in
//! time (see [`snapshots`]).
//!
//! API requests run the handlers the self-hosted server runs (see
//! [`crate::serving`]): the front answers `GET /v1/server` and `/healthz`
//! itself, authenticates an organization request at the account object its
//! session token names, checks that the directory lists the organization
//! and forwards the request with the resolved actor to the organization's
//! object. Device sign-in runs at the front over one grant object per user
//! code and the approving person's account object: the person opens
//! `/auth/verify`, signs in with a passkey their account object verifies,
//! and decides the grant (see [`crate::serving::pages`]). The pages' module
//! and stylesheet are the console's static files, which wrangler serves
//! from the assets directory before a request reaches the Worker.
//! `POST /v1/orgs` founds an organization at the object its genesis names
//! and then lists it in the directory. What an organization's log changes
//! ask of accounts, their organizations and their sessions, the object
//! stores with the change and delivers to the account objects after it
//! answered, and again from its alarm until they accept it. Routes the
//! shared handlers do not serve yet answer `unavailable`.

mod abuse;
mod analytics;
mod billing;
mod snapshots;
mod sql;
mod webhook;

use std::cell::Cell;
use std::net::IpAddr;

use js_sys::{Function, Reflect, Uint8Array};
use pasejo_protocol::api::{
    ErrorBody, ErrorCode, Me, OrgCreation, OrgSummary, TokenRequest, purpose,
};
use pasejo_protocol::attestation::Anchors;
use pasejo_protocol::encoding::{Fixed, sha256};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::request::{NONCE_HEADER, PROOF_HEADER, TIMESTAMP_HEADER, token_from_header};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::abuse::{Attempt, Gate, Guarded};
use pasejo_server_core::analytics::{Metric, Recorder};
use pasejo_server_core::api::Reply;
use pasejo_server_core::api::grants;
use pasejo_server_core::api::logins;
use pasejo_server_core::auth::{SessionSource, check_claim, token_account};
use pasejo_server_core::clock::Clock;
use pasejo_server_core::error::ApiError;
use pasejo_server_core::flows::user_code;
use pasejo_server_core::founding::Admission;
use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::maintenance::{Report, WATCHDOG_GRACE, Watch, watch};
use pasejo_server_core::pages;
use pasejo_server_core::passkeys::RelyingParty;
use pasejo_server_core::passkeys::page::{Finished, Step};
use pasejo_server_core::policy::{OperatorTable, require_sign_in_network};
use serde::Serialize;
use wasm_bindgen::{JsCast, JsValue};
use worker::{
    DurableObject, Env, Headers, Method, ObjectNamespace, Request, RequestInit, Response,
    ResponseBody, ResponseBuilder, Result, ScheduleContext, ScheduledEvent, State, Storage, Stub,
    Url, console_error, durable_object, event,
};

use self::analytics::Analytics;
use self::sql::{D1, ObjectSql};
use crate::founding;
use crate::grant::{GrantDatabase, code_user_code, device_code};
use crate::maintenance::{Settings, WATCHDOG_BATCH, next_cursor};
use crate::organization::outbox::AccountTransport;
use crate::plans::{self, Catalog};
use crate::routing::{self, Route};
use crate::serving::pages::{
    self as sign_in_pages, APP_EXCHANGE_PATH, Continuation, DEVICE_DECISION_PATH, Decided,
    DeviceDecision, Exchange, GRANT_PENDING_PATH, Hosted, Issued, PASSKEY_SIGN_IN_PATH, Pending,
    PendingQuery, SignInCall, SignedIn, VerifyRequest, WEB_EXCHANGE_PATH, app_page, decided,
    decision, device_page, flow_page, sign_in_call, verify_request,
};
use crate::serving::{
    ACTOR_HEADER, AUTHENTICATE_PATH, Authenticated, Check, Decide, FOUND_PATH, Forwarded,
    ForwardedRequest, GRANT_DECIDE_PATH, GRANT_OPEN_PATH, GRANT_REDEEM_PATH, LOGOUT_PATH, LogCache,
    ME_PATH, MEMBERSHIPS_PATH, Membership, NetworkQuery, NetworkVerdict, ObjectContext, OpenGrant,
    PersonSession, Redeem, Redeemed, SESSION_END_PATH, SESSION_PATH, SESSIONS_END_OTHERS_PATH,
    SESSIONS_PATH, SIGN_IN_NETWORK_PATH, SessionsCall, claim_founding, client_address, founded_org,
    hosted_server_info, may_found, require_body_size, require_listed, session_in_path,
};
use crate::snapshot::Snapshots;
use crate::{AccountDatabase, DirectoryDatabase, OrganizationDatabase};

/// The secret holding the server's master key, base64url of 32 bytes.
const MASTER_KEY: &str = "MASTER_KEY";

/// The variable naming the checkpoint interval in seconds.
const CHECKPOINT_INTERVAL: &str = "CHECKPOINT_INTERVAL_SECONDS";

/// The variable naming how many days audit events are kept.
const RETENTION_DAYS: &str = "AUDIT_RETENTION_DAYS";

/// The variable naming the relying party passkeys are scoped to.
const PASSKEY_RP_ID: &str = "PASSKEY_RP_ID";

/// The variable naming the origins whose pages may run passkey ceremonies,
/// separated by commas.
const PASSKEY_ORIGINS: &str = "PASSKEY_ORIGINS";

/// The variable naming the redirect URIs apps may sign in with, separated
/// by commas.
const APP_REDIRECT_URIS: &str = "APP_REDIRECT_URIS";

/// The host of the watchdog's requests to objects; a stub's `fetch` needs
/// an absolute URL, and the object reads only its path.
const INTERNAL_ORIGIN: &str = "https://objects.internal";

/// A reply as a response, with the headers the self-hosted server adds to
/// every response.
fn respond(reply: Reply) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    headers.set("cache-control", "no-store")?;
    headers.set("x-content-type-options", "nosniff")?;
    headers.set(
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    )?;
    Ok(ResponseBuilder::new()
        .with_status(reply.status)
        .with_headers(headers)
        .body(ResponseBody::Body(reply.body)))
}

/// A rendered page under `csp`, with the headers the self-hosted server
/// adds to its pages.
fn html(status: u16, body: String, csp: &str) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", pages::HTML)?;
    headers.set("content-security-policy", csp)?;
    for (name, value) in pages::PAGE_HEADERS {
        headers.set(name, value)?;
    }
    headers.set(
        "strict-transport-security",
        "max-age=63072000; includeSubDomains",
    )?;
    Ok(ResponseBuilder::new()
        .with_status(status)
        .with_headers(headers)
        .body(ResponseBody::Body(body.into_bytes())))
}

/// A page with one paragraph.
fn message(status: u16, title: &str, text: &str) -> Result<Response> {
    html(status, pages::message(title, text), pages::PAGE_CSP)
}

fn unavailable() -> Result<Response> {
    respond(crate::serving::unavailable())
}

fn failed(error: impl std::fmt::Display) -> worker::Error {
    worker::Error::RustError(format!("{error:#}"))
}

/// The time, from `Date.now()`.
fn now() -> Millis {
    Clock::default().now()
}

/// `namespace` restricted to [`routing::JURISDICTION`].
fn restricted(namespace: &ObjectNamespace) -> Result<ObjectNamespace> {
    let restrict = Reflect::get(namespace.as_ref(), &JsValue::from_str("jurisdiction"))?
        .dyn_into::<Function>()?;
    Ok(restrict
        .call1(
            namespace.as_ref(),
            &JsValue::from_str(routing::JURISDICTION),
        )?
        .unchecked_into())
}

/// The organization namespace restricted to [`routing::JURISDICTION`].
fn organizations(env: &Env) -> Result<ObjectNamespace> {
    restricted(&env.durable_object(routing::ORGANIZATIONS)?)
}

/// The maintenance settings from the Worker's variables. A value that does
/// not parse is logged and replaced by the default, which keeps every
/// audit event.
fn settings(env: &Env) -> Settings {
    let var = |name| env.var(name).ok().map(|value| value.to_string());
    Settings::from_vars(
        var(CHECKPOINT_INTERVAL).as_deref(),
        var(RETENTION_DAYS).as_deref(),
    )
    .unwrap_or_else(|error| {
        console_error!("maintenance settings ignored: {error:#}");
        Settings::default()
    })
}

/// The keys derived from the master key, or `None` when the secret is
/// missing or malformed.
fn server_keys(env: &Env) -> Option<ServerKeys> {
    let secret = env.secret(MASTER_KEY).ok()?;
    match ServerKeys::parse(&secret.to_string()) {
        Ok(keys) => Some(keys),
        Err(error) => {
            console_error!("{MASTER_KEY} ignored: {error:#}");
            None
        }
    }
}

/// Sets the object's alarm to `next`, or deletes it when nothing is due.
async fn arm(storage: &Storage, next: Option<Millis>, now: Millis) -> Result<()> {
    match next {
        Some(at) => {
            let offset = i64::try_from(at.saturating_sub(now)).unwrap_or(i64::MAX);
            storage.set_alarm(offset).await
        }
        None => storage.delete_alarm().await,
    }
}

/// The earlier of two optional times.
fn earliest(first: Option<Millis>, second: Option<Millis>) -> Option<Millis> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (first, second) => first.or(second),
    }
}

/// Moves the object's alarm forward to `due` when it is set later or not
/// at all.
async fn arm_by(storage: &Storage, due: Option<Millis>, now: Millis) -> Result<()> {
    let Some(due) = due else {
        return Ok(());
    };
    let alarm = storage
        .get_alarm()
        .await?
        .and_then(|time| Millis::try_from(time).ok());
    if alarm.is_none_or(|alarm| alarm > due) {
        arm(storage, Some(due), now).await?;
    }
    Ok(())
}

/// Re-arms the object's alarm when [`watch`] says it stopped. Answers
/// whether it did.
async fn keep_armed(storage: &Storage, wanted: Option<Millis>, now: Millis) -> Result<bool> {
    let alarm = storage
        .get_alarm()
        .await?
        .and_then(|time| Millis::try_from(time).ok());
    match watch(alarm, wanted, now, WATCHDOG_GRACE) {
        Watch::Armed => Ok(false),
        Watch::Rearm(at) => {
            arm(storage, Some(at), now).await?;
            Ok(true)
        }
    }
}

/// Logs the failed tasks of an alarm and counts the alarm.
fn report(env: &Env, kind: &str, report: &Report) {
    let mut failed = 0;
    for (task, error) in report.failures() {
        failed += 1;
        console_error!("{kind} alarm: {task:?} failed: {error}");
    }
    Analytics::from_env(env).record(None, Metric::Alarm { failed });
}

/// The answer of an object to the watchdog's check.
fn watched(rearmed: bool) -> Result<Response> {
    Response::from_json(&serde_json::json!({ "rearmed": rearmed }))
}

/// The account namespace restricted to [`routing::JURISDICTION`].
fn accounts(env: &Env) -> Result<ObjectNamespace> {
    restricted(&env.durable_object(routing::ACCOUNTS)?)
}

/// The path and query of `url`, as a client signs them.
fn path_and_query(url: &Url) -> String {
    url.query().map_or_else(
        || url.path().to_owned(),
        |query| format!("{}?{query}", url.path()),
    )
}

/// A request to an object, with an optional body.
fn object_request(
    url: &str,
    method: Method,
    headers: Headers,
    body: Option<&[u8]>,
) -> Result<Request> {
    let mut init = RequestInit::new();
    init.with_method(method).with_headers(headers);
    if let Some(body) = body {
        init.with_body(Some(Uint8Array::from(body).into()));
    }
    Request::new_with_init(url, &init)
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _context: worker::Context) -> Result<Response> {
    if request.path().starts_with(crate::operator::PREFIX) {
        return snapshots::operator(request, &env).await;
    }
    if request.path().starts_with(founding::PREFIX) {
        return snapshots::founding(request, &env).await;
    }
    match routing::route(&request.path()) {
        Route::Organization(org) => forward(request, &env, org).await,
        Route::Front => front(request, &env).await,
    }
}

/// The requests the front answers itself.
async fn front(request: Request, env: &Env) -> Result<Response> {
    match (request.method(), request.path().as_str()) {
        (Method::Get, "/healthz") => Response::ok("ok"),
        (Method::Get, "/v1/server") => server_keys(env).map_or_else(unavailable, |keys| {
            respond(Reply::json(200, &hosted_server_info(&keys)))
        }),
        (Method::Post, "/v1/auth/device") => device(request, env).await,
        (Method::Post, "/v1/auth/token") => token(request, env).await,
        (Method::Post, "/v1/auth/logout") => logout(request, env).await,
        (Method::Get, "/v1/me") => me(request, env).await,
        (Method::Get, "/v1/me/sessions") => sessions(request, env, SESSIONS_PATH, None).await,
        (Method::Post, "/v1/me/sessions/revoke-others") => {
            sessions(request, env, SESSIONS_END_OTHERS_PATH, None).await
        }
        (Method::Delete, path) if let Some(id) = session_in_path(path) => {
            sessions(request, env, SESSION_END_PATH, Some(id.to_owned())).await
        }
        (Method::Post, "/v1/orgs") => create_org(request, env).await,
        (Method::Post, founding::REQUEST_PATH) => request_founding(request, env).await,
        (Method::Post, path) if path.starts_with(crate::billing::PREFIX) => {
            billing::notify(request, env).await
        }
        (Method::Get, "/auth/verify") => verify(request, env).await,
        (Method::Post, "/auth/verify/approve") => approve(request, env).await,
        (Method::Post, "/auth/passkey/sign-in/options") => sign_in_options(request, env).await,
        (Method::Post, "/auth/passkey/sign-in") => sign_in(request, env).await,
        (Method::Get, "/auth/app/start") => app_start(request, env).await,
        (Method::Get, "/auth/web/start") => web_start(request, env).await,
        (Method::Post, "/v1/auth/app") => app_exchange(request, env).await,
        (Method::Post, "/v1/auth/web") => web_exchange(request, env).await,
        _ => unavailable(),
    }
}

/// The client's address as the edge reports it.
fn client_ip(request: &Request) -> IpAddr {
    client_address(
        request
            .headers()
            .get("cf-connecting-ip")
            .ok()
            .flatten()
            .as_deref(),
    )
}

/// Admits a sign-in attempt through the rate limit of sign-ins.
async fn admit_sign_in(env: &Env, ip: IpAddr) -> std::result::Result<(), ApiError> {
    let client = ip.to_string();
    abuse::gates(env)
        .admit(&Attempt {
            route: Guarded::SignIn,
            client: &client,
            challenge: None,
        })
        .await
}

/// Answers an authentication refusal of the front. It becomes a metric and
/// counts against the client's sign-in limit; it never reaches an
/// organization's chain, since the request proved no actor.
async fn refuse(env: &Env, ip: IpAddr, error: ApiError) -> Result<Response> {
    Analytics::from_env(env).record(None, Metric::Refusal { code: error.code });
    if let Err(limited) = admit_sign_in(env, ip).await {
        return respond(Reply::error(limited));
    }
    respond(Reply::error(error))
}

/// A JSON `POST` of `body` to an object's internal `path`.
async fn call(stub: &Stub, path: &str, body: &impl Serialize) -> Result<Response> {
    let headers = Headers::new();
    headers.set("content-type", "application/json")?;
    stub.fetch_with_request(object_request(
        &format!("{INTERNAL_ORIGIN}{path}"),
        Method::Post,
        headers,
        Some(&serde_json::to_vec(body).map_err(failed)?),
    )?)
    .await
}

fn grant_stub(env: &Env, user_code: &str) -> Result<Stub> {
    restricted(&env.durable_object(routing::GRANTS)?)?
        .id_from_name(user_code)?
        .get_stub()
}

fn account_stub(env: &Env, account: Id) -> Result<Stub> {
    accounts(env)?
        .id_from_name(&account.to_string())?
        .get_stub()
}

/// The request's body, or the refusal of one above the path's limit. A
/// declared length is checked before reading, the read length after.
async fn read_body(request: &mut Request) -> Result<std::result::Result<Vec<u8>, ApiError>> {
    let path = request.path();
    let declared = request
        .headers()
        .get("content-length")?
        .and_then(|length| length.parse::<usize>().ok())
        .unwrap_or(0);
    if let Err(error) = require_body_size(&path, declared) {
        return Ok(Err(error));
    }
    let body = request.bytes().await?;
    Ok(require_body_size(&path, body.len()).map(|()| body))
}

/// `GET /v1/me`: the user and organizations of the session's account.
async fn me(request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    let (account, check) = match check_of(&request, &[])? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let mut answer = call(&account_stub(env, account)?, ME_PATH, &check).await?;
    if answer.status_code() != 200 {
        return refused_by_account(env, ip, answer).await;
    }
    let me: Me = answer.json().await?;
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    respond(
        match founding::answer_me(&directory, me, admission(env)).await {
            Ok(me) => Reply::json(200, &me),
            Err(error) => Reply::error(error),
        },
    )
}

/// The plan catalog from the `PLAN_CATALOG` variable. A value that does not
/// parse is logged and replaced by an empty catalog, under which every plan
/// record allows nothing to grow.
fn catalog(env: &Env) -> Catalog {
    let text = env
        .var(plans::CATALOG_VAR)
        .ok()
        .map(|value| value.to_string());
    Catalog::parse(text.as_deref()).unwrap_or_else(|error| {
        console_error!("plan catalog ignored: {error:#}");
        Catalog::default()
    })
}

/// Who may found organizations, from the `FOUNDING` variable.
fn admission(env: &Env) -> Admission {
    let setting = env
        .var(founding::ADMISSION_VAR)
        .ok()
        .map(|value| value.to_string());
    Admission::parse(setting.as_deref())
}

/// `POST /v1/founding/request`: the account the session names asks the
/// operator to let it found organizations.
async fn request_founding(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (account, check) = match check_of(&request, &body)? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let answer = call(&account_stub(env, account)?, AUTHENTICATE_PATH, &check).await?;
    if answer.status_code() != 200 {
        return refused_by_account(env, ip, answer).await;
    }
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    respond(
        match founding::request(&directory, account, &body, now()).await {
            Ok(status) => Reply::json(201, &serde_json::json!({ "status": status })),
            Err(error) => Reply::error(error),
        },
    )
}

/// Refuses a sign-in of `user` from `ip` that none of their organizations
/// admits, asking each organization object they are a member of.
async fn sign_in_network(
    env: &Env,
    user: Id,
    ip: IpAddr,
) -> Result<std::result::Result<(), ApiError>> {
    let mut answer = call(&account_stub(env, user)?, MEMBERSHIPS_PATH, &()).await?;
    if answer.status_code() != 200 {
        return Ok(Err(ApiError::internal()));
    }
    let memberships: Vec<Membership> = answer.json().await?;
    let mut admitted = Vec::new();
    for membership in memberships.iter().filter(|membership| membership.member) {
        let query = NetworkQuery {
            org: membership.org,
            user,
            ip,
        };
        let stub = organizations(env)?
            .id_from_name(&membership.org.to_string())?
            .get_stub()?;
        let mut answer = call(&stub, SIGN_IN_NETWORK_PATH, &query).await?;
        if answer.status_code() != 200 {
            continue;
        }
        let verdict: NetworkVerdict = answer.json().await?;
        if verdict.member {
            admitted.push(verdict.admitted);
        }
    }
    Ok(require_sign_in_network(admitted, ip))
}

/// The number of user codes drawn before a device authorization gives up;
/// a code collides only with a live grant.
const USER_CODE_DRAWS: usize = 4;

/// `POST /v1/auth/device`: opens a grant at the object of a fresh user code.
async fn device(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    if let Err(error) = admit_sign_in(env, ip).await {
        return respond(Reply::error(error));
    }
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (signing_key, label) = match grants::device_request(&body) {
        Ok(request) => request,
        Err(error) => return respond(Reply::error(error)),
    };
    let url = request.url()?;
    let verification_uri = format!("{}/auth/verify", url.origin().ascii_serialization());
    for _ in 0..USER_CODE_DRAWS {
        let code = user_code();
        let device_code = device_code(&code);
        let open = OpenGrant {
            user_code: code.clone(),
            device_code: device_code.clone(),
            signing_key: signing_key.clone(),
            label: label.clone(),
        };
        let answer = call(&grant_stub(env, &code)?, GRANT_OPEN_PATH, &open).await?;
        match answer.status_code() {
            204 => {
                return respond(Reply::json(
                    200,
                    &grants::authorization(device_code, code, verification_uri),
                ));
            }
            409 => {}
            _ => return Ok(answer),
        }
    }
    respond(Reply::error(ApiError::new(
        ErrorCode::Unavailable,
        "no free user code; try again",
    )))
}

/// `POST /v1/auth/token`: redeems the grant the device code names and
/// starts a session at the account of the person who approved it.
async fn token(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let claim = match serde_json::from_slice::<TokenRequest>(&body)
        .map_err(ApiError::from)
        .and_then(|request| check_claim(&request.claim, purpose::DEVICE, now()))
    {
        Ok(claim) => claim,
        Err(error) => return respond(Reply::error(error)),
    };
    let Some(user_code) = code_user_code(&claim.value) else {
        return respond(Reply::error(ApiError::new(
            ErrorCode::ExpiredToken,
            "unknown device code",
        )));
    };
    let redeem = Redeem {
        device_code: claim.value.clone(),
        signing_key: claim.signing_key.clone(),
    };
    let mut answer = call(&grant_stub(env, user_code)?, GRANT_REDEEM_PATH, &redeem).await?;
    if answer.status_code() != 200 {
        return Ok(answer);
    }
    let Redeemed { user } = answer.json().await?;
    if let Err(error) = sign_in_network(env, user, ip).await? {
        return respond(Reply::error(error));
    }
    let session = PersonSession {
        user,
        signing_key: claim.signing_key,
        source: Some(SessionSource::DeviceCode),
    };
    call(&account_stub(env, user)?, SESSION_PATH, &session).await
}

/// The comma-separated values of the variable `name`, or `None` when it is
/// not set.
fn list_var(env: &Env, name: &str) -> Option<Vec<String>> {
    Some(
        env.var(name)
            .ok()?
            .to_string()
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

/// The keys and relying party of the sign-in pages, or `None` when the
/// master key or the relying party is not configured.
fn sign_in_config(env: &Env) -> Option<(ServerKeys, RelyingParty)> {
    let keys = server_keys(env)?;
    let rp_id = env.var(PASSKEY_RP_ID).ok()?.to_string();
    let origins = list_var(env, PASSKEY_ORIGINS)?;
    match RelyingParty::new(&rp_id, origins) {
        Ok(party) => Some((keys, party)),
        Err(error) => {
            console_error!("passkeys disabled: {error:#}");
            None
        }
    }
}

/// The pending device grant under `user_code`, as its grant object
/// answers it.
async fn pending(env: &Env, user_code: &str) -> Result<std::result::Result<Pending, Response>> {
    let query = PendingQuery {
        user_code: user_code.to_owned(),
    };
    let mut answer = call(&grant_stub(env, user_code)?, GRANT_PENDING_PATH, &query).await?;
    if answer.status_code() == 200 {
        Ok(Ok(answer.json().await?))
    } else {
        Ok(Err(answer))
    }
}

/// `GET /auth/verify`: asks for the code a device shows, then signs in
/// with a passkey to decide its grant.
async fn verify(request: Request, env: &Env) -> Result<Response> {
    let code = match verify_request(request.url()?.query()) {
        VerifyRequest::Form => {
            return html(200, pages::user_code_form(), pages::PAGE_CSP);
        }
        VerifyRequest::Code(code) => code,
    };
    if admit_sign_in(env, client_ip(&request)).await.is_err() {
        return message(429, "Too many attempts", "Wait a minute and try again.");
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return message(503, "Sign-in unavailable", "passkeys are not enabled");
    };
    match pending(env, &code).await? {
        Ok(_) => {
            let hosted = Hosted {
                key: &keys.passkeys,
                party: &party,
            };
            html(200, device_page(hosted, &code, now()), pages::CONSOLE_CSP)
        }
        Err(answer) if answer.status_code() == 404 => message(
            404,
            "Unknown code",
            "This code is unknown or expired. Start the sign-in on the device again.",
        ),
        Err(_) => message(500, "Error", "The server could not look up the code."),
    }
}

/// `POST /auth/passkey/sign-in/options`
async fn sign_in_options(mut request: Request, env: &Env) -> Result<Response> {
    if let Err(error) = admit_sign_in(env, client_ip(&request)).await {
        return respond(Reply::error(error));
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return respond(Reply::error(ApiError::new(
            ErrorCode::Unavailable,
            "passkeys are not enabled",
        )));
    };
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let hosted = Hosted {
        key: &keys.passkeys,
        party: &party,
    };
    respond(Reply::from_result(sign_in_pages::sign_in_options(
        hosted,
        &body,
        now(),
    )))
}

/// `POST /auth/passkey/sign-in`: verifies the passkey at its account
/// object and answers the decision step of the device grant the sign-in
/// continues.
async fn sign_in(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    if let Err(error) = admit_sign_in(env, ip).await {
        return respond(Reply::error(error));
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return respond(Reply::error(ApiError::new(
            ErrorCode::Unavailable,
            "passkeys are not enabled",
        )));
    };
    let hosted = Hosted {
        key: &keys.passkeys,
        party: &party,
    };
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let SignInCall {
        account,
        call: verification,
    } = match sign_in_call(hosted, &body, now()) {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let mut answer = call(
        &account_stub(env, account)?,
        PASSKEY_SIGN_IN_PATH,
        &verification,
    )
    .await?;
    if answer.status_code() != 200 {
        Analytics::from_env(env).record(
            None,
            Metric::Refusal {
                code: ErrorCode::Unauthorized,
            },
        );
        return Ok(answer);
    }
    let mut signed_in: SignedIn = answer.json().await?;
    let Continuation::Device { user_code } = verification.then else {
        let Some(Issued { location, cookie }) = signed_in.login.take() else {
            return respond(Reply::error(ApiError::internal()));
        };
        let mut response = respond(Reply::json(
            200,
            &Finished {
                recovery_codes: None,
                next: Step::Redirect { location },
            },
        ))?;
        if let Some(cookie) = cookie {
            response
                .headers_mut()
                .set("set-cookie", &logins::web_cookie(&cookie, true))?;
        }
        return Ok(response);
    };
    let grant = match pending(env, &user_code).await? {
        Ok(grant) => grant,
        Err(answer) => return Ok(answer),
    };
    respond(Reply::json(
        200,
        &decision(hosted, signed_in, user_code, grant, now()),
    ))
}

/// `GET /auth/app/start`: an app's sign-in through the system browser.
async fn app_start(request: Request, env: &Env) -> Result<Response> {
    if admit_sign_in(env, client_ip(&request)).await.is_err() {
        return message(429, "Too many attempts", "Wait a minute and try again.");
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return message(503, "Sign-in unavailable", "passkeys are not enabled");
    };
    let redirect_uris = list_var(env, APP_REDIRECT_URIS).unwrap_or_default();
    let hosted = Hosted {
        key: &keys.passkeys,
        party: &party,
    };
    match app_page(hosted, request.url()?.query(), &redirect_uris, now()) {
        Ok(page) => html(200, page, pages::CONSOLE_CSP),
        Err(error) => message(400, "Sign-in failed", &error.message),
    }
}

/// `GET /auth/web/start`: the console's sign-in.
async fn web_start(request: Request, env: &Env) -> Result<Response> {
    if admit_sign_in(env, client_ip(&request)).await.is_err() {
        return message(429, "Too many attempts", "Wait a minute and try again.");
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return message(503, "Sign-in unavailable", "passkeys are not enabled");
    };
    let hosted = Hosted {
        key: &keys.passkeys,
        party: &party,
    };
    html(
        200,
        flow_page(hosted, Continuation::Web, now()),
        pages::CONSOLE_CSP,
    )
}

/// Starts a session for the user an account object redeemed a login
/// for, bound to the claim's key, after the sign-in network check.
async fn session_for(
    env: &Env,
    ip: IpAddr,
    account: Id,
    mut redeemed: Response,
    signing_key: PublicKey,
    source: SessionSource,
) -> Result<Response> {
    if redeemed.status_code() != 200 {
        return Ok(redeemed);
    }
    let Redeemed { user } = redeemed.json().await?;
    if user != account {
        return respond(Reply::error(ApiError::internal()));
    }
    if let Err(error) = sign_in_network(env, user, ip).await? {
        return respond(Reply::error(error));
    }
    let session = PersonSession {
        user,
        signing_key,
        source: Some(source),
    };
    call(&account_stub(env, user)?, SESSION_PATH, &session).await
}

/// `POST /v1/auth/app`: exchanges an app sign-in's code and PKCE verifier,
/// with a claim signed by the device key, for a session bound to that key.
async fn app_exchange(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    if let Err(error) = admit_sign_in(env, ip).await {
        return respond(Reply::error(error));
    }
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let Exchange {
        claim,
        account,
        call: exchange,
    } = match sign_in_pages::app_exchange(&body, now()) {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let redeemed = call(&account_stub(env, account)?, APP_EXCHANGE_PATH, &exchange).await?;
    session_for(
        env,
        ip,
        account,
        redeemed,
        claim.signing_key,
        SessionSource::App,
    )
    .await
}

/// `POST /v1/auth/web`: exchanges the console's sign-in cookie, with a
/// claim signed by the browser's device key, for a session bound to it.
async fn web_exchange(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    if let Err(error) = admit_sign_in(env, ip).await {
        return respond(Reply::error(error));
    }
    let cookies = request.headers().get("cookie")?;
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let Exchange {
        claim,
        account,
        call: exchange,
    } = match sign_in_pages::web_exchange(&body, cookies.as_deref(), now()) {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let redeemed = call(&account_stub(env, account)?, WEB_EXCHANGE_PATH, &exchange).await?;
    session_for(
        env,
        ip,
        account,
        redeemed,
        claim.signing_key,
        SessionSource::Console,
    )
    .await
}

/// `POST /auth/verify/approve`: the decision the signed-in person took,
/// taken by the grant object and recorded in their account's chain.
async fn approve(mut request: Request, env: &Env) -> Result<Response> {
    if admit_sign_in(env, client_ip(&request)).await.is_err() {
        return message(429, "Too many attempts", "Wait a minute and try again.");
    }
    let Some((keys, party)) = sign_in_config(env) else {
        return message(503, "Sign-in unavailable", "passkeys are not enabled");
    };
    let hosted = Hosted {
        key: &keys.passkeys,
        party: &party,
    };
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return message(400, "Approval failed", &error.message),
    };
    let Decided {
        user,
        user_code,
        approved,
    } = match decided(hosted, &body, now()) {
        Ok(decided) => decided,
        Err(error) => return message(400, "Approval failed", &error.message),
    };
    let decide = Decide {
        user_code: user_code.clone(),
        user,
        approved,
    };
    let answer = call(&grant_stub(env, &user_code)?, GRANT_DECIDE_PATH, &decide).await?;
    if answer.status_code() != 204 {
        return message(400, "Approval failed", "the device code expired");
    }
    let recorded = call(
        &account_stub(env, user)?,
        DEVICE_DECISION_PATH,
        &DeviceDecision { user, approved },
    )
    .await?;
    if recorded.status_code() != 204 {
        console_error!(
            "a device decision is missing from the account chain: {}",
            recorded.status_code()
        );
    }
    if approved {
        message(
            200,
            "Device approved",
            "Return to the device; it signs in within a few seconds.",
        )
    } else {
        message(200, "Device denied", "The device was not signed in.")
    }
}

/// The check the front sends for a signed request with `body`, and the
/// account its token names; or the refusal when the token names none.
fn check_of(request: &Request, body: &[u8]) -> Result<std::result::Result<(Id, Check), ApiError>> {
    let header = |name: &str| request.headers().get(name).ok().flatten();
    let Some(token) = header("authorization")
        .as_deref()
        .and_then(token_from_header)
        .map(ToOwned::to_owned)
    else {
        return Ok(Err(ApiError::unauthorized("missing session token")));
    };
    let Some(account) = token_account(&token) else {
        return Ok(Err(ApiError::unauthorized("unknown session")));
    };
    let url = request.url()?;
    Ok(Ok((
        account,
        Check {
            token_sha256: Fixed(sha256(token.as_bytes())),
            method: request.method().to_string(),
            path_and_query: path_and_query(&url),
            timestamp: header(TIMESTAMP_HEADER).unwrap_or_default(),
            nonce: header(NONCE_HEADER).unwrap_or_default(),
            proof: header(PROOF_HEADER).unwrap_or_default(),
            body_sha256: Fixed(sha256(body)),
        },
    )))
}

/// Records a refusal the account object answered, and passes it on.
async fn refused_by_account(env: &Env, ip: IpAddr, mut answer: Response) -> Result<Response> {
    let code = answer
        .json::<ErrorBody>()
        .await
        .map_or(ErrorCode::Unauthorized, |body| body.code);
    refuse(env, ip, ApiError::new(code, refusal_message(code))).await
}

/// The message of a refusal the front passes on; the account object's own
/// wording stays inside it.
const fn refusal_message(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::InvalidProof => "the request proof does not verify",
        ErrorCode::Forbidden => "the account is suspended",
        _ => "unknown session",
    }
}

/// `POST /v1/auth/logout`: ends the session the request proves.
async fn logout(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (account, check) = match check_of(&request, &body)? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let answer = call(&account_stub(env, account)?, LOGOUT_PATH, &check).await?;
    if answer.status_code() == 204 {
        Ok(answer)
    } else {
        refused_by_account(env, ip, answer).await
    }
}

/// The requests below `/v1/me/sessions`, answered by the account object at
/// its internal `path`.
async fn sessions(
    mut request: Request,
    env: &Env,
    path: &str,
    id: Option<String>,
) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (account, check) = match check_of(&request, &body)? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let answer = call(
        &account_stub(env, account)?,
        path,
        &SessionsCall { check, id },
    )
    .await?;
    // An unknown identifier comes after the request authenticated, so it
    // does not count as a failed sign-in.
    if matches!(answer.status_code(), 200 | 204 | 404) {
        Ok(answer)
    } else {
        refused_by_account(env, ip, answer).await
    }
}

/// Authenticates an organization request at the account object its token
/// names and forwards it to the organization's object with the actor.
async fn forward(mut request: Request, env: &Env, org: Id) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (account, check) = match check_of(&request, &body)? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let mut answer = call(&account_stub(env, account)?, AUTHENTICATE_PATH, &check).await?;
    if answer.status_code() != 200 {
        return refused_by_account(env, ip, answer).await;
    }
    let authenticated: Authenticated = answer.json().await?;
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    if let Err(error) = require_listed(&directory, org).await {
        return respond(Reply::error(error));
    }
    let url = request.url()?;
    to_organization(
        env,
        org,
        &request,
        authenticated,
        ip,
        url.as_str(),
        request.method(),
        &body,
    )
    .await
}

/// Sends a request to the object of `org` with the actor the account
/// object accepted.
#[allow(clippy::too_many_arguments)]
async fn to_organization(
    env: &Env,
    org: Id,
    request: &Request,
    authenticated: Authenticated,
    ip: IpAddr,
    url: &str,
    method: Method,
    body: &[u8],
) -> Result<Response> {
    let user_agent = request
        .headers()
        .get("user-agent")
        .ok()
        .flatten()
        .map(|agent| agent.chars().take(256).collect());
    let actor = Forwarded {
        authenticated,
        ip,
        user_agent,
    };
    let headers = Headers::new();
    headers.set(ACTOR_HEADER, &actor.encode().map_err(failed)?)?;
    organizations(env)?
        .id_from_name(&org.to_string())?
        .get_stub()?
        .fetch_with_request(object_request(
            url,
            method,
            headers,
            (!body.is_empty()).then_some(body),
        )?)
        .await
}

/// `POST /v1/orgs`: founds an organization at the object its genesis
/// names, then lists it in the directory.
///
/// The object stores the genesis first, so the directory never lists an
/// organization no object holds. When the directory write fails, the
/// client's repeated request reaches the object again, which answers the
/// organization it already holds, and the write is repeated.
async fn create_org(mut request: Request, env: &Env) -> Result<Response> {
    let ip = client_ip(&request);
    let body = match read_body(&mut request).await? {
        Ok(body) => body,
        Err(error) => return respond(Reply::error(error)),
    };
    let (account, check) = match check_of(&request, &body)? {
        Ok(found) => found,
        Err(error) => return refuse(env, ip, error).await,
    };
    let mut answer = call(&account_stub(env, account)?, AUTHENTICATE_PATH, &check).await?;
    if answer.status_code() != 200 {
        return refused_by_account(env, ip, answer).await;
    }
    let authenticated: Authenticated = answer.json().await?;
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    match may_found(&directory, account, admission(env)).await {
        Ok(OrgCreation::Allowed) => {}
        Ok(OrgCreation::Forbidden) => {
            let error = ApiError::forbidden("you may not create organizations");
            Analytics::from_env(env).record(None, Metric::Refusal { code: error.code });
            return respond(Reply::error(error));
        }
        Err(error) => return respond(Reply::error(error)),
    }
    let org = match founded_org(&body) {
        Ok(org) => org,
        Err(error) => return respond(Reply::error(error)),
    };
    let claim = match claim_founding(&directory, account, org, admission(env)).await {
        Ok(claim) => claim,
        Err(error) => {
            if error.code == ErrorCode::Forbidden {
                Analytics::from_env(env).record(None, Metric::Refusal { code: error.code });
            }
            return respond(Reply::error(error));
        }
    };
    let mut answer = to_organization(
        env,
        org,
        &request,
        authenticated,
        ip,
        &format!("{INTERNAL_ORIGIN}{FOUND_PATH}"),
        Method::Post,
        &body,
    )
    .await?;
    if !matches!(answer.status_code(), 200 | 201) {
        if let Err(error) = crate::billing::release_claim(&directory, &claim).await {
            console_error!(
                "cannot release the subscription claimed for organization {org}: {}",
                error.message
            );
        }
        return Ok(answer);
    }
    let summary: OrgSummary = answer.json().await?;
    if let Err(error) = directory.put_org(summary.id, &summary.name, now()).await {
        console_error!("cannot list organization {}: {error:#}", summary.id);
        return respond(Reply::error(ApiError::internal()));
    }
    if let Err(error) =
        crate::billing::settle_founded(&directory, &billing::Objects(env), &claim, summary.id).await
    {
        console_error!(
            "cannot write the plan record of organization {}: {}",
            summary.id,
            error.message
        );
    }
    respond(Reply::json(201, &summary))
}

/// The cron trigger: sends the watchdog's check to the next page of
/// organizations and remembers where the next run continues.
#[event(scheduled)]
async fn scheduled(_event: ScheduledEvent, env: Env, _context: ScheduleContext) {
    if let Err(error) = watchdog(&env).await {
        console_error!("watchdog: {error:#}");
    }
    if let Err(error) = billing::reconcile(&env).await {
        console_error!("billing reconciliation: {error:#}");
    }
}

async fn watchdog(env: &Env) -> Result<()> {
    let directory = DirectoryDatabase::new(D1(env.d1(routing::DIRECTORY)?));
    let cursor = directory.watchdog_cursor().await.map_err(failed)?;
    let page = directory
        .orgs_after(cursor, WATCHDOG_BATCH)
        .await
        .map_err(failed)?;
    let namespace = organizations(env)?;
    let url = format!("{INTERNAL_ORIGIN}{}", routing::WATCHDOG_PATH);
    for org in &page {
        let checked = match namespace
            .id_from_name(&org.to_string())
            .and_then(|id| id.get_stub())
        {
            Ok(stub) => stub.fetch_with_str(&url).await.map(|_| ()),
            Err(error) => Err(error),
        };
        if let Err(error) = checked {
            console_error!("watchdog: organization {org}: {error}");
        }
    }
    directory
        .set_watchdog_cursor(next_cursor(&page, WATCHDOG_BATCH))
        .await
        .map_err(failed)
}

/// One organization's object.
#[durable_object]
pub struct Organization {
    state: State,
    env: Env,
    storage: OrganizationDatabase<ObjectSql>,
    logs: LogCache,
    operator: OperatorTable,
    anchors: Anchors,
    catalog: Catalog,
    /// Whether a delivery of account calls is running.
    delivering: Cell<bool>,
}

/// The account objects, reached through their namespace.
struct AccountStubs<'a>(&'a Env);

impl AccountTransport for AccountStubs<'_> {
    async fn deliver(&self, account: Id, path: &str, body: &[u8]) -> anyhow::Result<bool> {
        let answer = async {
            let headers = Headers::new();
            headers.set("content-type", "application/json")?;
            account_stub(self.0, account)?
                .fetch_with_request(object_request(
                    &format!("{INTERNAL_ORIGIN}{path}"),
                    Method::Post,
                    headers,
                    Some(body),
                )?)
                .await
        }
        .await
        .map_err(|error| anyhow::anyhow!("cannot reach account {account} for {path}: {error}"))?;
        if answer.status_code() >= 300 {
            console_error!(
                "account {account} answered {path} with {}",
                answer.status_code()
            );
        }
        Ok(answer.status_code() < 300)
    }
}

impl Organization {
    /// Delivers the stored account calls that are due, unless a delivery
    /// of this object is running already: that one goes on until no call
    /// it can deliver is left. Failures are logged; the calls wait for the
    /// alarm.
    async fn deliver_effects(&self, now: Millis) {
        if self.delivering.replace(true) {
            return;
        }
        let delivered = self
            .storage
            .deliver_effects(&AccountStubs(&self.env), now)
            .await;
        self.delivering.set(false);
        match delivered {
            Ok(delivered) => {
                if delivered.failed > 0 {
                    console_error!(
                        "{} account calls failed and wait for a retry",
                        delivered.failed
                    );
                }
                let analytics = Analytics::from_env(&self.env);
                for metric in delivered.stuck {
                    analytics.record(None, metric);
                }
            }
            Err(error) => console_error!("cannot deliver account calls: {error:#}"),
        }
    }

    /// When the alarm should deliver the object's next stored account
    /// call, or `None` when none waits or the database cannot tell. A call
    /// due already is left a second, for the delivery that holds it back
    /// while it runs.
    fn effects_due(&self, now: Millis) -> Option<Millis> {
        self.storage
            .effects_due()
            .unwrap_or_else(|error| {
                console_error!("cannot read the account calls: {error:#}");
                None
            })
            .map(|due| due.max(now.saturating_add(1_000)))
    }
}

impl DurableObject for Organization {
    fn new(state: State, env: Env) -> Self {
        let storage = OrganizationDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the organization's storage: {error:#}"));
        let catalog = catalog(&env);
        Self {
            state,
            env,
            storage,
            logs: LogCache::default(),
            operator: OperatorTable::new(),
            anchors: Anchors::bundled(),
            catalog,
            delivering: Cell::new(false),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let now = now();
        let keys = server_keys(&self.env);
        let wanted = earliest(
            self.storage
                .wanted_alarm_with(
                    &settings(&self.env),
                    keys.is_some(),
                    snapshots::configured(&self.env).then(|| snapshots::time_of_day(&self.env)),
                    now,
                )
                .map_err(failed)?,
            self.effects_due(now),
        );
        let rearmed = keep_armed(&self.state.storage(), wanted, now).await?;
        if request.path() == routing::WATCHDOG_PATH {
            return watched(rearmed);
        }
        let path = request.path();
        if let Some(answer) = snapshots::object_call(self, &path, &mut request).await {
            return answer;
        }
        if request.path() == crate::billing::PLAN_PATH {
            let Ok(push) = request.json::<crate::billing::PlanPush>().await else {
                return respond(Reply::error(ApiError::bad_request("malformed plan record")));
            };
            return respond(Reply::from_result(
                self.storage
                    .put_plan_record(push.org, &push.record)
                    .map(|current| serde_json::json!({ "current": current }))
                    .map_err(ApiError::from),
            ));
        }
        if request.path() == SIGN_IN_NETWORK_PATH {
            let Ok(query) = request.json::<NetworkQuery>().await else {
                return respond(Reply::error(ApiError::bad_request("malformed query")));
            };
            return respond(Reply::from_result(
                self.storage
                    .sign_in_network(&self.logs, &self.operator, &self.anchors, &query, now)
                    .await,
            ));
        }
        // Refusals are sealed into the organization's chain, which needs
        // the keys; and only the front sends requests with an actor.
        let Some(keys) = keys else {
            return unavailable();
        };
        let Some(actor) = request
            .headers()
            .get(ACTOR_HEADER)?
            .and_then(|value| Forwarded::decode(&value).ok())
        else {
            return unavailable();
        };
        let url = request.url()?;
        let method = request.method().to_string();
        let body = request.bytes().await?;
        let reply = self
            .storage
            .serve(
                ObjectContext {
                    logs: &self.logs,
                    keys: &keys,
                    operator: &self.operator,
                    anchors: &self.anchors,
                    catalog: &self.catalog,
                    now,
                },
                ForwardedRequest {
                    method: &method,
                    path: url.path(),
                    query: url.query(),
                    body: &body,
                    actor: &actor,
                },
            )
            .await;
        self.deliver_effects(now).await;
        arm_by(&self.state.storage(), self.effects_due(now), now).await?;
        respond(reply)
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let keys = server_keys(&self.env);
        if keys.is_none() {
            console_error!(
                "organization alarm: no {MASTER_KEY}, no checkpoints or webhooks written"
            );
        }
        let bucket = snapshots::R2::from_env(&self.env);
        let key = snapshots::snapshot_key(&self.env);
        let written = match (&bucket, &key) {
            (Some(bucket), Some(key)) => Some(Snapshots {
                bucket,
                key,
                time_of_day: snapshots::time_of_day(&self.env),
            }),
            _ => None,
        };
        let (ran, next) = self
            .storage
            .alarm_with(
                &settings(&self.env),
                keys.as_ref(),
                &webhook::Fetcher,
                written,
                now,
            )
            .await
            .map_err(failed)?;
        report(&self.env, "organization", &ran);
        self.deliver_effects(now).await;
        arm(
            &self.state.storage(),
            earliest(next, self.effects_due(now)),
            now,
        )
        .await?;
        Response::empty()
    }
}

/// One account's object.
#[durable_object]
pub struct Account {
    state: State,
    env: Env,
    storage: AccountDatabase<ObjectSql>,
}

impl DurableObject for Account {
    fn new(state: State, env: Env) -> Self {
        let storage = AccountDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the account's storage: {error:#}"));
        Self {
            state,
            env,
            storage,
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let now = now();
        let wanted = self.storage.wanted_alarm(now).map_err(failed)?;
        keep_armed(&self.state.storage(), wanted, now).await?;
        if request.method() != Method::Post {
            return unavailable();
        }
        let body = request.bytes().await?;
        respond(self.storage.serve(&request.path(), &body, now).await)
    }

    async fn alarm(&self) -> Result<Response> {
        let now = now();
        let (ran, next) = self.storage.alarm(now).await.map_err(failed)?;
        report(&self.env, "account", &ran);
        arm(&self.state.storage(), next, now).await?;
        Response::empty()
    }
}

/// One device grant's object, named by its user code.
///
/// Its alarm deletes the object's storage once the grant expired, so a
/// grant leaves nothing behind whether or not it was used.
#[durable_object]
pub struct Grant {
    state: State,
    storage: GrantDatabase<ObjectSql>,
}

impl DurableObject for Grant {
    fn new(state: State, _env: Env) -> Self {
        let storage = GrantDatabase::open(ObjectSql::new(&state.storage()))
            .unwrap_or_else(|error| panic!("cannot open the grant's storage: {error:#}"));
        Self { state, storage }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        if request.method() != Method::Post {
            return unavailable();
        }
        let body = request.bytes().await?;
        let now = now();
        let reply = self.storage.serve(&request.path(), &body, now).await;
        let expires = self.storage.expires().map_err(failed)?;
        let storage = self.state.storage();
        if expires.is_some() && storage.get_alarm().await?.is_none() {
            arm(&storage, expires, now).await?;
        }
        respond(reply)
    }

    async fn alarm(&self) -> Result<Response> {
        self.state.storage().delete_all().await?;
        Response::empty()
    }
}
