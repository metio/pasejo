// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The hosted sign-in pages and the front's half of their passkey
//! ceremonies.
//!
//! The self-hosted server keeps a browser sign-in as a row of its
//! database. The Worker has no object to keep it in before anybody signed
//! in, so the sign-in travels through the page as a sealed [`Flow`], and
//! a device grant's approval as a sealed [`Approval`]. Both are sealed
//! with the server's passkey key under their own purposes, so neither
//! opens as the other or as a ceremony.
//!
//! A sign-in takes three hops: the front opens the ceremony token and
//! names the account the passkey's user handle points at, the account
//! object verifies the assertion against its passkey
//! ([`PASSKEY_SIGN_IN_PATH`]), and the front continues the flow. For a
//! device grant it asks the grant object for the device's label and key
//! ([`GRANT_PENDING_PATH`]) and answers the decision step, whose form
//! posts the approval back to `/auth/verify/approve`. There the grant
//! object takes the decision ([`super::GRANT_DECIDE_PATH`]) and the
//! account object records it in the account's chain
//! ([`DEVICE_DECISION_PATH`]).
//!
//! An app's or the console's sign-in continues at the account object
//! itself: having verified the passkey, it issues the app code or the
//! console cookie, each named `<account hex>.<secret>` like a hosted
//! session token, so `POST /v1/auth/app` and `POST /v1/auth/web` find the
//! account that holds it ([`APP_EXCHANGE_PATH`], [`WEB_EXCHANGE_PATH`]).

use pasejo_protocol::api::{TokenRequest, purpose};
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::{PublicKey, TokenClaim};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::logins;
use pasejo_server_core::auth::{check_claim, token_account};
use pasejo_server_core::error::{ApiError, ApiResult};
use pasejo_server_core::flows::{FLOW_LIFETIME, key_fingerprint, normalize_user_code};
use pasejo_server_core::pages::{Mode, module_page, passkey_attributes};
use pasejo_server_core::passkeys::page::{Finished, Options, Step};
use pasejo_server_core::passkeys::{
    self as rules, Assertion, CEREMONY_LIFETIME, Ceremony, CeremonyKind, Purpose, RelyingParty,
};
use pasejo_server_core::storage::AppReturn;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Verifies a passkey sign-in at the account object the passkey names.
pub const PASSKEY_SIGN_IN_PATH: &str = "/_pasejo/passkey/sign-in";
/// Records a device grant's decision in the account's chain.
pub const DEVICE_DECISION_PATH: &str = "/_pasejo/device-decision";
/// Spends an app login at the account object its code names.
pub const APP_EXCHANGE_PATH: &str = "/_pasejo/app-exchange";
/// Spends a console login at the account object its cookie names.
pub const WEB_EXCHANGE_PATH: &str = "/_pasejo/web-exchange";
/// Answers the label and key of a pending device grant at its grant
/// object.
pub const GRANT_PENDING_PATH: &str = "/_pasejo/grant/pending";

/// What the front needs to run the sign-in pages: the key that seals
/// their tokens and the relying party passkeys are scoped to.
#[derive(Debug, Clone, Copy)]
pub struct Hosted<'a> {
    pub key: &'a [u8; 32],
    pub party: &'a RelyingParty,
}

/// What a browser sign-in continues with once its person is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Continuation {
    /// The decision on the device grant under `user_code`.
    Device { user_code: String },
    /// A redirect back to the app with a code it exchanges.
    App(AppReturn),
    /// The console, with a cookie it exchanges.
    Web,
}

/// A browser sign-in in progress, sealed into the passkey page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Flow {
    pub then: Continuation,
    pub expires: Millis,
}

/// A device grant's decision page, sealed into its form: `user` may
/// decide the grant under `user_code` until `expires`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Approval {
    pub user: Id,
    pub user_code: String,
    pub expires: Millis,
}

/// A sign-in for the account object to verify.
///
/// It carries the encoded ceremony state, the client's
/// `PublicKeyCredential.toJSON()` and the relying party the front serves,
/// which the object trusts as it trusts every call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeySignIn {
    pub state: String,
    pub credential: Value,
    pub rp_id: String,
    pub origins: Vec<String>,
    pub then: Continuation,
}

/// The account a passkey signed in, how the decision page names it, and
/// the login the account issued for an app or the console.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedIn {
    pub user: Id,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<Issued>,
}

/// A login an account issued: where the browser continues and, for the
/// console, the value of its sign-in cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issued {
    pub location: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<String>,
}

/// An app login to exchange at the account object its code names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppExchange {
    pub code: String,
    pub verifier: Option<String>,
}

/// A console login to exchange at the account object its cookie names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebExchange {
    pub cookie: String,
}

/// A device grant as the person deciding it sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub label: String,
    pub signing_key: PublicKey,
}

/// The user code a grant object is asked about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingQuery {
    pub user_code: String,
}

/// A decision `user` took, for the account's chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceDecision {
    pub user: Id,
    pub approved: bool,
}

/// What `GET /auth/verify` shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyRequest {
    /// The form asking for the code a device shows.
    Form,
    /// The sign-in for the grant under this normalized user code.
    Code(String),
}

/// Reads `GET /auth/verify`'s query string.
#[must_use]
pub fn verify_request(query: Option<&str>) -> VerifyRequest {
    query
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .find(|(name, _)| name == "user_code")
        .map_or(VerifyRequest::Form, |(_, code)| {
            VerifyRequest::Code(normalize_user_code(&code))
        })
}

/// The passkey page that signs in to decide the grant under `user_code`.
/// Hosted sign-up does not run on this page, so it offers none.
#[must_use]
pub fn device_page(hosted: Hosted<'_>, user_code: &str, now: Millis) -> String {
    flow_page(
        hosted,
        Continuation::Device {
            user_code: user_code.to_owned(),
        },
        now,
    )
}

/// The passkey page of a browser sign-in that continues with `then`.
#[must_use]
pub fn flow_page(hosted: Hosted<'_>, then: Continuation, now: Millis) -> String {
    let flow = rules::seal(
        hosted.key,
        Purpose::Flow,
        &Flow {
            then,
            expires: now + FLOW_LIFETIME,
        },
    );
    module_page(&passkey_attributes(Mode::SignIn, false, Some(&flow)))
}

/// `GET /auth/app/start`: the passkey page of an app's sign-in through the
/// system browser, with PKCE (RFC 7636) and a redirect URI among
/// `redirect_uris`.
///
/// # Errors
///
/// Fails with `bad_request` for a query `app_return` refuses.
pub fn app_page(
    hosted: Hosted<'_>,
    query: Option<&str>,
    redirect_uris: &[String],
    now: Millis,
) -> ApiResult<String> {
    let pairs: Vec<(String, String)> = query
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()).into_owned())
        .collect();
    let get = |name: &str| {
        pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let app = logins::app_return(
        get("challenge"),
        get("redirect_uri"),
        get("state"),
        redirect_uris,
    )?;
    Ok(flow_page(hosted, Continuation::App(app), now))
}

/// A login exchange the front passes to the account object that issued
/// the login: the checked claim, the account and the call.
#[derive(Debug, Clone)]
pub struct Exchange<T> {
    pub claim: TokenClaim,
    pub account: Id,
    pub call: T,
}

/// `POST /v1/auth/app`, before the account object spends the code: the
/// claim signed by the device key over the code, and the account the code
/// names.
///
/// # Errors
///
/// Fails with `bad_request` for a body that does not parse, and as
/// `check_claim` and [`login_account`] do.
pub fn app_exchange(body: &[u8], now: Millis) -> ApiResult<Exchange<AppExchange>> {
    let request: TokenRequest = parse(body)?;
    let claim = check_claim(&request.claim, purpose::APP, now)?;
    let account = login_account(&claim.value, "app sign-in")?;
    let call = AppExchange {
        code: claim.value.clone(),
        verifier: request.verifier,
    };
    Ok(Exchange {
        claim,
        account,
        call,
    })
}

/// `POST /v1/auth/web`, before the account object spends the cookie: the
/// claim signed by the browser's device key, and the account the cookie in
/// the `Cookie` header names.
///
/// # Errors
///
/// Fails with `unauthorized` without a console cookie, and as
/// [`app_exchange`] does otherwise.
pub fn web_exchange(
    body: &[u8],
    cookies: Option<&str>,
    now: Millis,
) -> ApiResult<Exchange<WebExchange>> {
    let request: TokenRequest = parse(body)?;
    let claim = check_claim(&request.claim, purpose::WEB, now)?;
    let cookie = cookies
        .and_then(web_cookie_value)
        .ok_or_else(|| ApiError::unauthorized("no console sign-in"))?;
    let account = login_account(&cookie, "console sign-in")?;
    Ok(Exchange {
        claim,
        account,
        call: WebExchange { cookie },
    })
}

/// The console sign-in cookie in a `Cookie` header.
#[must_use]
pub fn web_cookie_value(header: &str) -> Option<String> {
    header
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == logins::WEB_COOKIE)
        .map(|(_, value)| value.to_owned())
}

/// The account an app code or console cookie names, which issued it.
///
/// # Errors
///
/// Fails with `unauthorized` for a value that names no account.
pub fn login_account(value: &str, what: &str) -> ApiResult<Id> {
    token_account(value).ok_or_else(|| ApiError::unauthorized(format!("unknown {what}")))
}

fn open_flow(hosted: Hosted<'_>, token: &str, now: Millis) -> ApiResult<Flow> {
    let flow: Flow = rules::open(hosted.key, Purpose::Flow, token)?;
    if flow.expires <= now {
        return Err(ApiError::bad_request("the sign-in took too long"));
    }
    Ok(flow)
}

#[derive(Debug, Deserialize)]
struct OptionsRequest {
    #[serde(default)]
    flow: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CeremonyRequest {
    token: String,
    credential: Value,
}

fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> ApiResult<T> {
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("malformed request"))
}

/// `POST /auth/passkey/sign-in/options`: request options and the sealed
/// ceremony, for a sign-in that continues a live flow.
///
/// # Errors
///
/// Fails with `bad_request` without a live flow.
pub fn sign_in_options(hosted: Hosted<'_>, body: &[u8], now: Millis) -> ApiResult<Options> {
    let request: OptionsRequest = parse(body)?;
    let flow = request
        .flow
        .ok_or_else(|| ApiError::bad_request("sign in from the device or app"))?;
    open_flow(hosted, &flow, now)?;
    let started = rules::start_assertion(hosted.party, now)?;
    let token = rules::seal(
        hosted.key,
        Purpose::Ceremony,
        &Ceremony {
            kind: CeremonyKind::SignIn,
            expires: now + CEREMONY_LIFETIME,
            user: None,
            name: None,
            flow: Some(flow),
            invitation: None,
            state: b64(&started.state),
        },
    );
    Ok(Options {
        options: started.options,
        token,
    })
}

/// A sign-in the front hands to the account object: the account the
/// passkey names and the call, which carries what the flow continues with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInCall {
    pub account: Id,
    pub call: PasskeySignIn,
}

/// `POST /auth/passkey/sign-in`, before the account object verifies it:
/// opens the ceremony and reads the account the assertion names.
///
/// # Errors
///
/// Fails with `unauthorized` for a ceremony of another kind or an expired
/// one, and `bad_request` for an answer that does not parse.
pub fn sign_in_call(hosted: Hosted<'_>, body: &[u8], now: Millis) -> ApiResult<SignInCall> {
    let request: CeremonyRequest = parse(body)?;
    let ceremony: Ceremony = rules::open(hosted.key, Purpose::Ceremony, &request.token)?;
    let state = ceremony.state(CeremonyKind::SignIn, now)?;
    let flow = ceremony
        .flow
        .ok_or_else(|| ApiError::bad_request("sign in from the device or app"))?;
    let then = open_flow(hosted, &flow, now)?.then;
    let credential = serde_json::to_vec(&request.credential)
        .map_err(|_| ApiError::bad_request("bad credential"))?;
    let assertion = Assertion::parse(&credential)?;
    Ok(SignInCall {
        account: assertion.user(),
        call: PasskeySignIn {
            state: b64(&state),
            credential: request.credential,
            rp_id: hosted.party.id().to_owned(),
            origins: hosted.party.origins().to_vec(),
            then,
        },
    })
}

/// The step after `signed_in` decided to look at the grant `pending`
/// under `user_code`: the decision page, with its sealed approval.
#[must_use]
pub fn decision(
    hosted: Hosted<'_>,
    signed_in: SignedIn,
    user_code: String,
    pending: Pending,
    now: Millis,
) -> Finished {
    let approval = rules::seal(
        hosted.key,
        Purpose::Approval,
        &Approval {
            user: signed_in.user,
            user_code,
            expires: now + FLOW_LIFETIME,
        },
    );
    Finished {
        recovery_codes: None,
        next: Step::Approve {
            name: signed_in.name,
            label: pending.label,
            fingerprint: key_fingerprint(&pending.signing_key),
            approval,
        },
    }
}

struct ApprovalForm {
    approval: String,
    decision: String,
}

/// A decision the front passes to the grant object and the account object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decided {
    pub user: Id,
    pub user_code: String,
    pub approved: bool,
}

/// `POST /auth/verify/approve`: the decision the form carries. The grant
/// object takes a decision only for a pending grant, so a form posted
/// twice decides once.
///
/// # Errors
///
/// Fails with `bad_request` for a form that does not parse, an approval
/// that does not open and one that expired.
pub fn decided(hosted: Hosted<'_>, form: &[u8], now: Millis) -> ApiResult<Decided> {
    let form: ApprovalForm = approval_form(form)?;
    let approval: Approval = rules::open(hosted.key, Purpose::Approval, &form.approval)
        .map_err(|_| ApiError::bad_request("unknown approval"))?;
    if approval.expires <= now {
        return Err(ApiError::bad_request("the approval took too long"));
    }
    Ok(Decided {
        user: approval.user,
        user_code: approval.user_code,
        approved: form.decision == "approve",
    })
}

fn approval_form(body: &[u8]) -> ApiResult<ApprovalForm> {
    let mut approval = None;
    let mut decision = None;
    for (name, value) in url::form_urlencoded::parse(body) {
        match name.as_ref() {
            "approval" => approval = Some(value.into_owned()),
            "decision" => decision = Some(value.into_owned()),
            _ => {}
        }
    }
    match (approval, decision) {
        (Some(approval), Some(decision)) => Ok(ApprovalForm { approval, decision }),
        _ => Err(ApiError::bad_request("malformed approval")),
    }
}

#[cfg(test)]
mod tests;
