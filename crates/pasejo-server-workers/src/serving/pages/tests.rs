// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::unwrap_used)]

use pasejo_protocol::api::{ErrorCode, TokenRequest, TokenResponse, purpose};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::envelope::{Context, Envelope, TokenClaim};
use pasejo_server_core::api::Reply;
use pasejo_server_core::api::logins;
use pasejo_server_core::auth::token_account;
use pasejo_server_core::flows::{FLOW_LIFETIME, key_fingerprint};
use pasejo_server_core::pages::CONSOLE_CSP;
use pasejo_server_core::passkeys::{
    self as rules, Accepted, AccountEventDraft, AccountRefusal, Authority, NewCredential, Purpose,
    RelyingParty, action, verify_chain,
};
use pasejo_server_core::storage::passkeys::{NewAccount, NewPasskey, PasskeyStorage};
use pasejo_server_core::storage::{AccountStorage, NewUser};
use pasejo_server_core::testing::{Algorithm, Authenticator};
use pasejo_server_core::users::PASSKEY;
use serde_json::{Value, json};

use super::*;
use crate::AccountDatabase;
use crate::grant::{GrantDatabase, device_code};
use crate::memory::{Memory, ready};
use crate::serving::{
    Decide, GRANT_DECIDE_PATH, GRANT_OPEN_PATH, GRANT_REDEEM_PATH, OpenGrant, PersonSession,
    Redeem, Redeemed, SESSION_PATH,
};

const NOW: Millis = 1_800_000_000_000;
const ORIGIN: &str = "https://app.pasejo.test";
const KEY: [u8; 32] = [5; 32];
const USER_CODE: &str = "BCDF-GHJK";

fn party() -> RelyingParty {
    RelyingParty::new("app.pasejo.test", vec![ORIGIN.to_owned()]).unwrap()
}

/// A person with an account object holding one passkey, the
/// authenticator holding it, and a device waiting for a grant.
struct Setup {
    party: RelyingParty,
    user: Id,
    authenticator: Authenticator,
    account: AccountDatabase<Memory>,
    grant: GrantDatabase<Memory>,
    device: CompositeKey,
    device_code: String,
}

/// The credential `authenticator` registers for `user`.
fn register(party: &RelyingParty, user: Id, authenticator: &mut Authenticator) -> NewCredential {
    let started = rules::start_registration(party, user, "Ada", &[], Accepted::Any, NOW).unwrap();
    let response = authenticator.create(&started.options);
    rules::finish_registration(
        party,
        &started.state,
        &serde_json::to_vec(&response).unwrap(),
        Accepted::Any,
        NOW,
    )
    .unwrap()
    .0
}

const fn stored(credential: &NewCredential, user: Id) -> NewPasskey<'_> {
    NewPasskey {
        id: credential.id.as_slice(),
        user,
        static_state: credential.static_state.as_slice(),
        dynamic_state: credential.dynamic_state.as_slice(),
        transports: credential.transports,
        label: "phone",
        created: NOW,
    }
}

const fn event(action: &'static str) -> AccountEventDraft {
    AccountEventDraft {
        time: NOW,
        action,
        credential: None,
    }
}

impl Setup {
    fn new() -> Self {
        let party = party();
        let user = Id::random();
        let mut authenticator = Authenticator::new(ORIGIN, Algorithm::Es256);
        let credential = register(&party, user, &mut authenticator);
        let account = AccountDatabase::open(Memory::new()).unwrap();
        let subject = user.to_string();
        ready(account.create_account(NewAccount {
            user: NewUser {
                id: user,
                issuer: PASSKEY,
                subject: &subject,
                email: "",
                name: "Ada",
                machine: false,
                created: NOW,
            },
            passkey: stored(&credential, user),
            recovery_codes: &[],
            event: &event(action::CREATE),
        }))
        .unwrap();
        let grant = GrantDatabase::open(Memory::new()).unwrap();
        let device = CompositeKey::generate();
        let device_code = device_code(USER_CODE);
        let opened = grant_call(
            &grant,
            GRANT_OPEN_PATH,
            &OpenGrant {
                user_code: USER_CODE.to_owned(),
                device_code: device_code.clone(),
                signing_key: device.public_key(),
                label: "laptop".into(),
            },
            NOW,
        );
        assert_eq!(opened.status, 204);
        Self {
            party,
            user,
            authenticator,
            account,
            grant,
            device,
            device_code,
        }
    }

    const fn hosted(&self) -> Hosted<'_> {
        Hosted {
            key: &KEY,
            party: &self.party,
        }
    }

    /// The flow the passkey page of `/auth/verify?user_code=…` carries.
    fn flow(&self) -> String {
        let VerifyRequest::Code(code) = verify_request(Some("user_code=bcdf+ghjk")) else {
            panic!("no code");
        };
        assert_eq!(code, USER_CODE);
        assert_eq!(self.pending().status, 200);
        let page = device_page(self.hosted(), &code, NOW);
        assert!(page.contains("data-mode=\"sign-in\" data-sign-up=\"false\""));
        page.split("data-flow=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned()
    }

    fn pending(&self) -> Reply {
        grant_call(
            &self.grant,
            GRANT_PENDING_PATH,
            &PendingQuery {
                user_code: USER_CODE.to_owned(),
            },
            NOW,
        )
    }

    /// The assertion the authenticator answers to the options of `flow`,
    /// and the ceremony token they came with.
    fn answer(&mut self, flow: &str, now: Millis) -> Vec<u8> {
        let options = sign_in_options(
            self.hosted(),
            &serde_json::to_vec(&json!({ "flow": flow })).unwrap(),
            now,
        )
        .unwrap();
        let credential = self.authenticator.get(&options.options);
        serde_json::to_vec(&json!({ "token": options.token, "credential": credential })).unwrap()
    }

    fn verify_at_account(&self, call: &PasskeySignIn, now: Millis) -> Reply {
        ready(self.account.serve(
            PASSKEY_SIGN_IN_PATH,
            &serde_json::to_vec(call).unwrap(),
            now,
        ))
    }

    /// Signs in on the passkey page `page` and answers what the account
    /// object issued.
    fn sign_in_on(&mut self, page: &str, now: Millis) -> SignedIn {
        let flow = page
            .split("data-flow=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap()
            .to_owned();
        let body = self.answer(&flow, now);
        let SignInCall { account, call } = sign_in_call(self.hosted(), &body, now).unwrap();
        assert_eq!(account, self.user);
        let reply = self.verify_at_account(&call, now);
        assert_eq!(reply.status, 200);
        serde_json::from_slice(&reply.body).unwrap()
    }

    /// A token request with a claim the device signs over `value`.
    fn token_request(&self, purpose: &str, value: &str, verifier: Option<&str>) -> Vec<u8> {
        let claim = Envelope::seal(
            Context::Token,
            &TokenClaim {
                purpose: purpose.to_owned(),
                value: value.to_owned(),
                signing_key: self.device.public_key(),
                time: NOW,
                org: None,
            },
            Id::random(),
            &self.device,
        )
        .unwrap();
        serde_json::to_vec(&TokenRequest {
            claim,
            jwt: None,
            verifier: verifier.map(ToOwned::to_owned),
        })
        .unwrap()
    }

    /// Starts a session at the account for a redeemed login, as the front
    /// does after the exchange.
    fn session(&self, redeemed: &Reply, claim: &TokenClaim) -> TokenResponse {
        assert_eq!(redeemed.status, 200, "{:?}", redeemed.code);
        let Redeemed { user } = serde_json::from_slice(&redeemed.body).unwrap();
        assert_eq!(user, self.user);
        let reply = ready(
            self.account.serve(
                SESSION_PATH,
                &serde_json::to_vec(&PersonSession {
                    user,
                    signing_key: claim.signing_key.clone(),
                    source: None,
                })
                .unwrap(),
                NOW,
            ),
        );
        assert_eq!(reply.status, 200);
        serde_json::from_slice(&reply.body).unwrap()
    }

    fn account_call(&self, path: &str, body: &impl Serialize, now: Millis) -> Reply {
        ready(
            self.account
                .serve(path, &serde_json::to_vec(body).unwrap(), now),
        )
    }

    /// Signs in through the page and answers the decision step.
    fn decision_step(&mut self) -> Value {
        let flow = self.flow();
        let body = self.answer(&flow, NOW);
        let SignInCall { account, call } = sign_in_call(self.hosted(), &body, NOW).unwrap();
        assert_eq!(account, self.user);
        let Continuation::Device { user_code } = call.then.clone() else {
            panic!("not a device flow");
        };
        let reply = self.verify_at_account(&call, NOW);
        assert_eq!(reply.status, 200);
        let signed_in: SignedIn = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(signed_in.name, "Ada");
        assert_eq!(signed_in.login, None);
        let pending: Pending = serde_json::from_slice(&self.pending().body).unwrap();
        serde_json::to_value(decision(self.hosted(), signed_in, user_code, pending, NOW)).unwrap()
    }

    /// Posts the decision page's form and passes the decision on as the
    /// front does; answers the grant object's reply.
    fn decide(&self, approval: &str, choice: &str, now: Millis) -> Reply {
        let form = format!("approval={approval}&decision={choice}");
        let decided = decided(self.hosted(), form.as_bytes(), now).unwrap();
        let reply = grant_call(
            &self.grant,
            GRANT_DECIDE_PATH,
            &Decide {
                user_code: decided.user_code.clone(),
                user: decided.user,
                approved: decided.approved,
            },
            now,
        );
        if reply.status == 204 {
            let recorded = ready(
                self.account.serve(
                    DEVICE_DECISION_PATH,
                    &serde_json::to_vec(&DeviceDecision {
                        user: decided.user,
                        approved: decided.approved,
                    })
                    .unwrap(),
                    now,
                ),
            );
            assert_eq!(recorded.status, 204);
        }
        reply
    }

    fn redeem(&self, now: Millis) -> Reply {
        grant_call(
            &self.grant,
            GRANT_REDEEM_PATH,
            &Redeem {
                device_code: self.device_code.clone(),
                signing_key: self.device.public_key(),
            },
            now,
        )
    }

    fn actions(&self) -> Vec<String> {
        let events = ready(self.account.account_events(self.user)).unwrap();
        assert!(verify_chain(self.user, &events));
        events.into_iter().map(|event| event.action).collect()
    }
}

fn grant_call(
    grant: &GrantDatabase<Memory>,
    path: &str,
    body: &impl Serialize,
    now: Millis,
) -> Reply {
    ready(grant.serve(path, &serde_json::to_vec(body).unwrap(), now))
}

fn approval_of(step: &Value) -> String {
    step["next"]["approve"]["approval"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn a_device_signs_in_after_its_person_approves_it_with_a_passkey() {
    let mut setup = Setup::new();
    let step = setup.decision_step();
    assert_eq!(step["next"]["approve"]["name"], "Ada");
    assert_eq!(step["next"]["approve"]["label"], "laptop");
    assert_eq!(
        step["next"]["approve"]["fingerprint"],
        key_fingerprint(&setup.device.public_key())
    );
    assert_eq!(
        setup.redeem(NOW).code,
        Some(ErrorCode::AuthorizationPending)
    );

    let approval = approval_of(&step);
    assert_eq!(setup.decide(&approval, "approve", NOW + 1).status, 204);
    let redeemed = setup.redeem(NOW + 10_000);
    assert_eq!(redeemed.status, 200);
    let Redeemed { user } = serde_json::from_slice(&redeemed.body).unwrap();
    assert_eq!(user, setup.user);
    let reply = ready(
        setup.account.serve(
            SESSION_PATH,
            &serde_json::to_vec(&PersonSession {
                user,
                signing_key: setup.device.public_key(),
                source: None,
            })
            .unwrap(),
            NOW + 10_000,
        ),
    );
    assert_eq!(reply.status, 200);
    let session: TokenResponse = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(token_account(&session.token), Some(setup.user));
    assert_eq!(
        setup.actions(),
        [
            action::CREATE,
            action::SIGN_IN,
            action::DEVICE_APPROVE,
            action::SESSION
        ]
    );
}

#[test]
fn an_approval_decides_once() {
    let mut setup = Setup::new();
    let approval = approval_of(&setup.decision_step());
    assert_eq!(setup.decide(&approval, "approve", NOW + 1).status, 204);
    assert_eq!(setup.decide(&approval, "deny", NOW + 2).status, 404);
    assert_eq!(
        setup.actions(),
        [action::CREATE, action::SIGN_IN, action::DEVICE_APPROVE]
    );
}

#[test]
fn a_denied_device_gets_no_session_and_the_denial_is_in_the_chain() {
    let mut setup = Setup::new();
    let approval = approval_of(&setup.decision_step());
    assert_eq!(setup.decide(&approval, "deny", NOW + 1).status, 204);
    assert_eq!(
        setup.redeem(NOW + 10_000).code,
        Some(ErrorCode::AccessDenied)
    );
    assert_eq!(
        setup.actions(),
        [action::CREATE, action::SIGN_IN, action::DEVICE_DENY]
    );
}

#[test]
fn an_assertion_verifies_once() {
    let mut setup = Setup::new();
    let flow = setup.flow();
    let body = setup.answer(&flow, NOW);
    let call = sign_in_call(setup.hosted(), &body, NOW).unwrap().call;
    assert_eq!(setup.verify_at_account(&call, NOW).status, 200);
    let replayed = setup.verify_at_account(&call, NOW + 1);
    assert_eq!(replayed.status, 401);
    assert_eq!(setup.actions(), [action::CREATE, action::SIGN_IN]);
}

#[test]
fn an_account_that_refuses_classic_passkeys_turns_them_away_and_keeps_a_post_quantum_one() {
    let mut setup = Setup::new();
    let user = setup.user;
    let phone = ready(setup.account.passkeys_of(user)).unwrap().remove(0).id;
    let (phone_name, mut laptop) = (b64(&phone), Authenticator::new(ORIGIN, Algorithm::MlDsa65));
    let laptop_key = register(&setup.party, user, &mut laptop);
    let laptop_name = b64(&laptop_key.id);
    let by = |credential| Authority::Passkey {
        credential,
        signed: true,
    };
    let set = |setup: &Setup, refuse, by| {
        let action = if refuse {
            action::REFUSE_CLASSIC
        } else {
            action::ACCEPT_CLASSIC
        };
        ready(
            setup
                .account
                .set_classic_refusal(user, refuse, by, &event(action)),
        )
        .unwrap()
        .map(|event| event.is_some())
    };
    ready(setup.account.add_passkey(
        stored(&laptop_key, user),
        by(&phone_name),
        &event(action::PASSKEY_ADD),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(
        set(&setup, true, by(&phone_name)),
        Err(AccountRefusal::NeedsPostQuantumSignIn)
    );
    assert_eq!(set(&setup, true, by(&laptop_name)), Ok(true));
    assert_eq!(set(&setup, true, by(&laptop_name)), Ok(false));
    let keys = ready(setup.account.account_keys(user)).unwrap();
    assert!(keys.refuses_classic);
    assert_eq!(keys.held.len(), 2);

    let flow = setup.flow();
    let body = setup.answer(&flow, NOW);
    let call = sign_in_call(setup.hosted(), &body, NOW).unwrap().call;
    let reply = setup.verify_at_account(&call, NOW);
    assert_eq!(reply.status, 403);
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(body["code"], "classic_passkey");
    let summaries = ready(setup.account.passkeys_of(user)).unwrap();
    assert!(summaries.iter().all(|passkey| passkey.last_used.is_none()));

    let remove = |id: &[u8], by| {
        ready(
            setup
                .account
                .remove_passkey(user, id, by, &event(action::PASSKEY_REMOVE)),
        )
        .unwrap()
        .map(|_| ())
    };
    assert_eq!(
        remove(&laptop_key.id, by(&laptop_name)),
        Err(AccountRefusal::LastPostQuantum)
    );
    assert_eq!(
        remove(&laptop_key.id, by(&phone_name)),
        Err(AccountRefusal::ClassicGrant)
    );
    assert_eq!(
        remove(&laptop_key.id, by("Z29uZQ")),
        Err(AccountRefusal::StaleGrant)
    );
    let mut fob = Authenticator::new(ORIGIN, Algorithm::EdDsa);
    let fob_key = register(&setup.party, user, &mut fob);
    assert_eq!(
        ready(setup.account.add_passkey(
            stored(&fob_key, user),
            by(&laptop_name),
            &event(action::PASSKEY_ADD),
        ))
        .unwrap(),
        Err(AccountRefusal::ClassicKey)
    );
    assert_eq!(remove(&phone, by(&laptop_name)), Ok(()));
    assert_eq!(set(&setup, false, Authority::Recovery), Ok(true));
    assert_eq!(
        setup.actions(),
        [
            action::CREATE,
            action::PASSKEY_ADD,
            action::REFUSE_CLASSIC,
            action::PASSKEY_REMOVE,
            action::ACCEPT_CLASSIC
        ]
    );
}

#[test]
fn assertions_from_another_origin_are_refused_at_the_account() {
    let mut setup = Setup::new();
    setup.authenticator.origin = "https://evil.test".into();
    let flow = setup.flow();
    let body = setup.answer(&flow, NOW);
    let call = sign_in_call(setup.hosted(), &body, NOW).unwrap().call;
    let reply = setup.verify_at_account(&call, NOW);
    assert_eq!(reply.status, 401);
    assert_eq!(setup.actions(), [action::CREATE]);
}

#[test]
fn a_suspended_account_cannot_sign_in() {
    let mut setup = Setup::new();
    assert!(ready(setup.account.set_user_active(setup.user, false)).unwrap());
    let flow = setup.flow();
    let body = setup.answer(&flow, NOW);
    let call = sign_in_call(setup.hosted(), &body, NOW).unwrap().call;
    assert_eq!(setup.verify_at_account(&call, NOW).status, 403);
}

#[test]
fn sign_ins_need_a_live_flow() {
    let mut setup = Setup::new();
    let missing = sign_in_options(setup.hosted(), b"{}", NOW).unwrap_err();
    assert_eq!(missing.code, ErrorCode::BadRequest);
    let flow = setup.flow();
    let expired = sign_in_options(
        setup.hosted(),
        &serde_json::to_vec(&json!({ "flow": flow })).unwrap(),
        NOW + FLOW_LIFETIME,
    )
    .unwrap_err();
    assert_eq!(expired.code, ErrorCode::BadRequest);
    // A ceremony started just before the flow expires cannot finish after.
    let body = setup.answer(&flow, NOW + FLOW_LIFETIME - 1);
    let late = sign_in_call(setup.hosted(), &body, NOW + FLOW_LIFETIME).unwrap_err();
    assert_eq!(late.code, ErrorCode::BadRequest);
}

#[test]
fn sealed_tokens_open_only_for_their_purpose() {
    let mut setup = Setup::new();
    let approval = approval_of(&setup.decision_step());
    let flow = setup.flow();
    let as_flow = serde_json::to_vec(&json!({ "flow": approval })).unwrap();
    assert!(sign_in_options(setup.hosted(), &as_flow, NOW).is_err());
    let as_approval = format!("approval={flow}&decision=approve");
    assert!(decided(setup.hosted(), as_approval.as_bytes(), NOW).is_err());
    let foreign = rules::seal(
        &[6; 32],
        Purpose::Approval,
        &Approval {
            user: setup.user,
            user_code: USER_CODE.to_owned(),
            expires: NOW + FLOW_LIFETIME,
        },
    );
    let forged = format!("approval={foreign}&decision=approve");
    assert!(decided(setup.hosted(), forged.as_bytes(), NOW).is_err());
    let late = format!("approval={approval}&decision=approve");
    assert!(decided(setup.hosted(), late.as_bytes(), NOW + FLOW_LIFETIME).is_err());
}

#[test]
fn unknown_codes_have_no_pending_grant() {
    let setup = Setup::new();
    let reply = grant_call(
        &setup.grant,
        GRANT_PENDING_PATH,
        &PendingQuery {
            user_code: "XXXX-XXXX".into(),
        },
        NOW,
    );
    assert_eq!(reply.status, 404);
    assert_eq!(verify_request(None), VerifyRequest::Form);
    assert_eq!(verify_request(Some("other=1")), VerifyRequest::Form);
}

#[test]
fn the_assets_carry_the_console_policy() {
    // Windows checkouts end the script's lines with CRLF.
    let script = include_str!("../../../dev/assets.sh");
    let header = format!("Content-Security-Policy: {CONSOLE_CSP}");
    assert!(script.lines().any(|line| line.trim() == header));
}

const REDIRECT: &str = "pasejo://signed-in";

/// The query an app's `/auth/app/start` carries, and the verifier it keeps.
fn app_query(redirect: &str) -> (String, String) {
    let verifier = b64(&random::<32>());
    let challenge = b64(&sha256(verifier.as_bytes()));
    let query = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("challenge", &challenge)
        .append_pair("redirect_uri", redirect)
        .append_pair("state", "s1")
        .finish();
    (query, verifier)
}

#[test]
fn an_app_signs_in_with_its_code_and_verifier() {
    let mut setup = Setup::new();
    let (query, verifier) = app_query(REDIRECT);
    let page = app_page(setup.hosted(), Some(&query), &[REDIRECT.to_owned()], NOW).unwrap();
    let issued = setup.sign_in_on(&page, NOW).login.unwrap();
    assert_eq!(issued.cookie, None);
    let code = issued
        .location
        .strip_prefix(&format!("{REDIRECT}?code="))
        .unwrap()
        .strip_suffix("&state=s1")
        .unwrap()
        .to_owned();
    assert_eq!(token_account(&code), Some(setup.user));

    let body = setup.token_request(purpose::APP, &code, Some(&verifier));
    let exchange = app_exchange(&body, NOW).unwrap();
    assert_eq!(exchange.account, setup.user);
    let redeemed = setup.account_call(APP_EXCHANGE_PATH, &exchange.call, NOW + 1);
    let session = setup.session(&redeemed, &exchange.claim);
    assert_eq!(token_account(&session.token), Some(setup.user));
    let again = setup.account_call(APP_EXCHANGE_PATH, &exchange.call, NOW + 2);
    assert_eq!(again.status, 401);
    assert_eq!(
        setup.actions(),
        [action::CREATE, action::SIGN_IN, action::SESSION]
    );
}

#[test]
fn app_codes_need_the_matching_verifier_and_expire() {
    let mut setup = Setup::new();
    let (query, _) = app_query(REDIRECT);
    let page = app_page(setup.hosted(), Some(&query), &[REDIRECT.to_owned()], NOW).unwrap();
    let location = setup.sign_in_on(&page, NOW).login.unwrap().location;
    let code = location
        .split("code=")
        .nth(1)
        .unwrap()
        .split('&')
        .next()
        .unwrap();
    let malformed = setup.token_request(purpose::APP, code, Some("short"));
    let malformed = app_exchange(&malformed, NOW).unwrap();
    assert_eq!(
        setup
            .account_call(APP_EXCHANGE_PATH, &malformed.call, NOW)
            .code,
        Some(ErrorCode::BadRequest)
    );
    let wrong = setup.token_request(purpose::APP, code, Some(&b64(&random::<32>())));
    let wrong = app_exchange(&wrong, NOW).unwrap();
    assert_eq!(
        setup
            .account_call(APP_EXCHANGE_PATH, &wrong.call, NOW)
            .status,
        401
    );
    // The mismatch spent the code.
    assert_eq!(
        setup
            .account_call(APP_EXCHANGE_PATH, &wrong.call, NOW)
            .status,
        401
    );
    let device = setup.token_request(purpose::DEVICE, code, None);
    assert!(app_exchange(&device, NOW).is_err());
    let foreign = setup.token_request(purpose::APP, "no-account", None);
    assert_eq!(
        app_exchange(&foreign, NOW).unwrap_err().code,
        ErrorCode::Unauthorized
    );
}

#[test]
fn app_sign_ins_accept_only_listed_redirects() {
    let setup = Setup::new();
    let (query, _) = app_query("https://evil.test/callback");
    let refused = app_page(setup.hosted(), Some(&query), &[REDIRECT.to_owned()], NOW);
    assert_eq!(refused.unwrap_err().code, ErrorCode::BadRequest);
    assert!(app_page(setup.hosted(), None, &[REDIRECT.to_owned()], NOW).is_err());
}

#[test]
fn the_console_signs_in_with_its_cookie() {
    let mut setup = Setup::new();
    let page = flow_page(setup.hosted(), Continuation::Web, NOW);
    let issued = setup.sign_in_on(&page, NOW).login.unwrap();
    assert_eq!(issued.location, "/console/");
    let cookie = issued.cookie.unwrap();
    let header = format!("other=1; {}", logins::WEB_COOKIE);
    let header = format!("{header}={cookie}");
    let body = setup.token_request(purpose::WEB, "console", None);
    assert_eq!(
        web_exchange(&body, None, NOW).unwrap_err().code,
        ErrorCode::Unauthorized
    );
    let exchange = web_exchange(&body, Some(&header), NOW).unwrap();
    assert_eq!(exchange.account, setup.user);
    let redeemed = setup.account_call(WEB_EXCHANGE_PATH, &exchange.call, NOW + 1);
    let session = setup.session(&redeemed, &exchange.claim);
    assert_eq!(token_account(&session.token), Some(setup.user));
    let again = setup.account_call(WEB_EXCHANGE_PATH, &exchange.call, NOW + 2);
    assert_eq!(again.status, 401);
    let late = flow_page(setup.hosted(), Continuation::Web, NOW);
    let cookie = setup.sign_in_on(&late, NOW).login.unwrap().cookie.unwrap();
    let expired = setup.account_call(
        WEB_EXCHANGE_PATH,
        &WebExchange { cookie },
        NOW + FLOW_LIFETIME,
    );
    assert_eq!(expired.status, 401);
}
