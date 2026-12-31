// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Passkey sign-up and sign-in through the device grant, the app flow and
//! the console exchange, recovery codes, a second passkey and the
//! account's chain, with a software authenticator.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::passkeys::{self, Algorithm, Authenticator};
use common::{Harness, Options, Reply, between};
use pasejo_protocol::Id;
use pasejo_protocol::api::{Me, ServerInfo, TokenRequest, TokenResponse};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{b64, random, sha256};
use pasejo_protocol::envelope::Signer as _;
use pasejo_server_core::passkeys::{
    self as rules, Accepted, AccountEventDraft, AccountRefusal, Authority, verify_chain,
};
use pasejo_server_core::storage::passkeys::{NewAccount, NewPasskey, PasskeyStorage};
use pasejo_server_core::storage::{AuditStorage, NewUser};
use pasejo_server_core::users::PASSKEY;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

fn key() -> CompositeKey {
    CompositeKey::generate()
}

async fn start() -> Harness {
    Harness::start_with(passkeys::options()).await
}

async fn device_grant_signs_up_and_in(algorithm: Algorithm) {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, algorithm);
    let alice = harness.passkey_client(&mut authenticator, "Alice").await;
    let me: Me = alice.get("/v1/me").await.ok();
    assert_eq!(me.name, "Alice");
    assert_eq!(me.email, "");
    let again = harness.passkey_client(&mut authenticator, "Alice").await;
    assert_eq!(again.user, alice.user);
    let user = alice.user.unwrap();
    let events = harness.state.db.account_events(user).await.unwrap();
    let actions: Vec<&str> = events.iter().map(|event| event.action.as_str()).collect();
    assert_eq!(actions, ["account.create", "account.sign-in"]);
    assert!(verify_chain(user, &events));
}

#[tokio::test]
async fn the_device_grant_signs_up_and_in_with_an_es256_passkey() {
    device_grant_signs_up_and_in(Algorithm::Es256).await;
}

#[tokio::test]
async fn the_device_grant_signs_up_and_in_with_an_eddsa_passkey() {
    device_grant_signs_up_and_in(Algorithm::EdDsa).await;
}

#[tokio::test]
async fn the_device_grant_signs_up_and_in_with_an_ml_dsa_passkey() {
    device_grant_signs_up_and_in(Algorithm::MlDsa87).await;
}

#[tokio::test]
async fn the_server_names_passkeys_as_its_sign_in_method() {
    let harness = start().await;
    let info: ServerInfo = harness.raw(Method::GET, "/v1/server", None).await.ok();
    assert!(info.passkeys);
    assert!(!info.oidc);
    let plain = Harness::start().await;
    let info: ServerInfo = plain.raw(Method::GET, "/v1/server", None).await.ok();
    assert!(!info.passkeys);
    plain
        .raw(Method::GET, "/auth/signup", None)
        .await
        .expect(StatusCode::NOT_FOUND, "");
}

#[tokio::test]
async fn the_passkey_page_runs_one_same_origin_module_under_the_console_policy() {
    let harness = start().await;
    let page = Reply::from(
        harness
            .http
            .get(format!("{}/auth/web/start", harness.url))
            .send()
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let csp = page.header("content-security-policy").unwrap();
    assert!(csp.contains("script-src 'self'"), "{csp}");
    assert!(!csp.contains("unsafe-inline"), "{csp}");
    let text = page.text();
    assert!(text.contains("<script type=\"module\" src=\"/console/js/passkey-main.js\">"));
    assert!(!text.contains("<script>"));
    assert!(!text.contains("style="));
    assert!(text.contains("data-sign-up=\"true\""));
    assert!(!text.contains("data-oidc"));
    let module = harness
        .raw(Method::GET, "/console/js/passkey-main.js", None)
        .await;
    assert_eq!(module.status, StatusCode::OK);
    let options: Value = harness
        .passkey_post(
            "/auth/passkey/sign-up/options",
            &json!({"name": "Alice"}),
            &[],
        )
        .await
        .ok();
    let algorithms: Vec<i64> = options["options"]["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algorithms, [-50, -49, -8, -7, -257]);
    assert_eq!(options["options"]["attestation"], "none");
}

#[tokio::test]
async fn the_app_flow_returns_a_code_after_a_passkey_sign_in() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    harness.passkey_client(&mut authenticator, "Alice").await;
    let verifier = b64(&random::<32>());
    let challenge = b64(&sha256(verifier.as_bytes()));
    let flow = harness
        .passkey_flow(&format!(
            "{}/auth/app/start?challenge={challenge}&redirect_uri=wtf.metio.pasejo%3A%2Fauth&state=s1",
            harness.url
        ))
        .await;
    let reply = harness
        .passkey_sign_in(&mut authenticator, Some(&flow))
        .await;
    let finished: Value = reply.ok();
    let location = finished["next"]["redirect"]["location"].as_str().unwrap();
    assert!(
        location.starts_with("wtf.metio.pasejo:/auth?code="),
        "{location}"
    );
    assert!(location.ends_with("&state=s1"));
    let code = between(location, "code=", "&").unwrap();
    let key = key();
    let response: TokenResponse = harness
        .raw(
            Method::POST,
            "/v1/auth/app",
            Some(
                serde_json::to_value(TokenRequest {
                    claim: harness.claim(&key, "app", &code),
                    jwt: None,
                    verifier: Some(verifier),
                })
                .unwrap(),
            ),
        )
        .await
        .ok();
    let me: Me = harness.client(key, response).get("/v1/me").await.ok();
    assert_eq!(me.name, "Alice");
}

async fn console_exchange(harness: &Harness, cookie: &str, key: &CompositeKey) -> Reply {
    Reply::from(
        harness
            .http
            .post(format!("{}/v1/auth/web", harness.url))
            .header("cookie", cookie)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&TokenRequest {
                    claim: harness.claim(key, "web", ""),
                    jwt: None,
                    verifier: None,
                })
                .unwrap(),
            )
            .send()
            .await
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn the_console_exchange_follows_a_passkey_sign_up() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::EdDsa);
    let flow = harness
        .passkey_flow(&format!("{}/auth/web/start", harness.url))
        .await;
    let reply = harness
        .passkey_sign_up(&mut authenticator, Some(&flow), "Carol")
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let cookies = reply.cookies();
    let finished: Value = reply.json();
    assert_eq!(finished["recovery_codes"].as_array().unwrap().len(), 10);
    assert_eq!(finished["next"]["redirect"]["location"], "/console/");
    let web = cookies
        .iter()
        .find(|cookie| cookie.starts_with("pasejo_web="))
        .expect("the console's sign-in cookie");
    assert!(
        cookies
            .iter()
            .any(|cookie| cookie.starts_with("pasejo_account="))
    );
    let set = reply
        .headers
        .get_all("set-cookie")
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    assert!(
        set.iter()
            .any(|cookie| cookie.contains("Path=/auth/passkey") && cookie.contains("HttpOnly"))
    );
    let key = key();
    let response: TokenResponse = console_exchange(&harness, web, &key).await.ok();
    let me: Me = harness.client(key, response).get("/v1/me").await.ok();
    assert_eq!(me.name, "Carol");
}

#[tokio::test]
async fn sign_ins_from_another_origin_or_relying_party_are_refused() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    harness.passkey_client(&mut authenticator, "Alice").await;
    authenticator.origin = "http://evil.test".into();
    harness
        .passkey_sign_in(&mut authenticator, None)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let mut stranger = Authenticator::new(&harness.url, Algorithm::Es256);
    stranger.origin = "http://evil.test".into();
    let reply = harness
        .passkey_sign_up(&mut stranger, None, "Mallory")
        .await;
    reply.expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let mut elsewhere = Authenticator::new(&harness.url, Algorithm::Es256);
    elsewhere.rp_id = Some("evil.test".into());
    harness
        .passkey_sign_up(&mut elsewhere, None, "Mallory")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn passkeys_without_user_verification_are_refused() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    authenticator.uv = false;
    harness
        .passkey_sign_up(&mut authenticator, None, "Alice")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let mut verified = Authenticator::new(&harness.url, Algorithm::EdDsa);
    harness
        .passkey_sign_up(&mut verified, None, "Bob")
        .await
        .ok::<Value>();
    verified.uv = false;
    harness
        .passkey_sign_in(&mut verified, None)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn an_answered_challenge_cannot_be_replayed() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::EdDsa);
    harness
        .passkey_sign_up(&mut authenticator, None, "Alice")
        .await
        .ok::<Value>();
    let options: Value = harness
        .passkey_post("/auth/passkey/sign-in/options", &json!({}), &[])
        .await
        .ok();
    let credential = authenticator.get(&options["options"]);
    let body = json!({"token": options["token"], "credential": credential});
    harness
        .passkey_post("/auth/passkey/sign-in", &body, &[])
        .await
        .ok::<Value>();
    harness
        .passkey_post("/auth/passkey/sign-in", &body, &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn ceremonies_expire_with_the_servers_clock() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::EdDsa);
    harness
        .passkey_sign_up(&mut authenticator, None, "Alice")
        .await
        .ok::<Value>();
    let options: Value = harness
        .passkey_post("/auth/passkey/sign-in/options", &json!({}), &[])
        .await
        .ok();
    let credential = authenticator.get(&options["options"]);
    harness.advance(300_001);
    harness
        .passkey_post(
            "/auth/passkey/sign-in",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn a_passkey_naming_another_account_is_refused() {
    let harness = start().await;
    let mut alice = Authenticator::new(&harness.url, Algorithm::Es256);
    let mut bob = Authenticator::new(&harness.url, Algorithm::Es256);
    harness
        .passkey_sign_up(&mut alice, None, "Alice")
        .await
        .ok::<Value>();
    harness
        .passkey_sign_up(&mut bob, None, "Bob")
        .await
        .ok::<Value>();
    let options: Value = harness
        .passkey_post("/auth/passkey/sign-in/options", &json!({}), &[])
        .await
        .ok();
    let credential = alice.get_with(&options["options"], Some(&bob.user_handle()));
    harness
        .passkey_post(
            "/auth/passkey/sign-in",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn ceremony_tokens_work_for_their_own_step_only() {
    let harness = start().await;
    let options: Value = harness
        .passkey_post("/auth/passkey/sign-in/options", &json!({}), &[])
        .await
        .ok();
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let sign_up: Value = harness
        .passkey_post(
            "/auth/passkey/sign-up/options",
            &json!({"name": "Alice"}),
            &[],
        )
        .await
        .ok();
    let credential = authenticator.create(&sign_up["options"]);
    harness
        .passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    harness
        .passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": "forged.token", "credential": credential}),
            &[],
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
}

#[tokio::test]
async fn sign_ups_follow_the_registration_setting() {
    for setting in ["nobody", "invited"] {
        let harness = Harness::start_with(Options {
            oidc: false,
            extra: format!("[passkeys]\nenabled = true\nregistration = \"{setting}\"\n"),
            ..Options::default()
        })
        .await;
        harness
            .passkey_post(
                "/auth/passkey/sign-up/options",
                &json!({"name": "Alice"}),
                &[],
            )
            .await
            .expect(StatusCode::FORBIDDEN, "forbidden");
        let page = harness.raw(Method::GET, "/auth/signup", None).await;
        assert!(page.text().contains("data-sign-up=\"false\""), "{setting}");
    }
    let harness = start().await;
    for name in ["", " ", &"x".repeat(65)] {
        harness
            .passkey_post("/auth/passkey/sign-up/options", &json!({"name": name}), &[])
            .await
            .expect(StatusCode::BAD_REQUEST, "bad_request");
    }
}

/// Signs up with `authenticator` and answers the account's identifier and
/// its recovery codes.
async fn sign_up(harness: &Harness, authenticator: &mut Authenticator) -> (Id, Vec<String>) {
    let reply = harness.passkey_sign_up(authenticator, None, "Alice").await;
    let finished: Value = reply.ok();
    let codes = finished["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(finished["next"]["account"]["recovery_codes_left"], 10);
    let user = Id(authenticator.user_handle().try_into().unwrap());
    (user, codes)
}

#[tokio::test]
async fn a_recovery_code_signs_in_once_and_requires_a_new_passkey() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let (user, codes) = sign_up(&harness, &mut authenticator).await;
    authenticator.forget();
    let key = key();
    let authorization: pasejo_protocol::api::DeviceAuthorization = harness
        .raw(
            Method::POST,
            "/v1/auth/device",
            Some(json!({"signing_key": key.public_key(), "label": "laptop"})),
        )
        .await
        .ok();
    let flow = harness
        .passkey_flow(&authorization.verification_uri_complete)
        .await;
    harness
        .passkey_post(
            "/auth/passkey/recover",
            &json!({"flow": flow, "code": "0000-0000-0000-0000-0000-0000-0000-0000"}),
            &[],
        )
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let typed = codes[3].to_uppercase().replace('-', " ");
    let reply = harness
        .passkey_post(
            "/auth/passkey/recover",
            &json!({"flow": flow, "code": typed}),
            &[],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    let cookies = reply.cookies();
    let finished: Value = reply.json();
    assert!(finished["next"]["approve"].is_null(), "{finished}");
    let new_passkey = &finished["next"]["new-passkey"];
    harness
        .passkey_post("/auth/passkey/recovery-codes", &json!({}), &cookies)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let credential = authenticator.create(&new_passkey["options"]);
    let added = harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": new_passkey["token"], "credential": credential, "label": "Phone"}),
            &cookies,
        )
        .await;
    let finished: Value = added.ok();
    let approval = finished["next"]["approve"]["approval"].as_str().unwrap();
    harness.approve(approval, "approve").await;
    let response: TokenResponse = harness.poll(&key, &authorization.device_code).await.ok();
    assert_eq!(response.user, Some(user));
    harness
        .passkey_post("/auth/passkey/recover", &json!({"code": codes[3]}), &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(harness.state.db.recovery_codes_left(user).await.unwrap(), 9);
    harness
        .passkey_sign_in(&mut authenticator, None)
        .await
        .ok::<Value>();
    let events = harness.state.db.account_events(user).await.unwrap();
    let actions: Vec<&str> = events.iter().map(|event| event.action.as_str()).collect();
    assert_eq!(
        actions,
        [
            "account.create",
            "account.recover",
            "account.passkey.add",
            "account.sign-in"
        ]
    );
    assert!(verify_chain(user, &events));
}

#[tokio::test]
async fn an_account_adds_a_second_passkey_and_replaces_its_recovery_codes() {
    let harness = start().await;
    let mut phone = Authenticator::new(&harness.url, Algorithm::Es256);
    let (user, old_codes) = sign_up(&harness, &mut phone).await;
    let signed_in = harness.passkey_sign_in(&mut phone, None).await;
    let cookies = signed_in.cookies();
    let finished: Value = signed_in.ok();
    assert_eq!(finished["next"]["account"]["name"], "Alice");
    let options: Value = harness
        .passkey_post("/auth/passkey/add/options", &json!({}), &cookies)
        .await
        .ok();
    let excluded = options["options"]["excludeCredentials"]
        .as_array()
        .map_or(0, Vec::len);
    assert_eq!(excluded, 1, "{options}");
    let mut key_fob = Authenticator::new(&harness.url, Algorithm::EdDsa);
    key_fob.counts = true;
    let credential = key_fob.create(&options["options"]);
    let added: Value = harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": options["token"], "credential": credential, "label": "Key fob"}),
            &cookies,
        )
        .await
        .ok();
    let labels: Vec<&str> = added["next"]["account"]["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|passkey| passkey["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels.len(), 2);
    assert!(labels.contains(&"Key fob"));
    let again: Value = harness.passkey_sign_in(&mut key_fob, None).await.ok();
    assert_eq!(again["next"]["account"]["name"], "Alice");
    let replaced: Value = harness
        .passkey_post("/auth/passkey/recovery-codes", &json!({}), &cookies)
        .await
        .ok();
    let new_codes = replaced["recovery_codes"].as_array().unwrap();
    assert_eq!(new_codes.len(), 10);
    harness
        .passkey_post("/auth/passkey/recover", &json!({"code": old_codes[0]}), &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    harness
        .passkey_post("/auth/passkey/add/options", &json!({}), &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    harness.advance(300_001);
    harness
        .passkey_post("/auth/passkey/add/options", &json!({}), &cookies)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let events = harness.state.db.account_events(user).await.unwrap();
    assert!(verify_chain(user, &events));
    assert!(
        events
            .iter()
            .any(|event| event.action == "account.recovery-codes")
    );
}

#[tokio::test]
async fn a_server_with_both_methods_hands_a_passkey_flow_to_the_identity_provider() {
    let harness = Harness::start_with(Options {
        extra: "[passkeys]\nenabled = true\n".into(),
        ..Options::default()
    })
    .await;
    let page = Reply::from(
        harness
            .http
            .get(format!("{}/auth/web/start", harness.url))
            .send()
            .await
            .unwrap(),
    )
    .await;
    let text = page.text();
    assert!(text.contains("data-sign-up=\"false\""));
    let oidc = between(&text, "data-oidc=\"", "\"").unwrap();
    let flow = between(&text, "data-flow=\"", "\"").unwrap();
    harness
        .raw(
            Method::GET,
            &format!("/auth/callback?state={flow}&code=x"),
            None,
        )
        .await
        .expect(StatusCode::BAD_REQUEST, "");
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let reply = harness
        .follow_to_callback(&format!("{}{oidc}", harness.url))
        .await;
    assert_eq!(reply.status, StatusCode::SEE_OTHER, "{}", reply.text());
    assert_eq!(reply.location().as_deref(), Some("/console/"));
    let reused = harness.raw(Method::GET, &oidc, None).await;
    assert_eq!(reused.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn suspended_accounts_cannot_sign_in_with_a_passkey() {
    let harness = start().await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let (user, _) = sign_up(&harness, &mut authenticator).await;
    pasejo_server::users::set_active(&harness.state, user, false)
        .await
        .unwrap();
    harness
        .passkey_sign_in(&mut authenticator, None)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

/// An app that runs the ceremony itself names its sign-in in the options
/// request; the values are checked as `/auth/app/start` checks them, and a
/// request naming a page's flow as well is refused.
#[tokio::test(flavor = "multi_thread")]
async fn an_app_sign_in_named_in_the_options_is_checked_like_the_app_start() {
    let harness = start().await;
    let challenge = b64(&sha256(b"verifier"));
    let app =
        |redirect: &str| json!({"challenge": challenge, "redirect_uri": redirect, "state": "s1"});
    for path in [
        "/auth/passkey/sign-in/options",
        "/auth/passkey/sign-up/options",
    ] {
        let accepted = harness
            .passkey_post(
                path,
                &json!({"name": "Alice", "app": app("wtf.metio.pasejo:/auth")}),
                &[],
            )
            .await;
        assert_eq!(accepted.status, StatusCode::OK, "{}", accepted.text());
        harness
            .passkey_post(
                path,
                &json!({"name": "Alice", "app": app("https://evil.test/")}),
                &[],
            )
            .await
            .expect(StatusCode::BAD_REQUEST, "bad_request");
        let flow = harness
            .passkey_flow(&format!(
                "{}/auth/app/start?challenge={challenge}&redirect_uri=wtf.metio.pasejo%3A%2Fauth&state=s1",
                harness.url
            ))
            .await;
        harness
            .passkey_post(
                path,
                &json!({"name": "Alice", "flow": flow, "app": app("wtf.metio.pasejo:/auth")}),
                &[],
            )
            .await
            .expect(StatusCode::BAD_REQUEST, "bad_request");
    }
}

/// The `passkeys` of an account view, as `(label, current, algorithm)`.
fn listed(finished: &Value) -> Vec<(String, bool, i64)> {
    finished["next"]["account"]["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|passkey| {
            assert_eq!(passkey["post_quantum"], false);
            (
                passkey["label"].as_str().unwrap().to_owned(),
                passkey["current"].as_bool().unwrap(),
                passkey["algorithm"].as_i64().unwrap(),
            )
        })
        .collect()
}

#[tokio::test]
async fn an_account_removes_a_passkey_but_never_the_signing_or_last_one() {
    let harness = start().await;
    let mut phone = Authenticator::new(&harness.url, Algorithm::Es256);
    let (user, _) = sign_up(&harness, &mut phone).await;
    let signed_in = harness.passkey_sign_in(&mut phone, None).await;
    let cookies = signed_in.cookies();
    let finished: Value = signed_in.ok();
    let phone_id = finished["next"]["account"]["passkeys"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(listed(&finished), [("Passkey".to_owned(), true, -7)]);
    harness
        .passkey_post(
            "/auth/passkey/remove",
            &json!({"credential": phone_id}),
            &cookies,
        )
        .await
        .expect(StatusCode::CONFLICT, "conflict");
    let options: Value = harness
        .passkey_post("/auth/passkey/add/options", &json!({}), &cookies)
        .await
        .ok();
    let mut key_fob = Authenticator::new(&harness.url, Algorithm::EdDsa);
    let credential = key_fob.create(&options["options"]);
    let added: Value = harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": options["token"], "credential": credential, "label": "Key fob"}),
            &cookies,
        )
        .await
        .ok();
    let fob_id = added["next"]["account"]["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|passkey| passkey["label"] == "Key fob")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut both = listed(&added);
    both.sort();
    assert_eq!(
        both,
        [
            ("Key fob".to_owned(), false, -8),
            ("Passkey".to_owned(), true, -7)
        ]
    );
    harness
        .passkey_post(
            "/auth/passkey/remove",
            &json!({"credential": phone_id}),
            &cookies,
        )
        .await
        .expect(StatusCode::CONFLICT, "conflict");
    harness
        .passkey_post(
            "/auth/passkey/remove",
            &json!({"credential": b64(&random::<16>())}),
            &cookies,
        )
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    harness
        .passkey_post("/auth/passkey/remove", &json!({"credential": fob_id}), &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let fob_cookies = harness.passkey_sign_in(&mut key_fob, None).await.cookies();
    let removed: Value = harness
        .passkey_post(
            "/auth/passkey/remove",
            &json!({"credential": phone_id}),
            &fob_cookies,
        )
        .await
        .ok();
    assert_eq!(listed(&removed), [("Key fob".to_owned(), true, -8)]);
    harness
        .passkey_sign_in(&mut phone, None)
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let events = harness.state.db.account_events(user).await.unwrap();
    assert!(verify_chain(user, &events));
    assert_eq!(events.last().unwrap().action, "account.passkey.remove");
}

/// The COSE algorithms creation options offer.
fn offered(options: &Value) -> Vec<i64> {
    options["options"]["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|param| param["alg"].as_i64().unwrap())
        .collect()
}

/// Stores an account whose passkey `authenticator` creates, as a server
/// without a post-quantum requirement did, and answers it with its one
/// recovery code.
async fn stored_account(harness: &Harness, authenticator: &mut Authenticator) -> (Id, String) {
    let party = harness.state.passkeys.as_ref().unwrap();
    let now = harness.state.now();
    let user = Id::random();
    let started = rules::start_registration(party, user, "Alice", &[], Accepted::Any, now).unwrap();
    let answer = authenticator.create(&started.options).to_string();
    let (credential, _) =
        rules::finish_registration(party, &started.state, answer.as_bytes(), Accepted::Any, now)
            .unwrap();
    let code = rules::recovery_codes().remove(0);
    harness
        .state
        .db
        .create_account(NewAccount {
            user: NewUser {
                id: user,
                issuer: PASSKEY,
                subject: &user.to_string(),
                email: "",
                name: "Alice",
                machine: false,
                created: now,
            },
            passkey: NewPasskey {
                id: &credential.id,
                user,
                static_state: &credential.static_state,
                dynamic_state: &credential.dynamic_state,
                transports: credential.transports,
                label: "Passkey",
                created: now,
            },
            recovery_codes: &[rules::recovery_code_hash(&code).unwrap()],
            event: &AccountEventDraft {
                time: now,
                action: rules::action::CREATE,
                credential: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    (user, code)
}

/// A server that registers post-quantum passkeys only.
async fn start_post_quantum() -> Harness {
    let mut options = passkeys::options();
    options
        .extra
        .push_str("require_post_quantum = \"register\"\n");
    Harness::start_with(options).await
}

#[tokio::test]
async fn a_server_requiring_post_quantum_passkeys_registers_no_classic_one() {
    let harness = start_post_quantum().await;
    let page = harness.raw(Method::GET, "/auth/signup", None).await;
    assert!(page.text().contains("data-post-quantum=\"true\""));
    let sign_up: Value = harness
        .passkey_post(
            "/auth/passkey/sign-up/options",
            &json!({"name": "Bob"}),
            &[],
        )
        .await
        .ok();
    assert_eq!(offered(&sign_up), [-50, -49]);
    let mut bob = Authenticator::new(&harness.url, Algorithm::MlDsa65);
    harness
        .passkey_sign_up(&mut bob, None, "Bob")
        .await
        .ok::<Value>();
    harness.passkey_sign_in(&mut bob, None).await.ok::<Value>();

    let mut phone = Authenticator::new(&harness.url, Algorithm::Es256);
    let (user, code) = stored_account(&harness, &mut phone).await;
    let signed_in = harness.passkey_sign_in(&mut phone, None).await;
    let cookies = signed_in.cookies();
    signed_in.ok::<Value>();
    let options: Value = harness
        .passkey_post("/auth/passkey/add/options", &json!({}), &cookies)
        .await
        .ok();
    assert_eq!(offered(&options), [-50, -49]);
    let mut fob = Authenticator::new(&harness.url, Algorithm::MlDsa87);
    let added: Value = harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": options["token"], "credential": fob.create(&options["options"])}),
            &cookies,
        )
        .await
        .ok();
    let algorithms: Vec<(i64, bool)> = added["next"]["account"]["passkeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|passkey| {
            (
                passkey["algorithm"].as_i64().unwrap(),
                passkey["post_quantum"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(algorithms.len(), 2);
    assert!(algorithms.contains(&(-50, true)) && algorithms.contains(&(-7, false)));
    harness.passkey_sign_in(&mut fob, None).await.ok::<Value>();

    let recovered = harness
        .passkey_post("/auth/passkey/recover", &json!({"code": code}), &[])
        .await;
    let cookies = recovered.cookies();
    let recovered: Value = recovered.ok();
    let options = &recovered["next"]["new-passkey"];
    assert_eq!(offered(options), [-50, -49]);
    let mut spare = Authenticator::new(&harness.url, Algorithm::MlDsa87);
    harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": options["token"], "credential": spare.create(&options["options"])}),
            &cookies,
        )
        .await
        .ok::<Value>();
    let events = harness.state.db.account_events(user).await.unwrap();
    assert!(verify_chain(user, &events));
}

#[tokio::test]
async fn a_server_without_the_requirement_does_not_announce_it() {
    let harness = start().await;
    let page = harness.raw(Method::GET, "/auth/signup", None).await;
    assert!(!page.text().contains("data-post-quantum"));
}

/// Options to add a passkey under the grant in `cookies`.
async fn add_options(harness: &Harness, cookies: &[String]) -> Reply {
    harness
        .passkey_post("/auth/passkey/add/options", &json!({}), cookies)
        .await
}

/// Finishes registering a passkey of `authenticator` with `options`.
async fn finish_add(
    harness: &Harness,
    authenticator: &mut Authenticator,
    options: &Value,
    cookies: &[String],
) -> Reply {
    let credential = authenticator.create(&options["options"]);
    harness
        .passkey_post(
            "/auth/passkey/add",
            &json!({"token": options["token"], "credential": credential}),
            cookies,
        )
        .await
}

/// Adds a passkey of `authenticator` and answers its credential identifier.
async fn add(harness: &Harness, authenticator: &mut Authenticator, cookies: &[String]) -> String {
    let options: Value = add_options(harness, cookies).await.ok();
    let held = |account: &Value| -> Vec<String> {
        account["passkeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|passkey| passkey["id"].as_str().unwrap().to_owned())
            .collect()
    };
    let excluded: Vec<String> = options["options"]["excludeCredentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|credential| credential["id"].as_str().unwrap().to_owned())
        .collect();
    let added: Value = finish_add(harness, authenticator, &options, cookies)
        .await
        .ok();
    held(&added["next"]["account"])
        .into_iter()
        .find(|id| !excluded.contains(id))
        .unwrap()
}

async fn set_classic(harness: &Harness, refuse: bool, cookies: &[String]) -> Reply {
    harness
        .passkey_post("/auth/passkey/classic", &json!({"refuse": refuse}), cookies)
        .await
}

async fn remove(harness: &Harness, credential: &str, cookies: &[String]) -> Reply {
    harness
        .passkey_post(
            "/auth/passkey/remove",
            &json!({"credential": credential}),
            cookies,
        )
        .await
}

async fn signed_in(harness: &Harness, authenticator: &mut Authenticator) -> Vec<String> {
    let reply = harness.passkey_sign_in(authenticator, None).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
    reply.cookies()
}

/// An account holding a classic passkey on `phone` and an ML-DSA one on
/// `laptop`.
struct Mixed {
    harness: Harness,
    user: Id,
    codes: Vec<String>,
    phone: Authenticator,
    laptop: Authenticator,
    laptop_id: String,
}

async fn mixed(options: Options) -> Mixed {
    let harness = Harness::start_with(options).await;
    let mut phone = Authenticator::new(&harness.url, Algorithm::Es256);
    let mut laptop = Authenticator::new(&harness.url, Algorithm::MlDsa87);
    let (user, code) = stored_account(&harness, &mut phone).await;
    let cookies = signed_in(&harness, &mut phone).await;
    let laptop_id = add(&harness, &mut laptop, &cookies).await;
    Mixed {
        harness,
        user,
        codes: vec![code],
        phone,
        laptop,
        laptop_id,
    }
}

async fn actions(harness: &Harness, user: Id) -> Vec<String> {
    let events = harness.state.db.account_events(user).await.unwrap();
    assert!(verify_chain(user, &events));
    events.into_iter().map(|event| event.action).collect()
}

#[tokio::test]
async fn only_a_post_quantum_sign_in_makes_an_account_refuse_classic_passkeys() {
    let Mixed {
        harness,
        user,
        codes,
        mut phone,
        mut laptop,
        ..
    } = mixed(passkeys::options()).await;
    set_classic(&harness, true, &[])
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let classic = signed_in(&harness, &mut phone).await;
    set_classic(&harness, true, &classic)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    // A passkey that was only registered has signed nothing.
    let mut fresh = Authenticator::new(&harness.url, Algorithm::MlDsa65);
    let signed_up = harness.passkey_sign_up(&mut fresh, None, "Bob").await;
    let cookies = signed_up.cookies();
    let finished: Value = signed_up.ok();
    assert_eq!(finished["next"]["account"]["can_change_classic"], false);
    set_classic(&harness, true, &cookies)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    let recovered = harness
        .passkey_post("/auth/passkey/recover", &json!({"code": codes[0]}), &[])
        .await;
    let cookies = recovered.cookies();
    let recovered: Value = recovered.ok();
    set_classic(&harness, true, &cookies)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let mut spare = Authenticator::new(&harness.url, Algorithm::MlDsa87);
    let added = finish_add(
        &harness,
        &mut spare,
        &recovered["next"]["new-passkey"],
        &cookies,
    )
    .await;
    let cookies = added.cookies();
    let added: Value = added.ok();
    assert_eq!(added["next"]["account"]["can_change_classic"], false);
    set_classic(&harness, true, &cookies)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    let reply = harness.passkey_sign_in(&mut laptop, None).await;
    let cookies = reply.cookies();
    let account = &reply.ok::<Value>()["next"]["account"];
    assert_eq!(account["refuses_classic"], false);
    assert_eq!(account["can_change_classic"], true);
    let before = actions(&harness, user).await.len();
    for _ in 0..2 {
        let set: Value = set_classic(&harness, true, &cookies).await.ok();
        assert_eq!(set["next"]["account"]["refuses_classic"], true);
        assert_eq!(
            set["next"]["account"]["passkeys"].as_array().unwrap().len(),
            3
        );
    }
    for _ in 0..2 {
        let set: Value = set_classic(&harness, false, &cookies).await.ok();
        assert_eq!(set["next"]["account"]["refuses_classic"], false);
    }
    assert_eq!(
        actions(&harness, user).await[before..],
        [
            "account.passkey.refuse-classic",
            "account.passkey.accept-classic"
        ]
    );
    signed_in(&harness, &mut phone).await;
}

#[tokio::test]
async fn an_account_that_refuses_classic_passkeys_opens_for_none() {
    let Mixed {
        harness,
        user,
        mut phone,
        mut laptop,
        laptop_id,
        ..
    } = mixed(passkeys::options()).await;
    let phone_grant = signed_in(&harness, &mut phone).await;
    let laptop_grant = signed_in(&harness, &mut laptop).await;
    let begun: Value = add_options(&harness, &laptop_grant).await.ok();
    assert!(offered(&begun).contains(&-7));
    set_classic(&harness, true, &laptop_grant)
        .await
        .ok::<Value>();

    let used = |passkeys: Vec<pasejo_server_core::storage::passkeys::PasskeySummary>| {
        passkeys
            .into_iter()
            .map(|passkey| passkey.last_used)
            .collect::<Vec<_>>()
    };
    let before = used(harness.state.db.passkeys_of(user).await.unwrap());
    harness.advance(1_000);
    harness
        .passkey_sign_in(&mut phone, None)
        .await
        .expect(StatusCode::FORBIDDEN, "classic_passkey");
    assert_eq!(
        used(harness.state.db.passkeys_of(user).await.unwrap()),
        before
    );
    let events = harness
        .state
        .db
        .audit_events("server", 0, 1000)
        .await
        .unwrap();
    assert!(events.iter().any(|event| {
        event.action == "auth.passkey"
            && event.outcome == "denied"
            && event.detail.as_deref() == Some("this account refuses classic passkeys")
    }));

    // The grant of an earlier classic sign-in opens nothing any more.
    for reply in [
        add_options(&harness, &phone_grant).await,
        remove(&harness, &laptop_id, &phone_grant).await,
        set_classic(&harness, false, &phone_grant).await,
        harness
            .passkey_post("/auth/passkey/recovery-codes", &json!({}), &phone_grant)
            .await,
    ] {
        reply.expect(StatusCode::FORBIDDEN, "classic_passkey");
    }

    // A ceremony from before the refusal cannot bring in a classic passkey.
    let mut fob = Authenticator::new(&harness.url, Algorithm::EdDsa);
    finish_add(&harness, &mut fob, &begun, &laptop_grant)
        .await
        .expect(StatusCode::FORBIDDEN, "classic_passkey");
    let options: Value = add_options(&harness, &laptop_grant).await.ok();
    assert_eq!(offered(&options), [-50, -49]);
    assert_eq!(options["refuses_classic"], true);

    let mut tablet = Authenticator::new(&harness.url, Algorithm::MlDsa65);
    let tablet_id = add(&harness, &mut tablet, &laptop_grant).await;
    let tablet_grant = signed_in(&harness, &mut tablet).await;
    remove(&harness, &laptop_id, &tablet_grant)
        .await
        .ok::<Value>();
    // The passkey behind this grant is gone.
    for reply in [
        add_options(&harness, &laptop_grant).await,
        remove(&harness, &tablet_id, &laptop_grant).await,
        set_classic(&harness, false, &laptop_grant).await,
        harness
            .passkey_post("/auth/passkey/recovery-codes", &json!({}), &laptop_grant)
            .await,
    ] {
        reply.expect(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    remove(&harness, &tablet_id, &tablet_grant)
        .await
        .expect(StatusCode::CONFLICT, "conflict");
    signed_in(&harness, &mut tablet).await;
    assert!(actions(&harness, user).await.len() > 5);
}

#[tokio::test]
async fn a_recovery_accepts_classic_passkeys_again_and_registers_one() {
    for (required, algorithms) in [
        (false, vec![-50, -49, -8, -7, -257]),
        (true, vec![-50, -49]),
    ] {
        let mut options = passkeys::options();
        if required {
            options
                .extra
                .push_str("require_post_quantum = \"register\"\n");
        }
        let Mixed {
            harness,
            user,
            codes,
            mut laptop,
            ..
        } = mixed(options).await;
        let grant = signed_in(&harness, &mut laptop).await;
        set_classic(&harness, true, &grant).await.ok::<Value>();
        let recovered = harness
            .passkey_post("/auth/passkey/recover", &json!({"code": codes[0]}), &[])
            .await;
        let cookies = recovered.cookies();
        let recovered: Value = recovered.ok();
        let options = &recovered["next"]["new-passkey"];
        assert_eq!(offered(options), [-50, -49]);
        assert_eq!(options["refuses_classic"], true);

        // Accepting renews the grant once; a repetition renews nothing.
        harness.advance(200_000);
        let accepted = set_classic(&harness, false, &cookies).await;
        let renewed = accepted.cookies();
        let accepted: Value = accepted.ok();
        let options = &accepted["next"]["new-passkey"];
        assert_eq!(offered(options), algorithms);
        assert_eq!(options["refuses_classic"], false);
        harness.advance(200_000);
        let repeated = set_classic(&harness, false, &renewed).await;
        let same = repeated.cookies();
        let options: Value = repeated.ok();
        let options = &options["next"]["new-passkey"];

        let algorithm = if required {
            Algorithm::MlDsa65
        } else {
            Algorithm::Es256
        };
        let mut spare = Authenticator::new(&harness.url, algorithm);
        finish_add(&harness, &mut spare, options, &same)
            .await
            .ok::<Value>();
        signed_in(&harness, &mut spare).await;
        harness.advance(200_000);
        add_options(&harness, &same)
            .await
            .expect(StatusCode::UNAUTHORIZED, "unauthorized");
        let actions = actions(&harness, user).await;
        let accepts = |action: &&String| *action == "account.passkey.accept-classic";
        assert_eq!(actions.iter().filter(accepts).count(), 1);
    }
}

#[tokio::test]
async fn a_device_approval_a_classic_passkey_began_survives_the_refusal() {
    let Mixed {
        harness,
        mut phone,
        mut laptop,
        ..
    } = mixed(passkeys::options()).await;
    let key = key();
    let authorization: pasejo_protocol::api::DeviceAuthorization = harness
        .raw(
            Method::POST,
            "/v1/auth/device",
            Some(json!({"signing_key": key.public_key(), "label": "laptop"})),
        )
        .await
        .ok();
    let approval = harness
        .passkey_approval(
            &mut phone,
            &authorization.verification_uri_complete,
            "Alice",
        )
        .await;
    let grant = signed_in(&harness, &mut laptop).await;
    set_classic(&harness, true, &grant).await.ok::<Value>();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
    harness
        .poll(&key, &authorization.device_code)
        .await
        .ok::<TokenResponse>();
}

#[tokio::test]
async fn concurrent_removals_leave_a_post_quantum_passkey() {
    let Mixed {
        harness,
        user,
        mut laptop,
        laptop_id,
        ..
    } = mixed(passkeys::options()).await;
    let grant = signed_in(&harness, &mut laptop).await;
    let mut tablet = Authenticator::new(&harness.url, Algorithm::MlDsa65);
    let tablet_id = add(&harness, &mut tablet, &grant).await;
    let tablet_grant = signed_in(&harness, &mut tablet).await;
    set_classic(&harness, true, &grant).await.ok::<Value>();
    let (one, other) = tokio::join!(
        remove(&harness, &tablet_id, &grant),
        remove(&harness, &laptop_id, &tablet_grant)
    );
    let mut statuses = [one.status, other.status];
    statuses.sort();
    // The later one finds the passkey behind its own grant gone.
    assert_eq!(statuses, [StatusCode::OK, StatusCode::UNAUTHORIZED]);
    let keys = harness.state.db.account_keys(user).await.unwrap();
    assert_eq!(keys.held.len(), 2);

    // Under a grant whose passkey stays, the last one is held back.
    let left = keys
        .held
        .iter()
        .find(|held| held.algorithm != Some(-7))
        .unwrap();
    let name = b64(&left.id);
    let removal = harness
        .state
        .db
        .remove_passkey(
            user,
            &left.id,
            Authority::Passkey {
                credential: &name,
                signed: true,
            },
            &AccountEventDraft {
                time: harness.state.now(),
                action: rules::action::PASSKEY_REMOVE,
                credential: Some(name.clone()),
            },
        )
        .await
        .unwrap();
    assert_eq!(removal, Err(AccountRefusal::LastPostQuantum));
}
