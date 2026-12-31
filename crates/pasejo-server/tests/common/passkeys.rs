// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A software authenticator that answers WebAuthn creation and request
//! options the way a browser's `PublicKeyCredential.toJSON()` does, with
//! ES256, EdDSA or ML-DSA keys and attestation `none`, and the steps the
//! passkey page's module takes against the server.

// Not every test target names the algorithm.
use pasejo_protocol::api::{DeviceAuthorization, TokenResponse};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::envelope::Signer as _;
#[allow(unused_imports)]
pub use pasejo_server_core::testing::{Algorithm, Authenticator};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

use super::{Client, Harness, Member, Reply, between, capitalize};

impl Reply {
    /// The `name=value` pairs of the cookies the reply sets.
    pub fn cookies(&self) -> Vec<String> {
        self.headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .filter_map(|value| value.split(';').next())
            .map(ToOwned::to_owned)
            .collect()
    }
}

impl Harness {
    /// Sends JSON to a passkey endpoint with `cookies`.
    pub async fn passkey_post(&self, path: &str, body: &Value, cookies: &[String]) -> Reply {
        let mut request = self
            .http
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .body(body.to_string());
        if !cookies.is_empty() {
            request = request.header("cookie", cookies.join("; "));
        }
        Reply::from(request.send().await.unwrap()).await
    }

    /// Opens a page of a browser flow and answers the passkey flow it
    /// carries.
    pub async fn passkey_flow(&self, url: &str) -> String {
        let page = Reply::from(self.http.get(url).send().await.unwrap()).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text());
        assert!(page.text().contains("/console/js/passkey-main.js"));
        between(&page.text(), "data-flow=\"", "\"").expect("a passkey flow")
    }

    /// Creates an account named `name` with a new passkey of
    /// `authenticator`, continuing `flow`.
    pub async fn passkey_sign_up(
        &self,
        authenticator: &mut Authenticator,
        flow: Option<&str>,
        name: &str,
    ) -> Reply {
        let options = self
            .passkey_post(
                "/auth/passkey/sign-up/options",
                &json!({"flow": flow, "name": name}),
                &[],
            )
            .await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.text());
        let options: Value = options.json();
        let credential = authenticator.create(&options["options"]);
        self.passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
    }

    /// Creates an account named `name` with a new passkey of
    /// `authenticator`, redeeming `invitation`.
    pub async fn passkey_sign_up_invited(
        &self,
        authenticator: &mut Authenticator,
        name: &str,
        invitation: &str,
    ) -> Reply {
        let options = self
            .passkey_post(
                "/auth/passkey/sign-up/options",
                &json!({"name": name, "invitation": invitation}),
                &[],
            )
            .await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.text());
        let options: Value = options.json();
        let credential = authenticator.create(&options["options"]);
        self.passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
    }

    /// Opens a page of a browser flow and follows its link to the identity
    /// provider, where `subject` signs in, to the callback's reply.
    pub async fn oidc_through_page(&self, url: &str, subject: &str) -> Reply {
        self.idp.set_user(
            subject,
            &format!("{subject}@example.com"),
            &capitalize(subject),
        );
        let page = Reply::from(self.http.get(url).send().await.unwrap()).await;
        let oidc = between(&page.text(), "data-oidc=\"", "\"").expect("a link to the provider");
        self.follow_to_callback(&format!("{}{oidc}", self.url))
            .await
    }

    /// A member signed in at the identity provider through the passkey
    /// page's link to it.
    pub async fn oidc_member(&self, subject: &str) -> Member {
        let key = CompositeKey::generate();
        let authorization: DeviceAuthorization = self
            .raw(
                Method::POST,
                "/v1/auth/device",
                Some(json!({
                    "signing_key": key.public_key(),
                    "label": "laptop",
                })),
            )
            .await
            .ok();
        let reply = self
            .oidc_through_page(&authorization.verification_uri_complete, subject)
            .await;
        let approval =
            between(&reply.text(), "name=\"approval\" value=\"", "\"").expect("approval token");
        assert_eq!(
            self.approve(&approval, "approve").await.status,
            StatusCode::OK
        );
        let response: TokenResponse = self.poll(&key, &authorization.device_code).await.ok();
        Member::new(self.client(key, response))
    }

    /// Signs in with `authenticator`'s newest passkey, continuing `flow`.
    pub async fn passkey_sign_in(
        &self,
        authenticator: &mut Authenticator,
        flow: Option<&str>,
    ) -> Reply {
        let options = self
            .passkey_post("/auth/passkey/sign-in/options", &json!({"flow": flow}), &[])
            .await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.text());
        let options: Value = options.json();
        let credential = authenticator.get(&options["options"]);
        self.passkey_post(
            "/auth/passkey/sign-in",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await
    }

    /// Signs a new device in through the device grant, approving it after
    /// a sign-up as `name` with `authenticator`, or a sign-in when the
    /// authenticator already holds a passkey.
    pub async fn passkey_client(&self, authenticator: &mut Authenticator, name: &str) -> Client {
        let key = pasejo_protocol::composite::CompositeKey::generate();
        let authorization: pasejo_protocol::api::DeviceAuthorization = self
            .raw(
                Method::POST,
                "/v1/auth/device",
                Some(json!({
                    "signing_key": pasejo_protocol::envelope::Signer::public_key(&key),
                    "label": name,
                })),
            )
            .await
            .ok();
        let approval = self
            .passkey_approval(
                authenticator,
                &authorization.verification_uri_complete,
                name,
            )
            .await;
        assert_eq!(
            self.approve(&approval, "approve").await.status,
            StatusCode::OK
        );
        let response = self.poll(&key, &authorization.device_code).await.ok();
        self.client(key, response)
    }

    /// Follows a device grant's verification URL through the passkey page
    /// and answers the approval token of its decision.
    pub async fn passkey_approval(
        &self,
        authenticator: &mut Authenticator,
        url: &str,
        name: &str,
    ) -> String {
        let flow = self.passkey_flow(url).await;
        let reply = if !authenticator.has_credentials() {
            self.passkey_sign_up(authenticator, Some(&flow), name).await
        } else {
            self.passkey_sign_in(authenticator, Some(&flow)).await
        };
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let finished: Value = reply.json();
        finished["next"]["approve"]["approval"]
            .as_str()
            .unwrap_or_else(|| panic!("no approval in {finished}"))
            .to_owned()
    }
}

/// The configuration of a server that signs in with passkeys only and
/// lets anyone sign up.
pub fn options() -> super::Options {
    super::Options {
        oidc: false,
        extra: "[passkeys]\nenabled = true\nregistration = \"anyone\"\n".into(),
        ..super::Options::default()
    }
}
