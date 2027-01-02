// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A server with Paddle billing, notifications signed as Paddle signs them,
//! and a stand-in for Paddle's API.

use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use pasejo_server_core::billing::paddle::sign;
use reqwest::StatusCode;
use serde_json::Value;

use super::{Harness, Options, Reply};

pub const SECRET: &str = "pdl_ntfset_01testtesttesttesttesttestte_secretfortests";
pub const SUBSCRIPTION: &str = "sub_01hv8x29kz0t586xy6zn1a62ny";
pub const PATH: &str = "/v1/billing/paddle";

/// A server with `plans` and Paddle billing, `billing` appended after the
/// price table.
pub async fn start_with_billing(plans: &str, billing: &str) -> Harness {
    let secrets = tempfile::tempdir().unwrap();
    let secret_file = secrets.path().join("paddle.key");
    std::fs::write(&secret_file, format!("{SECRET}\n")).unwrap();
    let harness = Harness::start_with(Options {
        extra: format!(
            "{plans}[billing.paddle]\nsecret_file = \"{}\"\n[billing.paddle.prices]\npri_01gsz8x8sawmvhz1pv30nge1ke = \"team\"\n{billing}",
            secret_file.display()
        ),
        ..Options::default()
    })
    .await;
    // The secret is read when the server starts.
    drop(secrets);
    harness
}

/// The notification of a documentation sample.
pub fn sample(name: &str) -> Value {
    let path = format!(
        "{}/../pasejo-server-core/tests/fixtures/paddle/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    fixture["notification"].clone()
}

pub async fn post(harness: &Harness, path: &str, signature: Option<&str>, body: &[u8]) -> Reply {
    let mut request = harness
        .http
        .post(format!("{}{path}", harness.url))
        .header("content-type", "application/json")
        .body(body.to_vec());
    if let Some(signature) = signature {
        request = request.header("Paddle-Signature", signature);
    }
    Reply::from(request.send().await.unwrap()).await
}

/// Delivers `notification` signed now, as Paddle does.
pub async fn deliver(harness: &Harness, notification: &Value) -> Reply {
    let body = serde_json::to_vec(notification).unwrap();
    let signature = sign(SECRET.as_bytes(), harness.now() / 1_000, &body);
    post(harness, PATH, Some(&signature), &body).await
}

/// Delivers `notification` and expects Paddle to count it as delivered.
pub async fn delivered(harness: &Harness, notification: &Value) {
    let reply = deliver(harness, notification).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
}

pub const API_KEY: &str = "pdl_sdbx_apikey_01testtesttesttesttesttestte_portalkeyfortests";
pub const CUSTOMER: &str = "ctm_01hv6y1jedq4p1n0yqn5ba3ky4";

/// A request the Paddle stand-in received: path, `Authorization` header and
/// body.
pub type Received = (String, Option<String>, Value);

/// A stand-in for Paddle's API that answers portal session requests with
/// the documentation sample, or with `status` when it is not `201`.
pub struct PaddleApi {
    pub url: String,
    pub received: Arc<Mutex<Vec<Received>>>,
    pub status: Arc<AtomicU16>,
}

impl PaddleApi {
    pub async fn start() -> Self {
        let received = Arc::new(Mutex::new(Vec::new()));
        let status = Arc::new(AtomicU16::new(201));
        let path = format!(
            "{}/../pasejo-server-core/tests/fixtures/paddle/api.portal-session.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let fixture: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let answer = fixture["answer"].clone();
        let app = axum::Router::new().route(
            "/customers/{customer}/portal-sessions",
            axum::routing::post({
                let received = received.clone();
                let status = status.clone();
                move |uri: axum::http::Uri,
                      headers: axum::http::HeaderMap,
                      axum::Json(body): axum::Json<Value>| {
                    let received = received.clone();
                    let status = status.clone();
                    let answer = answer.clone();
                    async move {
                        received.lock().unwrap().push((
                            uri.path().to_owned(),
                            headers
                                .get("authorization")
                                .map(|value| value.to_str().unwrap().to_owned()),
                            body,
                        ));
                        let status =
                            axum::http::StatusCode::from_u16(status.load(Ordering::SeqCst))
                                .unwrap();
                        (status, axum::Json(answer))
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            url,
            received,
            status,
        }
    }

    pub fn received(&self) -> Vec<Received> {
        self.received.lock().unwrap().clone()
    }
}

/// A server whose Paddle API is `api`, keeping the key file until it read
/// it.
pub async fn start_with_portal(plans: &str, api: &PaddleApi) -> Harness {
    let keys = tempfile::tempdir().unwrap();
    let key_file = keys.path().join("paddle-api.key");
    std::fs::write(&key_file, format!("{API_KEY}\n")).unwrap();
    let harness = start_with_billing(
        plans,
        &format!(
            "[billing.paddle.api]\nurl = \"{}\"\nkey_file = \"{}\"\n",
            api.url,
            key_file.display()
        ),
    )
    .await;
    drop(keys);
    harness
}
