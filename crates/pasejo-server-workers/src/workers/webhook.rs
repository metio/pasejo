// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The audit webhook over `fetch`, configured by the Worker's variables and
//! secret.

use anyhow::anyhow;
use js_sys::Uint8Array;
use pasejo_server_core::webhook::{Delivery, Transport};
use wasm_bindgen::JsValue;
use worker::{Env, Fetch, Headers, Method, Request, RequestInit, console_error};

use crate::maintenance::Webhook;

/// The variable naming the URL audit events are posted to.
const URL: &str = "AUDIT_WEBHOOK_URL";

/// The secret the requests are signed with.
const SECRET: &str = "AUDIT_WEBHOOK_SECRET";

/// The variable naming the most events of one chain per request.
const BATCH: &str = "AUDIT_WEBHOOK_BATCH";

/// Posts deliveries to one URL with `fetch`.
pub struct Fetcher {
    url: String,
}

impl Transport for Fetcher {
    async fn post(&self, delivery: Delivery) -> anyhow::Result<bool> {
        let headers = Headers::new();
        for (name, value) in [
            ("content-type", "application/json"),
            ("pasejo-timestamp", &delivery.timestamp.to_string()),
            ("pasejo-signature", &delivery.signature),
        ] {
            headers
                .set(name, value)
                .map_err(|error| anyhow!("{error}"))?;
        }
        let body: JsValue = Uint8Array::from(delivery.body.as_slice()).into();
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(body));
        let request =
            Request::new_with_init(&self.url, &init).map_err(|error| anyhow!("{error}"))?;
        let response = Fetch::Request(request)
            .send()
            .await
            .map_err(|error| anyhow!("{error}"))?;
        Ok((200..300).contains(&response.status_code()))
    }
}

/// The webhook the Worker's configuration names, or `None` when it names
/// no URL or an empty one. A URL without a usable secret is logged and delivers
/// nothing, so no unsigned request leaves the Worker.
pub fn webhook(env: &Env) -> Option<Webhook<Fetcher>> {
    let url = env
        .var(URL)
        .ok()
        .map(|value| value.to_string().trim().to_owned())
        .filter(|url| !url.is_empty())?;
    let Ok(secret) = env.secret(SECRET) else {
        console_error!("{URL} is set without {SECRET}; audit webhook disabled");
        return None;
    };
    let batch = env.var(BATCH).ok().map(|value| value.to_string());
    Webhook::from_vars(Fetcher { url }, &secret.to_string(), batch.as_deref())
        .inspect_err(|error| console_error!("audit webhook disabled: {error:#}"))
        .ok()
}
