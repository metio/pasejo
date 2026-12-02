// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization webhooks over `fetch`.

use anyhow::anyhow;
use js_sys::Uint8Array;
use pasejo_server_core::webhook::{Delivery, Transport};
use wasm_bindgen::JsValue;
use worker::{Fetch, Headers, Method, Request, RequestInit, RequestRedirect};

/// Posts deliveries with `fetch`, without following redirects, so a
/// receiver cannot send the request on to a host its URL check would have
/// refused.
pub struct Fetcher;

impl Transport for Fetcher {
    async fn post(&self, url: &str, delivery: Delivery) -> anyhow::Result<bool> {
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
            .with_body(Some(body))
            .with_redirect(RequestRedirect::Manual);
        let request = Request::new_with_init(url, &init).map_err(|error| anyhow!("{error}"))?;
        let response = Fetch::Request(request)
            .send()
            .await
            .map_err(|error| anyhow!("{error}"))?;
        Ok((200..300).contains(&response.status_code()))
    }
}
