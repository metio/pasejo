// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The abuse limits of the hosted service over its bindings: the Rate
//! Limiting binding per guarded route, and Turnstile's siteverify through
//! `fetch`.

use anyhow::anyhow;
use pasejo_server_core::abuse::{
    Guarded, RateLimit, RateLimits, SITEVERIFY, Siteverify, Turnstile,
};
use wasm_bindgen::JsValue;
use worker::{Env, Fetch, Headers, Method, RateLimiter, Request, RequestInit};

/// The secret of the Turnstile widget.
const TURNSTILE_SECRET: &str = "TURNSTILE_SECRET";

/// The variable naming the host the widget's challenges are solved on.
const TURNSTILE_HOSTNAME: &str = "TURNSTILE_HOSTNAME";

/// The Rate Limiting binding of each guarded route.
const LIMITS: [(Guarded, &str); 4] = [
    (Guarded::SignUp, "RATE_LIMIT_SIGNUP"),
    (Guarded::SignIn, "RATE_LIMIT_SIGNIN"),
    (Guarded::Recovery, "RATE_LIMIT_RECOVERY"),
    (Guarded::Redeem, "RATE_LIMIT_REDEEM"),
];

/// One Rate Limiting binding.
pub struct Binding(RateLimiter);

impl RateLimit for Binding {
    async fn allow(&self, key: &str) -> anyhow::Result<bool> {
        Ok(self
            .0
            .limit(key.to_owned())
            .await
            .map_err(|error| anyhow!("{error}"))?
            .success)
    }
}

/// Posts to siteverify with `fetch`.
pub struct Fetcher;

impl Siteverify for Fetcher {
    async fn post(&self, form: String) -> anyhow::Result<Vec<u8>> {
        let headers = Headers::new();
        headers
            .set("content-type", "application/x-www-form-urlencoded")
            .map_err(|error| anyhow!("{error}"))?;
        let mut init = RequestInit::new();
        init.with_method(Method::Post)
            .with_headers(headers)
            .with_body(Some(JsValue::from_str(&form)));
        let request =
            Request::new_with_init(SITEVERIFY, &init).map_err(|error| anyhow!("{error}"))?;
        let mut response = Fetch::Request(request)
            .send()
            .await
            .map_err(|error| anyhow!("{error}"))?;
        let status = response.status_code();
        if !(200..300).contains(&status) {
            anyhow::bail!("siteverify answered {status}");
        }
        response.bytes().await.map_err(|error| anyhow!("{error}"))
    }
}

/// The gates of the hosted service: the rate limit of each route whose
/// binding exists, then Turnstile. Without the widget's secret and host the
/// challenged routes are refused, so a deployment that forgot the secret
/// does not open sign-up unguarded.
#[expect(
    dead_code,
    reason = "the sign-up and sign-in handlers that admit through these gates do not run in the Worker yet"
)]
pub fn gates(env: &Env) -> (RateLimits<Binding>, Turnstile<Fetcher>) {
    let limits = LIMITS
        .into_iter()
        .fold(RateLimits::default(), |limits, (route, name)| {
            match env.rate_limiter(name) {
                Ok(binding) => limits.with(route, Binding(binding)),
                Err(_) => limits,
            }
        });
    let secret = env
        .secret(TURNSTILE_SECRET)
        .ok()
        .map(|value| value.to_string());
    let hostname = env
        .var(TURNSTILE_HOSTNAME)
        .ok()
        .map(|value| value.to_string());
    let turnstile = secret.zip(hostname).map_or_else(
        || Turnstile::unconfigured(Fetcher),
        |(secret, hostname)| Turnstile::new(secret, hostname, Fetcher),
    );
    (limits, turnstile)
}
