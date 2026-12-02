// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Abuse limits in front of the routes anybody can call: rate limits and
//! Turnstile challenges.
//!
//! A [`Gate`] admits or refuses one [`Attempt`]. Gates compose: a pair of
//! gates is a gate that asks the first, then the second, so a deployment
//! stacks what it has (`(RateLimits, Turnstile)` in the hosted service).
//! The backends stay outside: a [`RateLimit`] is the Rate Limiting binding
//! in the Worker or [`FixedWindow`] in memory, and a [`Siteverify`] posts
//! to Cloudflare from the Worker or answers from a fixture in the tests.
//!
//! Rate limits on unauthenticated routes can only key on the client's
//! address, and the binding counts approximately and per location, so these
//! limits slow abuse down and guarantee nothing.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::Mutex;

use pasejo_protocol::Millis;
use pasejo_protocol::api::ErrorCode;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::error::{ApiError, ApiResult};

/// A route the gates guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Guarded {
    /// Registering an account with a passkey.
    SignUp,
    /// Signing in with a passkey.
    SignIn,
    /// Signing in with a recovery code.
    Recovery,
    /// Redeeming an invitation.
    Redeem,
}

impl Guarded {
    /// The name the route counts under, and the Turnstile action its page
    /// sets.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SignUp => "signup",
            Self::SignIn => "signin",
            Self::Recovery => "recovery",
            Self::Redeem => "redeem",
        }
    }

    /// Whether the route asks for a Turnstile challenge: signing up and
    /// signing in with a recovery code, the two that a script would repeat.
    #[must_use]
    pub const fn challenged(self) -> bool {
        matches!(self, Self::SignUp | Self::Recovery)
    }
}

/// One request to a guarded route.
#[derive(Debug, Clone, Copy)]
pub struct Attempt<'a> {
    pub route: Guarded,
    /// The client's address.
    pub client: &'a str,
    /// The Turnstile token the page sent, if any.
    pub challenge: Option<&'a str>,
}

/// Admits or refuses attempts.
#[allow(async_fn_in_trait)]
pub trait Gate {
    /// Admits `attempt`, or answers the refusal to send.
    async fn admit(&self, attempt: &Attempt<'_>) -> ApiResult<()>;
}

/// Asks the first gate, then the second.
impl<A: Gate, B: Gate> Gate for (A, B) {
    async fn admit(&self, attempt: &Attempt<'_>) -> ApiResult<()> {
        self.0.admit(attempt).await?;
        self.1.admit(attempt).await
    }
}

/// Admits everything; a deployment without abuse limits.
#[derive(Debug, Clone, Copy, Default)]
pub struct Open;

impl Gate for Open {
    #[allow(clippy::unused_async_trait_impl)]
    async fn admit(&self, _: &Attempt<'_>) -> ApiResult<()> {
        Ok(())
    }
}

/// Counts requests under a key.
#[allow(async_fn_in_trait)]
pub trait RateLimit {
    /// Counts one request under `key` and answers whether it stays within
    /// the limit.
    ///
    /// # Errors
    ///
    /// Fails when the counter cannot be reached.
    async fn allow(&self, key: &str) -> anyhow::Result<bool>;
}

/// One rate limit per guarded route, keyed by the client's address. A
/// route without a limit is admitted.
#[derive(Debug)]
pub struct RateLimits<R> {
    limits: BTreeMap<Guarded, R>,
}

impl<R> Default for RateLimits<R> {
    fn default() -> Self {
        Self {
            limits: BTreeMap::new(),
        }
    }
}

impl<R> RateLimits<R> {
    /// These limits with `limit` counting `route`.
    #[must_use]
    pub fn with(mut self, route: Guarded, limit: R) -> Self {
        self.limits.insert(route, limit);
        self
    }
}

impl<R: RateLimit> Gate for RateLimits<R> {
    /// Refuses an attempt over its route's limit with `rate_limited`. A
    /// counter that cannot be reached refuses with `unavailable`, so a
    /// broken binding never lifts the limit.
    async fn admit(&self, attempt: &Attempt<'_>) -> ApiResult<()> {
        let Some(limit) = self.limits.get(&attempt.route) else {
            return Ok(());
        };
        let key = format!("{}:{}", attempt.route.name(), attempt.client);
        match limit.allow(&key).await {
            Ok(true) => Ok(()),
            Ok(false) => Err(ApiError::new(
                ErrorCode::RateLimited,
                "too many requests; try again later",
            )),
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "rate limit unavailable");
                Err(ApiError::new(
                    ErrorCode::Unavailable,
                    "the rate limit cannot be checked",
                ))
            }
        }
    }
}

/// A rate limit in memory: at most `limit` requests per key in each
/// window of `period` milliseconds, by the clock `now`.
pub struct FixedWindow<N> {
    limit: u32,
    period: Millis,
    now: N,
    windows: Mutex<HashMap<String, (Millis, u32)>>,
}

impl<N: Fn() -> Millis> FixedWindow<N> {
    pub fn new(limit: u32, period: Millis, now: N) -> Self {
        Self {
            limit,
            period: period.max(1),
            now,
            windows: Mutex::new(HashMap::new()),
        }
    }
}

impl<N: Fn() -> Millis> RateLimit for FixedWindow<N> {
    #[allow(clippy::unused_async_trait_impl)]
    async fn allow(&self, key: &str) -> anyhow::Result<bool> {
        let now = (self.now)();
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if windows.len() > 100_000 {
            windows.retain(|_, (start, _)| now.saturating_sub(*start) < self.period);
        }
        let entry = windows.entry(key.to_owned()).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= self.period {
            *entry = (now, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        let allowed = entry.1 <= self.limit;
        drop(windows);
        Ok(allowed)
    }
}

/// Cloudflare's endpoint that validates Turnstile tokens.
pub const SITEVERIFY: &str = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

/// The longest token Cloudflare issues.
pub const MAX_TOKEN_LEN: usize = 2048;

/// Posts a form to [`SITEVERIFY`].
#[allow(async_fn_in_trait)]
pub trait Siteverify {
    /// Posts `form` as `application/x-www-form-urlencoded` and answers the
    /// response body.
    ///
    /// # Errors
    ///
    /// Fails when the request cannot be sent or answers no success status.
    async fn post(&self, form: String) -> anyhow::Result<Vec<u8>>;
}

/// Siteverify's answer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct Verdict {
    pub success: bool,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub action: Option<String>,
    #[serde(default, rename = "error-codes")]
    pub error_codes: Vec<String>,
}

/// Encodes `pairs` as `application/x-www-form-urlencoded`.
#[must_use]
pub fn encode_form(pairs: &[(&str, &str)]) -> String {
    fn encode(text: &str, out: &mut String) {
        for byte in text.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'*' => {
                    out.push(char::from(byte));
                }
                b' ' => out.push('+'),
                _ => {
                    let _ = write!(out, "%{byte:02X}");
                }
            }
        }
    }
    let mut out = String::new();
    for (index, (name, value)) in pairs.iter().enumerate() {
        if index > 0 {
            out.push('&');
        }
        encode(name, &mut out);
        out.push('=');
        encode(value, &mut out);
    }
    out
}

/// Whether `verdict` admits a challenge solved for `action` on `hostname`.
/// A success for another host or action is refused, because a token from a
/// different page of the same site key would pass otherwise.
#[must_use]
pub fn judge(verdict: &Verdict, hostname: &str, action: &str) -> bool {
    verdict.success
        && verdict.hostname.as_deref() == Some(hostname)
        && verdict.action.as_deref() == Some(action)
}

/// Verifies Turnstile tokens of the challenged routes.
pub struct Turnstile<T> {
    /// The widget's secret and the host its challenges are solved on;
    /// `None` when the deployment configured no widget.
    widget: Option<(Zeroizing<String>, String)>,
    transport: T,
}

impl<T> Turnstile<T> {
    /// Verifies tokens with the widget's `secret`, admitting only
    /// challenges solved on `hostname`.
    pub fn new(secret: impl Into<String>, hostname: impl Into<String>, transport: T) -> Self {
        Self {
            widget: Some((Zeroizing::new(secret.into()), hostname.into())),
            transport,
        }
    }

    /// A gate for a deployment without a widget: it refuses the challenged
    /// routes as `unavailable`, so a missing secret never opens sign-up
    /// unguarded.
    pub const fn unconfigured(transport: T) -> Self {
        Self {
            widget: None,
            transport,
        }
    }
}

fn challenge_failed() -> ApiError {
    ApiError::forbidden("the challenge was not solved")
}

impl<T: Siteverify> Gate for Turnstile<T> {
    /// Admits a route without a challenge at once. A challenged route needs
    /// a configured widget and a token of at most [`MAX_TOKEN_LEN`] characters
    /// that siteverify accepts for this host and the route's action;
    /// anything else is `forbidden`, and siteverify being unreachable is
    /// `unavailable`.
    async fn admit(&self, attempt: &Attempt<'_>) -> ApiResult<()> {
        if !attempt.route.challenged() {
            return Ok(());
        }
        let Some((secret, hostname)) = &self.widget else {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "no challenge is configured",
            ));
        };
        let token = attempt
            .challenge
            .filter(|token| !token.is_empty() && token.len() <= MAX_TOKEN_LEN)
            .ok_or_else(challenge_failed)?;
        let form = Zeroizing::new(encode_form(&[
            ("secret", secret.as_str()),
            ("response", token),
            ("remoteip", attempt.client),
        ]));
        let body = self
            .transport
            .post(form.to_string())
            .await
            .map_err(|error| {
                tracing::warn!(error = %format!("{error:#}"), "siteverify unavailable");
                ApiError::new(ErrorCode::Unavailable, "the challenge cannot be checked")
            })?;
        let verdict: Verdict = serde_json::from_slice(&body).map_err(|_| {
            ApiError::new(ErrorCode::Unavailable, "the challenge cannot be checked")
        })?;
        if judge(&verdict, hostname, attempt.route.name()) {
            Ok(())
        } else {
            Err(challenge_failed())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use futures::executor::block_on;

    use super::*;

    const HOST: &str = "app.example";

    fn attempt(route: Guarded, challenge: Option<&str>) -> Attempt<'_> {
        Attempt {
            route,
            client: "192.0.2.1",
            challenge,
        }
    }

    /// Siteverify answering from a fixture and recording what it was sent.
    struct Fixture {
        answer: Result<String, String>,
        sent: RefCell<Vec<String>>,
    }

    impl Fixture {
        fn answering(answer: &str) -> Self {
            Self {
                answer: Ok(answer.to_owned()),
                sent: RefCell::default(),
            }
        }
    }

    impl Siteverify for &Fixture {
        async fn post(&self, form: String) -> anyhow::Result<Vec<u8>> {
            self.sent.borrow_mut().push(form);
            self.answer
                .clone()
                .map(String::into_bytes)
                .map_err(|error| anyhow::anyhow!(error))
        }
    }

    fn code(result: ApiResult<()>) -> Option<ErrorCode> {
        result.err().map(|error| error.code)
    }

    #[test]
    fn forms_are_url_encoded() {
        assert_eq!(
            encode_form(&[("a b", "x&y=z"), ("ip", "2001:db8::1"), ("t", "0.AbC-_*~")]),
            "a+b=x%26y%3Dz&ip=2001%3Adb8%3A%3A1&t=0.AbC-_*%7E"
        );
    }

    #[test]
    fn a_solved_challenge_for_this_host_and_route_is_admitted() {
        let fixture = Fixture::answering(
            r#"{"success":true,"hostname":"app.example","action":"signup","challenge_ts":"2026-12-02T10:00:00.000Z","error-codes":[]}"#,
        );
        let turnstile = Turnstile::new("s3cret", HOST, &fixture);
        assert_eq!(
            code(block_on(
                turnstile.admit(&attempt(Guarded::SignUp, Some("tok en")))
            )),
            None
        );
        assert_eq!(
            *fixture.sent.borrow(),
            vec!["secret=s3cret&response=tok+en&remoteip=192.0.2.1".to_owned()]
        );
    }

    #[test]
    fn challenges_for_another_host_or_action_or_unsolved_are_forbidden() {
        for answer in [
            r#"{"success":false,"error-codes":["timeout-or-duplicate"]}"#,
            r#"{"success":true,"hostname":"evil.example","action":"signup"}"#,
            r#"{"success":true,"hostname":"app.example","action":"recovery"}"#,
            r#"{"success":true,"hostname":"app.example"}"#,
        ] {
            let fixture = Fixture::answering(answer);
            let turnstile = Turnstile::new("s3cret", HOST, &fixture);
            assert_eq!(
                code(block_on(
                    turnstile.admit(&attempt(Guarded::SignUp, Some("t")))
                )),
                Some(ErrorCode::Forbidden),
                "{answer}"
            );
        }
    }

    #[test]
    fn missing_empty_or_oversized_tokens_are_refused_without_asking() {
        let fixture = Fixture::answering(r#"{"success":true}"#);
        let turnstile = Turnstile::new("s3cret", HOST, &fixture);
        let long = "a".repeat(MAX_TOKEN_LEN + 1);
        for token in [None, Some(""), Some(long.as_str())] {
            assert_eq!(
                code(block_on(
                    turnstile.admit(&attempt(Guarded::Recovery, token))
                )),
                Some(ErrorCode::Forbidden)
            );
        }
        assert!(fixture.sent.borrow().is_empty());
    }

    #[test]
    fn without_a_widget_challenged_routes_are_unavailable() {
        let fixture = Fixture::answering(r#"{"success":true}"#);
        let turnstile = Turnstile::unconfigured(&fixture);
        assert_eq!(
            code(block_on(
                turnstile.admit(&attempt(Guarded::SignUp, Some("t")))
            )),
            Some(ErrorCode::Unavailable)
        );
        assert_eq!(
            code(block_on(turnstile.admit(&attempt(Guarded::SignIn, None)))),
            None
        );
        assert!(fixture.sent.borrow().is_empty());
    }

    #[test]
    fn unchallenged_routes_pass_without_asking() {
        let fixture = Fixture::answering("not json");
        let turnstile = Turnstile::new("s3cret", HOST, &fixture);
        for route in [Guarded::SignIn, Guarded::Redeem] {
            assert_eq!(code(block_on(turnstile.admit(&attempt(route, None)))), None);
        }
        assert!(fixture.sent.borrow().is_empty());
    }

    #[test]
    fn an_unreachable_or_garbled_siteverify_is_unavailable() {
        let down = Fixture {
            answer: Err("connection refused".into()),
            sent: RefCell::default(),
        };
        let garbled = Fixture::answering("<html>");
        for fixture in [&down, &garbled] {
            let turnstile = Turnstile::new("s3cret", HOST, fixture);
            assert_eq!(
                code(block_on(
                    turnstile.admit(&attempt(Guarded::SignUp, Some("t")))
                )),
                Some(ErrorCode::Unavailable)
            );
        }
    }

    #[test]
    fn rate_limits_count_per_route_and_client_within_their_window() {
        let now = Cell::new(0);
        let limits =
            RateLimits::default().with(Guarded::SignIn, FixedWindow::new(2, 60_000, || now.get()));
        let sign_in = |client| Attempt {
            route: Guarded::SignIn,
            client,
            challenge: None,
        };
        assert_eq!(code(block_on(limits.admit(&sign_in("a")))), None);
        assert_eq!(code(block_on(limits.admit(&sign_in("a")))), None);
        assert_eq!(
            code(block_on(limits.admit(&sign_in("a")))),
            Some(ErrorCode::RateLimited)
        );
        assert_eq!(code(block_on(limits.admit(&sign_in("b")))), None);
        // A route without a limit is admitted.
        for _ in 0..5 {
            assert_eq!(
                code(block_on(limits.admit(&attempt(Guarded::SignUp, None)))),
                None
            );
        }
        now.set(60_000);
        assert_eq!(code(block_on(limits.admit(&sign_in("a")))), None);
    }

    struct Broken;

    impl RateLimit for Broken {
        async fn allow(&self, _: &str) -> anyhow::Result<bool> {
            anyhow::bail!("binding missing")
        }
    }

    #[test]
    fn an_unreachable_rate_limit_refuses() {
        let limits = RateLimits::default().with(Guarded::Redeem, Broken);
        assert_eq!(
            code(block_on(limits.admit(&attempt(Guarded::Redeem, None)))),
            Some(ErrorCode::Unavailable)
        );
    }

    #[test]
    fn composed_gates_ask_in_order_and_stop_at_the_first_refusal() {
        let fixture =
            Fixture::answering(r#"{"success":true,"hostname":"app.example","action":"signup"}"#);
        let gates = (
            RateLimits::default().with(Guarded::SignUp, FixedWindow::new(1, 60_000, || 0)),
            Turnstile::new("s3cret", HOST, &fixture),
        );
        assert_eq!(
            code(block_on(gates.admit(&attempt(Guarded::SignUp, Some("t"))))),
            None
        );
        assert_eq!(
            code(block_on(gates.admit(&attempt(Guarded::SignUp, Some("t"))))),
            Some(ErrorCode::RateLimited)
        );
        // The refused attempt never reached siteverify.
        assert_eq!(fixture.sent.borrow().len(), 1);
        assert_eq!(
            code(block_on(Open.admit(&attempt(Guarded::SignUp, None)))),
            None
        );
    }
}
