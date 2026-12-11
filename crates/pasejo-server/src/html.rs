// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Server-rendered pages of the sign-in flows. The markup is the core's,
//! which the Worker renders too.

use axum::http::{HeaderName, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use pasejo_server_core::pages::{self, CHECKOUT_CSP, CONSOLE_CSP, HTML, PAGE_HEADERS};
pub use pasejo_server_core::pages::{PAGE_CSP, escape};

/// A page titled `title` around `body`, which must already be markup.
#[must_use]
pub fn page(status: StatusCode, title: &str, body: &str) -> Response {
    secure((status, pages::page(title, body)).into_response(), PAGE_CSP)
}

fn secure(mut response: Response, csp: &'static str) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(HTML));
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    for (name, value) in PAGE_HEADERS {
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    response
}

/// The page that runs the passkey module, configured by its `data-`
/// `attributes`.
#[must_use]
pub fn module_page(attributes: &[(&str, String)]) -> Response {
    secure(
        (StatusCode::OK, pages::module_page(attributes)).into_response(),
        CONSOLE_CSP,
    )
}

/// The page that opens a payment provider's checkout, configured by its
/// `data-` `attributes`.
///
/// It sends its origin as referrer and keeps its opener relation to
/// popups, because a provider's checkout may check where it was opened and
/// open a payment method in a window of its own.
#[must_use]
pub fn checkout_page(attributes: &[(&str, String)]) -> Response {
    let mut response = secure(
        (StatusCode::OK, pages::checkout_page(attributes)).into_response(),
        CHECKOUT_CSP,
    );
    let headers = response.headers_mut();
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("strict-origin"),
    );
    headers.insert(
        HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin-allow-popups"),
    );
    response
}

/// The page that asks for the code a device shows.
#[must_use]
pub fn user_code_form() -> Response {
    secure(
        (StatusCode::OK, pages::user_code_form()).into_response(),
        PAGE_CSP,
    )
}

/// A short page with one paragraph.
#[must_use]
pub fn message(status: StatusCode, title: &str, text: &str) -> Response {
    secure(
        (status, pages::message(title, text)).into_response(),
        PAGE_CSP,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_is_escaped() {
        assert_eq!(
            escape("<script>alert('x' & \"y\")</script>"),
            "&lt;script&gt;alert(&#39;x&#39; &amp; &quot;y&quot;)&lt;/script&gt;"
        );
    }

    #[test]
    fn pages_carry_security_headers() {
        let response = message(StatusCode::OK, "Title <b>", "text");
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            PAGE_CSP
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[test]
    fn module_pages_load_only_their_module_under_the_console_policy() {
        let response = module_page(&[("data-flow", "a\"b".to_owned())]);
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            CONSOLE_CSP
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
}
