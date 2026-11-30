// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Server-rendered pages of the sign-in flows.

use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::console::CONSOLE_CSP;

pub const PAGE_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// Escapes text for HTML element content and attribute values.
#[must_use]
pub fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

/// A complete page. `body` must already be escaped.
#[must_use]
pub fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><link rel=\"stylesheet\" href=\"/console/style.css\"></head><body><main class=\"auth\"><h1>{}</h1>{}</main></body></html>",
        escape(title),
        escape(title),
        body
    );
    secure((status, html).into_response(), PAGE_CSP)
}

/// Sets the headers every server-rendered page carries, with the content
/// security policy `csp`.
fn secure(mut response: Response, csp: &'static str) -> Response {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(csp),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The page of the passkey ceremonies.
///
/// It is an empty `main` carrying `attributes`, which the same-origin module
/// `passkey-main.js` reads and renders into, localized. It runs under the
/// console's policy, which allows that module and requests to this origin and
/// nothing else.
#[must_use]
pub fn module_page(attributes: &[(&str, String)]) -> Response {
    let mut data = String::new();
    for (name, value) in attributes {
        data.push(' ');
        data.push_str(name);
        data.push_str("=\"");
        data.push_str(&escape(value));
        data.push('"');
    }
    let html = format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>pasejo</title><link rel=\"stylesheet\" href=\"/console/style.css\"><script type=\"module\" src=\"/console/js/passkey-main.js\"></script></head><body><main class=\"auth\" id=\"passkey\"{data}></main></body></html>"
    );
    secure((StatusCode::OK, html).into_response(), CONSOLE_CSP)
}

/// A short page with one paragraph.
#[must_use]
pub fn message(status: StatusCode, title: &str, text: &str) -> Response {
    page(status, title, &format!("<p>{}</p>", escape(text)))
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
