// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The browser console: static files embedded into the binary.

use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use rust_embed::RustEmbed;

#[derive(RustEmbed)]
#[folder = "web/"]
#[exclude = "tests/*"]
#[exclude = "*.test.js"]
#[exclude = "package.json"]
struct Assets;

/// The console's content security policy.
///
/// `'wasm-unsafe-eval'` lets the console compile its own WebAssembly module
/// (`js/xwing.wasm`, the ML-KEM half of its X-Wing device key); it allows
/// neither `eval` nor inline script, and `'self'` still limits where modules
/// come from.
pub const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json") => "application/json",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        // WebAssembly.instantiateStreaming refuses any other type.
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

/// Serves one console file with the console's security headers.
#[must_use]
pub fn asset(path: &str) -> Response {
    let path = if path.is_empty() || path.ends_with('/') {
        format!("{path}index.html")
    } else {
        path.to_owned()
    };
    let Some(file) = Assets::get(&path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = (StatusCode::OK, file.data.into_owned()).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type(&path)),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CONSOLE_CSP),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// `GET /console/{*path}`
pub async fn file(Path(path): Path<String>) -> Response {
    asset(&path)
}

/// `GET /console/`
pub async fn index() -> Response {
    asset("")
}

/// `GET /`
pub async fn root() -> Redirect {
    Redirect::to("/console/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_index_and_stylesheet_are_embedded() {
        let response = asset("");
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_SECURITY_POLICY],
            CONSOLE_CSP
        );
        assert_eq!(
            asset("style.css").headers()[header::CONTENT_TYPE],
            "text/css; charset=utf-8"
        );
        assert_eq!(asset("../Cargo.toml").status(), StatusCode::NOT_FOUND);
        assert_eq!(asset("missing.js").status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn the_console_modules_are_embedded_and_its_tests_are_not() {
        for path in [
            "break-glass.html",
            "js/main.js",
            "js/break-glass-main.js",
            "js/passkey-main.js",
            "js/passkey.js",
            "js/app.js",
            "js/messages/zh.js",
        ] {
            let response = asset(path);
            assert_eq!(response.status(), StatusCode::OK, "{path}");
        }
        assert_eq!(
            asset("js/app.js").headers()[header::CONTENT_TYPE],
            "text/javascript; charset=utf-8"
        );
        let module = asset("js/xwing.wasm");
        assert_eq!(module.status(), StatusCode::OK);
        assert_eq!(module.headers()[header::CONTENT_TYPE], "application/wasm");
        for path in [
            "tests/e2e.js",
            "tests/server.js",
            "tests/app.test.js",
            "tests/passkey.test.js",
            "package.json",
        ] {
            assert_eq!(asset(path).status(), StatusCode::NOT_FOUND, "{path}");
        }
    }
}
