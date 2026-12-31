// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The markup of the server-rendered sign-in pages and their policies.
//!
//! The self-hosted server and the Worker render the same
//! bytes; the stylesheet and the passkey page's module are the console's
//! static files under `/console/`.

/// The policy of the console, its static files and the passkey page: the
/// server's own scripts and styles, and requests to the server only.
///
/// `'wasm-unsafe-eval'` lets the console compile its own WebAssembly module
/// (`js/xwing.wasm`, the ML-KEM half of its X-Wing device key); it allows
/// neither `eval` nor inline script, and `'self'` still limits where modules
/// come from.
pub const CONSOLE_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The policy of the checkout page: the console's, plus Paddle.js from
/// Paddle's CDN and the frames, requests, styles and images it brings.
///
/// The page is a document of its own, so Paddle.js never runs in the
/// console's document, which holds the session and the device keys in
/// memory. It still runs on the server's origin.
pub const CHECKOUT_CSP: &str = "default-src 'none'; script-src 'self' https://cdn.paddle.com; style-src 'self' 'unsafe-inline' https://cdn.paddle.com https://sandbox-cdn.paddle.com; img-src 'self' data: https://*.paddle.com; font-src https://cdn.paddle.com https://sandbox-cdn.paddle.com; connect-src 'self' https://*.paddle.com; frame-src https://*.paddle.com; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The policy of a page without script.
pub const PAGE_CSP: &str = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// The headers every rendered page carries besides its policy and type.
pub const PAGE_HEADERS: [(&str, &str); 4] = [
    ("referrer-policy", "no-referrer"),
    ("cross-origin-opener-policy", "same-origin"),
    ("x-content-type-options", "nosniff"),
    ("cache-control", "no-store"),
];

/// The content type of a rendered page.
pub const HTML: &str = "text/html; charset=utf-8";

/// `text` with the characters that are markup in HTML replaced.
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

/// A page titled `title` around `body`, which must already be markup.
#[must_use]
pub fn page(title: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{}</title><link rel=\"stylesheet\" href=\"/console/style.css\"></head><body><main class=\"auth\"><h1>{}</h1>{}</main></body></html>",
        escape(title),
        escape(title),
        body
    )
}

/// A page with one paragraph of `text`.
#[must_use]
pub fn message(title: &str, text: &str) -> String {
    page(title, &format!("<p>{}</p>", escape(text)))
}

/// The page that asks for the code a device shows.
#[must_use]
pub fn user_code_form() -> String {
    page(
        "Sign in a device",
        "<form method=\"get\" action=\"/auth/verify\"><label>Code shown on the device <input name=\"user_code\" autocomplete=\"off\" autofocus required></label> <button type=\"submit\">Continue</button></form>",
    )
}

/// The page that runs the passkey module, configured by its `data-`
/// `attributes`.
#[must_use]
pub fn module_page(attributes: &[(&str, String)]) -> String {
    module_document("/console/js/passkey-main.js", "passkey", attributes)
}

/// The page that opens a payment provider's checkout, configured by its
/// `data-` `attributes`; it is served under [`CHECKOUT_CSP`].
#[must_use]
pub fn checkout_page(attributes: &[(&str, String)]) -> String {
    module_document("/console/js/checkout-main.js", "checkout", attributes)
}

/// A page whose `main` element `id`, carrying the `data-` `attributes`, the
/// module `script` fills.
fn module_document(script: &str, id: &str, attributes: &[(&str, String)]) -> String {
    let mut data = String::new();
    for (name, value) in attributes {
        data.push(' ');
        data.push_str(name);
        data.push_str("=\"");
        data.push_str(&escape(value));
        data.push('"');
    }
    format!(
        "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>pasejo</title><link rel=\"stylesheet\" href=\"/console/style.css\"><script type=\"module\" src=\"{script}\"></script></head><body><main class=\"auth\" id=\"{id}\"{data}></main></body></html>"
    )
}

/// What a passkey page offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Signs in to continue a browser flow, offering sign-up when allowed.
    SignIn,
    /// Creates an account.
    SignUp,
    /// Signs in to manage the account's passkeys and recovery codes.
    Account,
}

impl Mode {
    /// The value of the page's `data-mode`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::SignIn => "sign-in",
            Self::SignUp => "sign-up",
            Self::Account => "account",
        }
    }
}

/// The `data-` attributes of a passkey page in `mode`, continuing `flow`
/// when one is given.
#[must_use]
pub fn passkey_attributes(
    mode: Mode,
    sign_up: bool,
    flow: Option<&str>,
) -> Vec<(&'static str, String)> {
    let mut attributes = vec![
        ("data-mode", mode.label().to_owned()),
        ("data-sign-up", sign_up.to_string()),
    ];
    if let Some(flow) = flow {
        attributes.push(("data-flow", flow.to_owned()));
    }
    attributes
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
    fn module_pages_escape_their_attributes_and_load_only_their_module() {
        let html = module_page(&passkey_attributes(Mode::SignIn, false, Some("a\"b")));
        assert!(
            html.contains(" data-mode=\"sign-in\" data-sign-up=\"false\" data-flow=\"a&quot;b\"")
        );
        assert!(
            html.contains("<script type=\"module\" src=\"/console/js/passkey-main.js\"></script>")
        );
        assert_eq!(html.matches("<script").count(), 1);
    }
}
