// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Autofill matching over `pasejo-match`, with the two phases of the browser
//! host: a query over the lookup object returns metadata only, and a fill
//! releases one credential only when its secret still matches the request.

use std::collections::BTreeMap;

use pasejo_match::matcher::{self, Credential, Match};
use pasejo_match::parser::fields;
use pasejo_protocol::store::StoreSettings;
use zeroize::Zeroize;

use crate::error::{FileRefusal, MobileError, WriteRefusal};
use crate::links::normalize_fingerprint;

/// The lookup texts of one store, with what matching needs around them.
pub struct Source {
    pub store: String,
    pub label: String,
    pub settings: StoreSettings,
    pub texts: BTreeMap<String, String>,
}

/// The part of a secret a lookup object holds: everything below the
/// password line.
pub fn lookup_text(secret: &str) -> &str {
    secret.split_once('\n').map_or("", |(_, rest)| rest)
}

/// The matches of `request` across `sources`, or the stored domains
/// resembling it when nothing matches. For an app, the hosts of secrets
/// naming it through `androidapp://` join the request when `verifier`
/// accepts them; the result carries the request a fill passes on. Every
/// text is zeroized once searched.
pub fn search(
    mut sources: Vec<Source>,
    request: FillRequest,
    verifier: Option<&dyn DomainVerifier>,
) -> QueryResult {
    let candidates = request.app.as_ref().map_or_else(Vec::new, |app| {
        let mut all: Vec<String> = sources
            .iter()
            .flat_map(|source| app_candidates(&source.texts, &source.settings, app))
            .collect();
        all.sort();
        all.dedup();
        all
    });
    let request = with_candidates(request, candidates, verifier);
    let mut found = Vec::new();
    let mut lookalike = Vec::new();
    for source in &mut sources {
        let matched = matches(
            &source.texts,
            &source.store,
            &source.label,
            &source.settings,
            &request,
        );
        if matched.is_empty() {
            lookalike.extend(lookalikes(&source.texts, &source.settings, &request));
        }
        found.extend(matched);
        source.texts.values_mut().for_each(Zeroize::zeroize);
    }
    found.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.name.cmp(&b.name))
    });
    if !found.is_empty() {
        lookalike.clear();
    }
    lookalike.sort();
    lookalike.dedup();
    QueryResult {
        matches: found,
        lookalikes: lookalike,
        request,
    }
}

/// The field holding the SHA-256 fingerprint of the certificate an app
/// named by an `androidapp://` URL must be signed with.
pub const ANDROID_CERT_FIELD: &str = "android-cert";
const ANDROID_APP_SCHEME: &str = "androidapp://";

/// The app that asks for credentials, as the platform reported it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppRequest {
    pub package: String,
    /// SHA-256 fingerprints of every certificate the app was signed with.
    pub certificates: Vec<String>,
}

/// What a fill asks for. `domains` must already be trusted: the web domain a
/// listed browser reports, or domains whose statement file names the app.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillRequest {
    pub domains: Vec<String>,
    /// The scheme of the web page `domains` names, as the platform reported
    /// it (Android's `ViewNode.getWebScheme`). A page on any scheme but
    /// `https` receives only credentials stored for `http://`. `None` names
    /// no scheme, so the domains match as bare hosts without that check:
    /// pass it only where the scheme is unknown. Ignored for an app request,
    /// whose domains come from statement files rather than a page.
    pub web_scheme: Option<String>,
    pub app: Option<AppRequest>,
}

impl FillRequest {
    /// What the matcher compares against for `domain`: the page's origin
    /// when a web request names its scheme, else the bare host.
    ///
    /// Every scheme but `https` is spelled `http`, which is how the matcher
    /// reads any scheme other than `https`; a scheme the platform reports
    /// in an unexpected form therefore never counts as secure.
    fn page(&self, domain: &str) -> String {
        match &self.web_scheme {
            Some(scheme) if self.app.is_none() => {
                let scheme = if scheme.trim().eq_ignore_ascii_case("https") {
                    "https"
                } else {
                    "http"
                };
                format!("{scheme}://{}", domain.trim())
            }
            _ => domain.to_owned(),
        }
    }

    /// Whether the request is a web page reported on a scheme other than
    /// `https`.
    fn plain_text(&self) -> bool {
        self.app.is_none()
            && self
                .web_scheme
                .as_deref()
                .is_some_and(|scheme| !scheme.trim().eq_ignore_ascii_case("https"))
    }
}

/// A match without secret material.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct FillMatch {
    pub store: String,
    pub store_label: String,
    pub name: String,
    pub username: String,
    pub url: Option<String>,
    /// Whether a URL field names the requested host itself.
    pub exact: bool,
    /// Whether the secret asks to be confirmed before it is filled.
    pub confirm: bool,
    pub score: f64,
}

/// The matches of a query, and stored domains that resemble a requested one
/// when nothing matched.
#[derive(Debug, Clone, PartialEq, uniffi::Record)]
pub struct QueryResult {
    pub matches: Vec<FillMatch>,
    pub lookalikes: Vec<String>,
    /// The request with the domains verified during the query added, which
    /// a fill of one of the matches passes on.
    pub request: FillRequest,
}

/// Checks whether a domain lets the requesting app receive its
/// credentials, as its statement file says; implemented by the app over a
/// cache of [`crate::verify_app_domain`].
#[uniffi::export(with_foreign)]
pub trait DomainVerifier: Send + Sync {
    fn verified(&self, domain: String) -> bool;
}

/// How many candidate domains a query verifies at most, so a store cannot
/// make one fill fetch many statement files.
const MAX_CANDIDATES: usize = 8;

/// The hosts of the other URL fields of every secret that names `app`
/// through an `androidapp://` URL: domains whose statement file may name
/// the app, so the app can match their entries without a pinned
/// certificate.
pub fn app_candidates(
    texts: &BTreeMap<String, String>,
    settings: &StoreSettings,
    app: &AppRequest,
) -> Vec<String> {
    let url = format!("{ANDROID_APP_SCHEME}{}", app.package);
    let mut found = Vec::new();
    for text in texts.values() {
        let secret = format!("*\n{text}");
        let urls: Vec<&str> = fields(&secret)
            .filter(|(key, _)| settings.uri_keys.iter().any(|uri| uri == key))
            .map(|(_, value)| value.trim())
            .collect();
        if !urls.contains(&url.as_str()) {
            continue;
        }
        found.extend(
            urls.iter()
                .filter(|value| !value.starts_with(ANDROID_APP_SCHEME))
                .filter_map(|value| matcher::extract_host(value)),
        );
    }
    found.sort();
    found.dedup();
    found
}

/// `request` with the candidate domains `verifier` accepts added, at most
/// [`MAX_CANDIDATES`] of them checked.
pub fn with_candidates(
    mut request: FillRequest,
    candidates: Vec<String>,
    verifier: Option<&dyn DomainVerifier>,
) -> FillRequest {
    let Some(verifier) = verifier else {
        return request;
    };
    if request.app.is_none() {
        return request;
    }
    let fresh: Vec<String> = candidates
        .into_iter()
        .filter(|domain| !request.domains.contains(domain))
        .take(MAX_CANDIDATES)
        .collect();
    for domain in fresh {
        if verifier.verified(domain.clone()) {
            request.domains.push(domain);
        }
    }
    request
}

/// The credential a fill releases. Password and code are UTF-8 bytes, which
/// the app fills with zeros once it handed them to the requesting app or
/// page; a Kotlin or Swift string cannot be overwritten.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct FillCredential {
    pub username: String,
    pub password: Vec<u8>,
    /// The current code of the TOTP entry of the same name, attached only
    /// when a URL field names the requested host itself.
    pub totp: Option<Vec<u8>>,
    /// What became of the HOTP entry of the same name when the fill admits
    /// a code; `None` when it admits none, when there is no such entry, and
    /// for server stores, which never advance HOTP counters.
    pub hotp: Option<HotpFill>,
}

/// The HOTP entry of a filled secret, in a store file, when the fill admits
/// a code. A HOTP code is never part of a fill: the code of an advanced
/// counter is released only once the counter is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HotpFill {
    /// The counter advanced in the edits. Save the store, write the bytes,
    /// report them with `FileStores::committed`, then read the code with
    /// `FileStores::hotp_code`.
    Advanced,
    /// The counter did not advance, so the fill carries no code.
    Refused { refusal: FileRefusal },
}

impl std::fmt::Debug for FillCredential {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FillCredential")
            .field("username", &self.username)
            .field("hotp", &self.hotp)
            .finish_non_exhaustive()
    }
}

/// The registrable domain spelled by an app's package name, read
/// backwards: `com.example.mail` gives `example.com`.
// UniFFI passes arguments from the foreign side as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
#[must_use]
pub fn package_domains(package: String) -> Vec<String> {
    let host: Vec<&str> = package.split('.').rev().collect();
    if host.len() < 2 || host.iter().any(|label| label.is_empty()) {
        return vec![];
    }
    matcher::registrable_domain(&host.join(".").to_ascii_lowercase())
        .filter(|domain| domain.contains('.'))
        .into_iter()
        .collect()
}

/// The text of a secret saved from a fill, which the same request finds.
///
/// It holds the password, the username, a URL field per requested domain
/// (`http://` for a page reported on any scheme but `https`, so the page
/// that saved it finds it again, else `https://`), and for an app its `androidapp://` URL with the fingerprint of each of
/// its certificates.
///
/// # Errors
///
/// Fails for a username or password spanning several lines: the requesting
/// app supplies both, and a line break would let it add fields such as a
/// certificate pin or a fill policy.
// UniFFI passes arguments from the foreign side as owned values.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
pub fn autofill_secret(
    request: FillRequest,
    username: String,
    password: String,
) -> Result<String, MobileError> {
    let password = zeroize::Zeroizing::new(password);
    if [&username, &*password]
        .iter()
        .any(|value| value.contains(['\n', '\r']))
    {
        return Err(WriteRefusal::MultilineValue.into());
    }
    let mut lines = vec![password.to_string()];
    if !username.trim().is_empty() {
        lines.push(format!("username: {}", username.trim()));
    }
    let scheme = if request.plain_text() {
        "http"
    } else {
        "https"
    };
    for domain in &request.domains {
        lines.push(format!("url: {scheme}://{}", domain.trim()));
    }
    if let Some(app) = &request.app {
        lines.push(format!("url: {ANDROID_APP_SCHEME}{}", app.package));
        for certificate in &app.certificates {
            lines.push(format!(
                "{ANDROID_CERT_FIELD}: {}",
                normalize_fingerprint(certificate)
            ));
        }
    }
    let text = lines.join("\n");
    lines.iter_mut().for_each(Zeroize::zeroize);
    Ok(text)
}

/// Whether `secret` names `app` through an `androidapp://` URL field and
/// carries the fingerprint of one of its certificates.
fn names_app(secret: &str, app: &AppRequest, settings: &StoreSettings) -> bool {
    let url = format!("{ANDROID_APP_SCHEME}{}", app.package);
    let mut named = false;
    let mut signed = false;
    for (key, value) in fields(secret) {
        let value = value.trim();
        if settings.uri_keys.iter().any(|uri| uri == key) && value == url {
            named = true;
        }
        if key == ANDROID_CERT_FIELD {
            let pinned = normalize_fingerprint(value);
            signed |= pinned.len() == 64
                && app
                    .certificates
                    .iter()
                    .any(|certificate| normalize_fingerprint(certificate) == pinned);
        }
    }
    named && signed
}

/// The matches of `request` in one store, given each secret's lookup text
/// (or full text; both parse the same way below a password line).
pub fn matches(
    texts: &BTreeMap<String, String>,
    store: &str,
    label: &str,
    settings: &StoreSettings,
    request: &FillRequest,
) -> Vec<FillMatch> {
    let secrets: BTreeMap<String, String> = texts
        .iter()
        .map(|(name, text)| (name.clone(), format!("*\n{text}")))
        .collect();
    let mut found: BTreeMap<String, Match> = BTreeMap::new();
    let mut keep = |candidate: Match| {
        let better = found
            .get(&candidate.name)
            .is_none_or(|current| candidate.score > current.score);
        if better {
            found.insert(candidate.name.clone(), candidate);
        }
    };
    for domain in &request.domains {
        for candidate in matcher::find_matches(
            &secrets,
            label,
            &request.page(domain),
            &settings.uri_keys,
            &settings.username_keys,
        ) {
            keep(candidate);
        }
    }
    if let Some(app) = &request.app {
        for candidate in matcher::find_matches(
            &secrets,
            label,
            &app.package,
            &settings.uri_keys,
            &settings.username_keys,
        ) {
            if names_app(&secrets[&candidate.name], app, settings) {
                keep(candidate);
            }
        }
    }
    let mut matches: Vec<FillMatch> = found
        .into_values()
        .map(|candidate| FillMatch {
            store: store.to_owned(),
            store_label: label.to_owned(),
            name: candidate.name,
            username: candidate.username,
            url: candidate.url,
            exact: candidate.exact_host,
            confirm: candidate.confirm,
            score: candidate.score,
        })
        .collect();
    matches.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.name.cmp(&b.name))
    });
    matches
}

/// Stored domains resembling one of the requested domains.
pub fn lookalikes(
    texts: &BTreeMap<String, String>,
    settings: &StoreSettings,
    request: &FillRequest,
) -> Vec<String> {
    let secrets: BTreeMap<String, String> = texts
        .iter()
        .map(|(name, text)| (name.clone(), format!("*\n{text}")))
        .collect();
    let mut found: Vec<String> = request
        .domains
        .iter()
        .flat_map(|domain| {
            matcher::find_lookalikes(
                &secrets,
                &request.page(domain),
                &settings.uri_keys,
                &settings.username_keys,
            )
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// The credential of the fetched `secret` named `name`, released only when
/// it matches `request`. `code` runs only for a match whose URL field names
/// the requested host itself, and at most once.
///
/// Every requested domain, and the app's package for a secret naming the
/// app, is tried, and an exact-host match among them is preferred, so
/// `code` runs exactly when [`matches`] marks the secret
/// [`FillMatch::exact`].
pub fn release(
    name: &str,
    secret: &str,
    label: &str,
    settings: &StoreSettings,
    request: &FillRequest,
    code: impl FnOnce() -> Option<String>,
) -> Option<FillCredential> {
    let secrets = BTreeMap::from([(name.to_owned(), secret.to_owned())]);
    let reveal = |domain: &str| -> Option<(Credential, bool)> {
        let mut exact = false;
        let credential = matcher::reveal(
            &secrets,
            label,
            domain,
            name,
            &settings.uri_keys,
            &settings.username_keys,
            || {
                exact = true;
                None
            },
        )?;
        Some((credential, exact))
    };
    let app = request
        .app
        .as_ref()
        .filter(|app| names_app(secret, app, settings))
        .map(|app| app.package.as_str());
    let mut first = None;
    let pages = request.domains.iter().map(|domain| request.page(domain));
    for page in pages.chain(app.map(str::to_owned)) {
        match reveal(&page) {
            Some((mut credential, true)) => {
                credential.otp = code();
                return Some(FillCredential::from(&credential));
            }
            Some((credential, false)) if first.is_none() => first = Some(credential),
            _ => {}
        }
    }
    first.as_ref().map(FillCredential::from)
}

impl From<&Credential> for FillCredential {
    fn from(credential: &Credential) -> Self {
        Self {
            username: credential.username.clone(),
            password: credential.password.as_bytes().to_vec(),
            totp: credential.otp.as_ref().map(|code| code.as_bytes().to_vec()),
            hotp: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::links::tests::CERT;

    fn texts(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect()
    }

    fn web(domain: &str) -> FillRequest {
        FillRequest {
            domains: vec![domain.into()],
            web_scheme: Some("https".into()),
            app: None,
        }
    }

    fn page(scheme: Option<&str>, domain: &str) -> FillRequest {
        FillRequest {
            domains: vec![domain.into()],
            web_scheme: scheme.map(str::to_owned),
            app: None,
        }
    }

    fn app(package: &str, cert: &str) -> FillRequest {
        FillRequest {
            domains: vec![],
            web_scheme: None,
            app: Some(AppRequest {
                package: package.into(),
                certificates: vec![cert.into()],
            }),
        }
    }

    fn names(found: &[FillMatch]) -> Vec<&str> {
        found.iter().map(|m| m.name.as_str()).collect()
    }

    #[test]
    fn package_names_spell_their_registrable_domain() {
        assert_eq!(package_domains("com.example.mail".into()), ["example.com"]);
        assert_eq!(
            package_domains("uk.co.example.app".into()),
            ["example.co.uk"]
        );
        assert_eq!(package_domains("com".into()), Vec::<String>::new());
        assert_eq!(package_domains("com..mail".into()), Vec::<String>::new());
    }

    #[test]
    fn a_web_query_returns_metadata_and_ranks_exact_hosts_first() {
        let lookup = texts(&[
            ("a", "url: https://login.example.com\nuser: alice"),
            ("b", "url: https://example.com\nuser: bob"),
            ("c", "url: https://other.org"),
        ]);
        let settings = StoreSettings::default();
        let found = matches(&lookup, "s", "Work", &settings, &web("example.com"));
        assert_eq!(names(&found), ["b", "a"]);
        assert!(found[0].exact && !found[1].exact);
        assert_eq!(found[0].username, "bob");
        assert_eq!(found[0].store_label, "Work");
    }

    #[test]
    fn several_domains_keep_the_best_match_per_secret() {
        let lookup = texts(&[("a", "url: https://mail.example.com")]);
        let request = FillRequest {
            domains: vec!["example.com".into(), "mail.example.com".into()],
            web_scheme: Some("https".into()),
            app: None,
        };
        let found = matches(&lookup, "s", "l", &StoreSettings::default(), &request);
        assert_eq!(found.len(), 1);
        assert!(found[0].exact);
    }

    /// Whether the query marks secret `name` exact and whether its fill
    /// asks for a code, for one request.
    fn exact_in_query_and_fill(name: &str, secret: &str, request: &FillRequest) -> (bool, bool) {
        let settings = StoreSettings::default();
        let lookup = texts(&[(name, lookup_text(secret))]);
        let found = matches(&lookup, "s", "l", &settings, request);
        let mut asked = false;
        let released = release(name, secret, "l", &settings, request, || {
            asked = true;
            Some("123456".into())
        })
        .unwrap_or_else(|| panic!("no fill for {request:?}"));
        assert_eq!(released.totp.is_some(), asked);
        (found[0].exact, asked)
    }

    #[test]
    fn a_fill_carries_a_code_exactly_when_the_query_marks_the_match_exact() {
        let mail = "pw\nurl: https://mail.example.com";
        let pinned = format!("pw\nurl: androidapp://com.example.mail\nandroid-cert: {CERT}");
        let domains = |domains: &[&str]| FillRequest {
            domains: domains.iter().map(|domain| (*domain).to_owned()).collect(),
            web_scheme: Some("https".into()),
            app: None,
        };
        let with_app = |package: &str| FillRequest {
            domains: vec!["example.com".into()],
            web_scheme: None,
            app: app(package, CERT).app,
        };
        let cases = [
            (
                "a",
                mail,
                domains(&["example.com", "mail.example.com"]),
                true,
            ),
            (
                "a",
                mail,
                domains(&["mail.example.com", "example.com"]),
                true,
            ),
            (
                "a",
                mail,
                domains(&["example.com", "www.example.com"]),
                false,
            ),
            // The name matches the domain, and the app's URL its package.
            (
                "example.com/mail",
                &pinned,
                with_app("com.example.mail"),
                true,
            ),
            (
                "example.com/mail",
                &pinned,
                with_app("com.example.other"),
                false,
            ),
        ];
        for (name, secret, request, exact) in cases {
            assert_eq!(
                exact_in_query_and_fill(name, secret, &request),
                (exact, exact),
                "{request:?}"
            );
        }
    }

    #[test]
    fn an_app_matches_only_with_its_pinned_certificate() {
        let lookup = texts(&[
            (
                "pinned",
                &format!("url: androidapp://com.example.mail\nandroid-cert: {CERT}"),
            ),
            ("unpinned", "url: androidapp://com.example.mail"),
            (
                "other",
                &format!("url: androidapp://com.example.other\nandroid-cert: {CERT}"),
            ),
        ]);
        let settings = StoreSettings::default();
        let found = matches(&lookup, "s", "l", &settings, &app("com.example.mail", CERT));
        assert_eq!(names(&found), ["pinned"]);
        let forged = matches(
            &lookup,
            "s",
            "l",
            &settings,
            &app("com.example.mail", &"AB".repeat(32)),
        );
        assert!(forged.is_empty());
    }

    #[test]
    fn an_app_request_does_not_match_web_urls_or_names() {
        let lookup = texts(&[
            ("com.example.mail", ""),
            (
                "web",
                &format!("url: https://com.example.mail\nandroid-cert: {CERT}"),
            ),
        ]);
        let found = matches(
            &lookup,
            "s",
            "l",
            &StoreSettings::default(),
            &app("com.example.mail", CERT),
        );
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn never_fill_secrets_are_hidden() {
        let lookup = texts(&[("a", "url: https://example.com\npasejo-fill: never")]);
        assert!(
            matches(
                &lookup,
                "s",
                "l",
                &StoreSettings::default(),
                &web("example.com")
            )
            .is_empty()
        );
    }

    #[test]
    fn lookalikes_are_named_when_a_domain_resembles_a_stored_one() {
        let lookup = texts(&[("a", "url: https://example.com")]);
        assert_eq!(
            lookalikes(&lookup, &StoreSettings::default(), &web("examp1e.com")),
            ["example.com"]
        );
        assert!(lookalikes(&lookup, &StoreSettings::default(), &web("example.com")).is_empty());
    }

    /// One secret per way a URL field can name its scheme, and one that
    /// matches only through its name.
    const BY_SCHEME: [(&str, &str); 4] = [
        ("https", "pw-https\nurl: https://example.com"),
        ("bare", "pw-bare\nurl: example.com"),
        ("http", "pw-http\nurl: http://example.com"),
        ("example.com", "pw-name\nuser: alice"),
    ];

    /// The secrets of [`BY_SCHEME`] the query finds and the fill releases
    /// for `request`; the two must agree.
    fn found_and_released(request: &FillRequest) -> Vec<&'static str> {
        let settings = StoreSettings::default();
        let lookup = texts(&BY_SCHEME.map(|(name, secret)| (name, lookup_text(secret))));
        let mut found: Vec<String> = matches(&lookup, "s", "l", &settings, request)
            .into_iter()
            .map(|found| found.name)
            .collect();
        let mut released: Vec<&'static str> = BY_SCHEME
            .iter()
            .filter(|(name, secret)| {
                release(name, secret, "l", &settings, request, || None).is_some()
            })
            .map(|(name, _)| *name)
            .collect();
        found.sort();
        released.sort_unstable();
        assert_eq!(found, released, "query and fill disagree for {request:?}");
        released
    }

    #[test]
    fn a_page_on_plain_text_receives_only_credentials_stored_for_http() {
        assert_eq!(
            found_and_released(&page(Some("http"), "example.com")),
            ["http"]
        );
        // Android reports schemes as the page spells them; anything but
        // `https` is plain text.
        for scheme in ["HTTP", "ftp", "", "javascript", "https:"] {
            assert_eq!(
                found_and_released(&page(Some(scheme), "example.com")),
                ["http"],
                "{scheme:?}"
            );
        }
        for scheme in ["https", "HTTPS", " https "] {
            assert_eq!(
                found_and_released(&page(Some(scheme), "example.com")),
                ["bare", "example.com", "http", "https"],
                "{scheme:?}"
            );
        }
    }

    #[test]
    fn a_page_of_unknown_scheme_matches_as_a_bare_host() {
        assert_eq!(
            found_and_released(&page(None, "example.com")),
            ["bare", "example.com", "http", "https"]
        );
    }

    #[test]
    fn a_plain_text_page_names_no_lookalike_it_could_not_fill_either() {
        let lookup = texts(&[("a", "url: https://example.com")]);
        let settings = StoreSettings::default();
        assert_eq!(
            lookalikes(&lookup, &settings, &page(Some("http"), "examp1e.com")),
            ["example.com"]
        );
    }

    #[test]
    fn an_app_request_ignores_a_web_scheme() {
        let pinned = format!(
            "pw\nurl: https://example.com\nurl: androidapp://com.example.mail\nandroid-cert: {CERT}"
        );
        let settings = StoreSettings::default();
        let mut request = app("com.example.mail", CERT);
        request.domains = vec!["example.com".into()];
        request.web_scheme = Some("http".into());
        let lookup = texts(&[("a", lookup_text(&pinned))]);
        assert_eq!(
            names(&matches(&lookup, "s", "l", &settings, &request)),
            ["a"]
        );
        assert!(release("a", &pinned, "l", &settings, &request, || None).is_some());
        let secret = autofill_secret(request, "bob".into(), "pw".into()).unwrap();
        assert!(secret.contains("url: https://example.com"), "{secret}");
    }

    #[test]
    fn a_secret_saved_from_a_plain_text_page_names_http() {
        let secret = autofill_secret(
            page(Some("http"), "example.com"),
            "alice".into(),
            "pw".into(),
        )
        .unwrap();
        assert_eq!(secret, "pw\nusername: alice\nurl: http://example.com");
        for request in [web("example.com"), page(None, "example.com")] {
            let secret = autofill_secret(request, "alice".into(), "pw".into()).unwrap();
            assert_eq!(secret, "pw\nusername: alice\nurl: https://example.com");
        }
    }

    #[test]
    fn a_fill_releases_only_a_matching_secret() {
        let settings = StoreSettings::default();
        let secret = "hunter2\nurl: https://example.com\nuser: alice";
        let credential = release("a", secret, "l", &settings, &web("example.com"), || {
            Some("123456".into())
        })
        .unwrap();
        assert_eq!(
            (
                credential.username.as_str(),
                credential.password.as_slice(),
                credential.totp.as_deref()
            ),
            ("alice", b"hunter2".as_slice(), Some(b"123456".as_slice()))
        );
        assert!(release("a", secret, "l", &settings, &web("attacker.com"), || None).is_none());
    }

    #[test]
    fn a_registrable_domain_match_carries_no_totp() {
        let settings = StoreSettings::default();
        let secret = "hunter2\nurl: https://login.example.com";
        let mut asked = false;
        let credential = release("a", secret, "l", &settings, &web("example.com"), || {
            asked = true;
            Some("123456".into())
        })
        .unwrap();
        assert_eq!(credential.totp, None);
        assert!(!asked);
    }

    #[test]
    fn an_app_fill_needs_the_url_and_the_certificate() {
        let settings = StoreSettings::default();
        let secret =
            format!("pw\nurl: androidapp://com.example.mail\nandroid-cert: {CERT}\nuser: alice");
        let released = release(
            "a",
            &secret,
            "l",
            &settings,
            &app("com.example.mail", CERT),
            || None,
        )
        .unwrap();
        assert_eq!(released.password, b"pw");
        assert!(
            release(
                "a",
                &secret,
                "l",
                &settings,
                &app("com.example.mail", &"AB".repeat(32)),
                || None
            )
            .is_none()
        );
        assert!(
            release(
                "a",
                &secret,
                "l",
                &settings,
                &app("com.attacker.mail", CERT),
                || None
            )
            .is_none()
        );
    }

    struct Accepting(Vec<&'static str>, std::sync::Mutex<Vec<String>>);

    impl DomainVerifier for Accepting {
        fn verified(&self, domain: String) -> bool {
            let accepted = self.0.contains(&domain.as_str());
            self.1.lock().unwrap().push(domain);
            accepted
        }
    }

    #[test]
    fn secrets_naming_an_app_offer_their_other_hosts_as_candidates() {
        let lookup = texts(&[
            (
                "mail",
                "url: androidapp://com.example.mail\nurl: https://login.mail.example.org/sign-in",
            ),
            (
                "other",
                "url: androidapp://com.other\nurl: https://other.example",
            ),
            ("web", "url: https://unrelated.example"),
        ]);
        let request = app("com.example.mail", CERT);
        assert_eq!(
            app_candidates(
                &lookup,
                &StoreSettings::default(),
                request.app.as_ref().unwrap()
            ),
            ["login.mail.example.org"]
        );
    }

    #[test]
    fn only_verified_candidates_join_the_request() {
        let verifier = Accepting(vec!["good.example"], std::sync::Mutex::default());
        let request = with_candidates(
            app("com.example.mail", CERT),
            vec!["good.example".into(), "bad.example".into()],
            Some(&verifier),
        );
        assert_eq!(request.domains, ["good.example"]);
        assert_eq!(*verifier.1.lock().unwrap(), ["good.example", "bad.example"]);
        let web_request = with_candidates(
            web("example.com"),
            vec!["good.example".into()],
            Some(&verifier),
        );
        assert_eq!(web_request.domains, ["example.com"]);
        assert_eq!(
            with_candidates(
                app("com.example.mail", CERT),
                vec!["good.example".into()],
                None
            )
            .domains,
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_query_verifies_a_bounded_number_of_candidates() {
        let verifier = Accepting(vec![], std::sync::Mutex::default());
        let candidates = (0..20).map(|i| format!("d{i}.example")).collect();
        with_candidates(app("com.example.mail", CERT), candidates, Some(&verifier));
        assert_eq!(verifier.1.lock().unwrap().len(), MAX_CANDIDATES);
    }

    #[test]
    fn a_verified_candidate_matches_the_secret_naming_the_app() {
        let lookup = texts(&[(
            "mail",
            "user: alice\nurl: androidapp://com.example.mail\nurl: https://login.mail.example.org",
        )]);
        let settings = StoreSettings::default();
        let request = app("com.example.mail", "00".repeat(32).as_str());
        assert!(matches(&lookup, "s", "Work", &settings, &request).is_empty());
        let verifier = Accepting(vec!["login.mail.example.org"], std::sync::Mutex::default());
        let candidates = app_candidates(&lookup, &settings, request.app.as_ref().unwrap());
        let request = with_candidates(request, candidates, Some(&verifier));
        assert_eq!(
            names(&matches(&lookup, "s", "Work", &settings, &request)),
            ["mail"]
        );
    }

    /// The lookup texts the server's lookup object holds for `secrets`.
    fn looked_up(secrets: &[(&str, &str)]) -> BTreeMap<String, String> {
        let settings = StoreSettings::default();
        secrets
            .iter()
            .map(|(name, secret)| {
                (
                    (*name).to_owned(),
                    pasejo_client::store::lookup_text(secret, &settings),
                )
            })
            .collect()
    }

    #[test]
    fn a_secret_saved_from_autofill_is_found_and_filled_by_the_same_request() {
        let settings = StoreSettings::default();
        let requests = [
            web("login.example.com"),
            web("example.co.uk"),
            web("127.0.0.1"),
            page(Some("http"), "intranet.example.com"),
            page(None, "example.com"),
            app("com.example.mail", CERT),
            app("com.Example.Mail", CERT),
            app("com.example.my_app", CERT),
            app("org.example.app2", &CERT.replace(':', "").to_lowercase()),
            app("single", CERT),
            FillRequest {
                domains: vec!["accounts.example.org".into()],
                web_scheme: None,
                app: Some(AppRequest {
                    package: "org.example.accounts".into(),
                    certificates: vec![CERT.into(), "AB".repeat(32)],
                }),
            },
        ];
        for request in requests {
            let secret =
                autofill_secret(request.clone(), "alice".into(), "hunter2".into()).unwrap();
            let lookup = looked_up(&[("saved", &secret)]);
            let found = matches(&lookup, "s", "Work", &settings, &request);
            assert_eq!(names(&found), ["saved"], "{request:?}\n{secret}");
            assert_eq!(found[0].username, "alice");
            let credential =
                release("saved", &secret, "Work", &settings, &request, || None).unwrap();
            assert_eq!(credential.password, b"hunter2", "{request:?}");
        }
    }

    #[test]
    fn a_secret_saved_for_an_app_is_not_found_by_another_signer_or_package() {
        let settings = StoreSettings::default();
        let secret =
            autofill_secret(app("com.example.mail", CERT), "bob".into(), "pw".into()).unwrap();
        let lookup = looked_up(&[("saved", &secret)]);
        for request in [
            app("com.example.mail", &"AB".repeat(32)),
            app("com.example.mailer", CERT),
            app("com.example", CERT),
            web("example.com"),
            web("mail.example.com"),
        ] {
            assert!(
                matches(&lookup, "s", "Work", &settings, &request).is_empty(),
                "{request:?}"
            );
        }
    }

    #[test]
    fn a_secret_saved_for_an_app_and_its_domain_is_found_by_the_domain_alone() {
        let settings = StoreSettings::default();
        let request = FillRequest {
            domains: vec!["login.example.com".into()],
            web_scheme: None,
            app: Some(AppRequest {
                package: "com.example.mail".into(),
                certificates: vec![CERT.into()],
            }),
        };
        let secret = autofill_secret(request, "alice".into(), "hunter2".into()).unwrap();
        let lookup = looked_up(&[("saved", &secret)]);
        let found = matches(&lookup, "s", "Work", &settings, &web("login.example.com"));
        assert_eq!(names(&found), ["saved"], "{secret}");
        assert!(found[0].exact);
        assert_eq!(found[0].url.as_deref(), Some("https://login.example.com"));
        let credential = release(
            "saved",
            &secret,
            "Work",
            &settings,
            &web("login.example.com"),
            || Some("123456".into()),
        )
        .unwrap();
        assert_eq!(credential.password, b"hunter2");
        assert_eq!(credential.totp.as_deref(), Some(b"123456".as_slice()));
    }

    #[test]
    fn values_saved_from_autofill_cannot_add_fields() {
        for (username, password) in [
            ("alice\nandroid-cert: AB", "pw"),
            ("alice", "pw\npasejo-fill: always"),
            ("alice\r", "pw"),
        ] {
            assert_eq!(
                autofill_secret(
                    app("com.example.mail", CERT),
                    username.into(),
                    password.into()
                ),
                Err(MobileError::Write {
                    refusal: WriteRefusal::MultilineValue
                }),
                "{username:?} {password:?}"
            );
        }
        let without_username =
            autofill_secret(web("example.com"), " ".into(), "pw".into()).unwrap();
        assert_eq!(without_username, "pw\nurl: https://example.com");
    }

    #[test]
    fn the_debug_form_of_a_credential_hides_the_password() {
        let credential = FillCredential {
            username: "alice".into(),
            password: b"hunter2".to_vec(),
            totp: Some(b"123456".to_vec()),
            hotp: Some(HotpFill::Advanced),
        };
        let shown = format!("{credential:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("123456"),
            "{shown}"
        );
    }
}
