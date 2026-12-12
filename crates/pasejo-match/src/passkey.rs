// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Matches stored passkeys against the relying party a browser asks for.
//!
//! A WebAuthn client may use a passkey only on an origin whose host is the
//! passkey's relying party identifier or one of its subdomains (WebAuthn
//! Level 3, §5.1.3 and §5.1.4.1). The extension checks that before it asks;
//! [`rp_id_permitted`] repeats the check here, so an extension that skips it
//! still obtains nothing for a foreign origin. Related Origin Requests are
//! not followed: they need a fetch from the relying party, and an origin
//! they would admit is refused instead.
//!
//! A passkey belongs to the login of the same name, whose `pasejo-fill`
//! and `pasejo-confirm` policies apply to it. [`find_passkeys`] returns
//! metadata only; [`select`] hands out a passkey only when [`find_passkeys`]
//! returns it for the same relying party and origin.
//!
//! An app asking for a passkey has no web origin: the platform names it by
//! its signing certificate, and the app answering it checks the relying
//! party's Digital Asset Links before it asks. [`Caller::App`] matches by the
//! relying party alone, and a login under `pasejo-fill: exact-host` offers
//! its passkey to no app, since an app has no host to compare.

use std::collections::BTreeMap;

use pasejo_protocol::passkey::{Passkey, is_rp_id};
use serde::Serialize;

use crate::lookalike::lookalikes;
use crate::matcher::registrable_domain;
use crate::policy::{FillPolicy, Policy};

/// What a query discloses about a matching passkey: what the relying party
/// shows anyway, never the key or the user handle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PasskeyMatch {
    pub name: String,
    pub store: String,
    pub rp_id: String,
    pub user_name: String,
    pub credential_id: String,
    /// The login's `pasejo-confirm` policy asks the extension to confirm
    /// with the user before it signs.
    pub confirm: bool,
}

/// The host of a WebAuthn origin.
///
/// The origin is `scheme://host[:port]` as browsers serialize it: `https`
/// with a domain, or `http` on `localhost` and its subdomains. `None` for
/// anything else, including IP addresses, which
/// cannot be relying party identifiers, and values carrying a path, query,
/// fragment or user information.
#[must_use]
pub fn origin_host(origin: &str) -> Option<String> {
    let url = url::Url::parse(origin).ok()?;
    if url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || origin.ends_with('/')
    {
        return None;
    }
    let url::Host::Domain(host) = url.host()? else {
        return None;
    };
    let host = host.to_lowercase();
    let local = host == "localhost" || host.ends_with(".localhost");
    match url.scheme() {
        "https" => Some(host),
        "http" if local => Some(host),
        _ => None,
    }
}

/// Whether a page on `origin` may use passkeys of `rp_id`: the RP ID equals
/// the origin's host or is a registrable suffix of it, never a public
/// suffix.
#[must_use]
pub fn rp_id_permitted(rp_id: &str, origin: &str) -> bool {
    let Some(host) = origin_host(origin) else {
        return false;
    };
    if !is_rp_id(rp_id) {
        return false;
    }
    if host == rp_id {
        return true;
    }
    let Some(registrable) = registrable_domain(&host) else {
        return false;
    };
    host.strip_suffix(rp_id)
        .is_some_and(|prefix| prefix.ends_with('.'))
        && (rp_id == registrable || rp_id.ends_with(&format!(".{registrable}")))
}

/// Who asks for a passkey.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Caller<'a> {
    /// A page on this origin, which must be allowed to use the relying
    /// party ([`rp_id_permitted`]).
    Web(&'a str),
    /// An app, whose association with the relying party the platform or
    /// the app answering it checked; any valid relying party identifier
    /// may be asked for.
    App,
}

impl Caller<'_> {
    /// Whether the caller may use `rp_id` at all.
    fn admits(self, rp_id: &str) -> bool {
        match self {
            Self::Web(origin) => rp_id_permitted(rp_id, origin),
            Self::App => is_rp_id(rp_id),
        }
    }

    /// The page's host; an app has none.
    fn host(self) -> Option<String> {
        match self {
            Self::Web(origin) => origin_host(origin),
            Self::App => None,
        }
    }
}

/// The passkeys of `rp_id` a page on `origin` may use, sorted by name.
///
/// Empty when the origin may not use `rp_id` at all. A non-empty
/// `allow_credentials` keeps only the passkeys whose credential identifier
/// it lists, as the relying party's `allowCredentials` does.
#[must_use]
pub fn find_passkeys(
    passkeys: &BTreeMap<String, Passkey>,
    secrets: &BTreeMap<String, String>,
    store_name: &str,
    rp_id: &str,
    origin: &str,
    allow_credentials: &[String],
) -> Vec<PasskeyMatch> {
    find_passkeys_for(
        passkeys,
        secrets,
        store_name,
        rp_id,
        Caller::Web(origin),
        allow_credentials,
    )
}

/// The passkeys of `rp_id` that `caller` may use, sorted by name; see
/// [`find_passkeys`].
#[must_use]
pub fn find_passkeys_for(
    passkeys: &BTreeMap<String, Passkey>,
    secrets: &BTreeMap<String, String>,
    store_name: &str,
    rp_id: &str,
    caller: Caller<'_>,
    allow_credentials: &[String],
) -> Vec<PasskeyMatch> {
    if !caller.admits(rp_id) {
        return vec![];
    }
    let host = caller.host();
    passkeys
        .iter()
        .filter(|(_, passkey)| {
            allow_credentials.is_empty() || allow_credentials.contains(&passkey.credential_id)
        })
        .filter_map(|(name, passkey)| {
            match_passkey(name, passkey, secrets, rp_id, host.as_deref()).map(|policy| {
                PasskeyMatch {
                    name: name.clone(),
                    store: store_name.to_owned(),
                    rp_id: passkey.rp_id.clone(),
                    user_name: passkey.user_name.clone(),
                    credential_id: passkey.credential_id.clone(),
                    confirm: policy.confirm,
                }
            })
        })
        .collect()
}

/// The passkey `name`, when [`find_passkeys`] returns it for `rp_id` and
/// `origin`.
#[must_use]
pub fn select<'a>(
    passkeys: &'a BTreeMap<String, Passkey>,
    secrets: &BTreeMap<String, String>,
    rp_id: &str,
    origin: &str,
    name: &str,
) -> Option<&'a Passkey> {
    select_for(passkeys, secrets, rp_id, Caller::Web(origin), name)
}

/// The passkey `name`, when [`find_passkeys_for`] returns it for `rp_id`
/// and `caller`.
#[must_use]
pub fn select_for<'a>(
    passkeys: &'a BTreeMap<String, Passkey>,
    secrets: &BTreeMap<String, String>,
    rp_id: &str,
    caller: Caller<'_>,
    name: &str,
) -> Option<&'a Passkey> {
    if !caller.admits(rp_id) {
        return None;
    }
    let passkey = passkeys.get(name)?;
    match_passkey(name, passkey, secrets, rp_id, caller.host().as_deref()).map(|_| passkey)
}

/// Stored relying parties that could be mistaken for the origin's host;
/// see [`lookalikes`]. Passkeys whose login says `pasejo-fill: never`
/// contribute nothing.
#[must_use]
pub fn find_lookalikes(
    passkeys: &BTreeMap<String, Passkey>,
    secrets: &BTreeMap<String, String>,
    origin: &str,
) -> Vec<String> {
    let Some(host) = origin_host(origin) else {
        return vec![];
    };
    let stored = passkeys
        .iter()
        .filter(|(name, _)| login_policy(secrets, name).fill != FillPolicy::Never)
        .map(|(_, passkey)| passkey.rp_id.as_str());
    lookalikes(&host, stored)
}

/// The policy of the login a passkey belongs to; a passkey without a login
/// has the default policy.
fn login_policy(secrets: &BTreeMap<String, String>, name: &str) -> Policy {
    secrets
        .get(name)
        .map_or_else(Policy::default, |secret| Policy::from_secret(secret))
}

/// One passkey against one request, shared by [`find_passkeys_for`] and
/// [`select_for`] so the two cannot disagree. The caller has checked that
/// the requester may use `rp_id`; `host` is the page's host, `None` for an
/// app. Under `pasejo-fill: exact-host` the page's host must be the relying
/// party itself.
fn match_passkey(
    name: &str,
    passkey: &Passkey,
    secrets: &BTreeMap<String, String>,
    rp_id: &str,
    host: Option<&str>,
) -> Option<Policy> {
    if passkey.rp_id != rp_id {
        return None;
    }
    let policy = login_policy(secrets, name);
    match policy.fill {
        FillPolicy::Never => None,
        FillPolicy::ExactHost if host != Some(rp_id) => None,
        FillPolicy::AnyMatch | FillPolicy::ExactHost => Some(policy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn passkey(rp_id: &str, credential_id: &str) -> Passkey {
        let mut passkey = Passkey::default();
        passkey.rp_id = rp_id.into();
        passkey.credential_id = credential_id.into();
        passkey.user_name = format!("alice@{rp_id}");
        passkey
    }

    fn passkeys(entries: &[(&str, &str, &str)]) -> BTreeMap<String, Passkey> {
        entries
            .iter()
            .map(|(name, rp_id, id)| ((*name).to_owned(), passkey(rp_id, id)))
            .collect()
    }

    fn secrets(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(name, text)| ((*name).to_owned(), (*text).to_owned()))
            .collect()
    }

    fn names(matches: &[PasskeyMatch]) -> Vec<&str> {
        matches.iter().map(|found| found.name.as_str()).collect()
    }

    #[test]
    fn secure_origins_name_their_host() {
        for (origin, host) in [
            ("https://example.com", "example.com"),
            ("https://login.example.com:8443", "login.example.com"),
            ("https://EXAMPLE.com", "example.com"),
            ("http://localhost", "localhost"),
            ("http://localhost:3000", "localhost"),
            ("http://app.localhost", "app.localhost"),
            ("https://bücher.example", "xn--bcher-kva.example"),
        ] {
            assert_eq!(origin_host(origin).as_deref(), Some(host), "{origin}");
        }
    }

    #[test]
    fn other_origins_name_no_host() {
        for origin in [
            "",
            "example.com",
            "http://example.com",
            "ftp://example.com",
            "https://example.com/",
            "https://example.com/login",
            "https://example.com?a=b",
            "https://example.com#top",
            "https://alice@example.com",
            "https://127.0.0.1",
            "https://[::1]",
            "http://127.0.0.1",
            "chrome-extension://abcdefgh",
        ] {
            assert_eq!(origin_host(origin), None, "{origin}");
        }
    }

    #[test]
    fn an_rp_id_is_the_origin_s_host_or_a_registrable_suffix_of_it() {
        for (rp_id, origin) in [
            ("example.com", "https://example.com"),
            ("example.com", "https://login.example.com"),
            ("login.example.com", "https://login.example.com"),
            ("example.co.uk", "https://www.example.co.uk"),
            ("localhost", "http://localhost:8080"),
        ] {
            assert!(rp_id_permitted(rp_id, origin), "{rp_id} on {origin}");
        }
    }

    #[test]
    fn an_rp_id_outside_the_origin_or_a_public_suffix_is_refused() {
        for (rp_id, origin) in [
            ("example.com", "https://example.org"),
            ("example.com", "https://notexample.com"),
            ("login.example.com", "https://example.com"),
            ("other.example.com", "https://login.example.com"),
            ("com", "https://example.com"),
            ("co.uk", "https://example.co.uk"),
            ("github.io", "https://alice.github.io"),
            ("Example.com", "https://example.com"),
            ("example.com", "http://example.com"),
            ("example.com", "https://example.com/"),
        ] {
            assert!(!rp_id_permitted(rp_id, origin), "{rp_id} on {origin}");
        }
    }

    #[test]
    fn find_passkeys_returns_the_rp_s_passkeys_without_key_material() {
        let mut stored = passkeys(&[
            ("example", "example.com", "AQ"),
            ("other", "example.org", "Ag"),
            ("sub", "login.example.com", "Aw"),
        ]);
        stored.get_mut("example").unwrap().key = "c2VjcmV0".into();
        stored.get_mut("example").unwrap().user_handle = "aGFuZGxl".into();
        let found = find_passkeys(
            &stored,
            &BTreeMap::new(),
            "personal",
            "example.com",
            "https://login.example.com",
            &[],
        );
        assert_eq!(names(&found), ["example"]);
        assert_eq!(found[0].store, "personal");
        assert_eq!(found[0].credential_id, "AQ");
        let json = serde_json::to_string(&found).unwrap();
        assert!(
            !json.contains("c2VjcmV0") && !json.contains("aGFuZGxl"),
            "{json}"
        );
    }

    #[test]
    fn find_passkeys_answers_nothing_for_a_foreign_origin() {
        let stored = passkeys(&[("example", "example.com", "AQ")]);
        let found = find_passkeys(
            &stored,
            &BTreeMap::new(),
            "personal",
            "example.com",
            "https://attacker.example",
            &[],
        );
        assert!(found.is_empty());
    }

    #[test]
    fn allow_credentials_narrows_the_matches() {
        let stored = passkeys(&[("a", "example.com", "AQ"), ("b", "example.com", "Ag")]);
        let found = find_passkeys(
            &stored,
            &BTreeMap::new(),
            "personal",
            "example.com",
            "https://example.com",
            &["Ag".into()],
        );
        assert_eq!(names(&found), ["b"]);
    }

    #[test]
    fn the_login_s_policies_apply_to_its_passkey() {
        let stored = passkeys(&[
            ("never", "example.com", "AQ"),
            ("confirm", "example.com", "Ag"),
            ("exact", "example.com", "Aw"),
            ("typo", "example.com", "BA"),
        ]);
        let logins = secrets(&[
            ("never", "pw\npasejo-fill: never"),
            ("confirm", "pw\npasejo-confirm: always"),
            ("exact", "pw\npasejo-fill: exact-host"),
            ("typo", "pw\npasejo-fill: exakt-host"),
        ]);
        let on_rp = find_passkeys(
            &stored,
            &logins,
            "s",
            "example.com",
            "https://example.com",
            &[],
        );
        assert_eq!(names(&on_rp), ["confirm", "exact"]);
        assert!(on_rp[0].confirm);
        assert!(!on_rp[1].confirm);
        let on_subdomain = find_passkeys(
            &stored,
            &logins,
            "s",
            "example.com",
            "https://login.example.com",
            &[],
        );
        assert_eq!(names(&on_subdomain), ["confirm"]);
    }

    #[test]
    fn select_hands_out_exactly_the_passkeys_find_passkeys_returns() {
        let stored = passkeys(&[
            ("plain", "example.com", "AQ"),
            ("never", "example.com", "Ag"),
            ("exact", "example.com", "Aw"),
            ("other", "example.org", "BA"),
        ]);
        let logins = secrets(&[
            ("never", "pw\npasejo-fill: never"),
            ("exact", "pw\npasejo-fill: exact-host"),
        ]);
        for (rp_id, origin) in [
            ("example.com", "https://example.com"),
            ("example.com", "https://login.example.com"),
            ("example.org", "https://example.org"),
            ("example.com", "https://example.org"),
            ("com", "https://example.com"),
        ] {
            let found = find_passkeys(&stored, &logins, "s", rp_id, origin, &[]);
            for name in stored.keys() {
                assert_eq!(
                    select(&stored, &logins, rp_id, origin, name).is_some(),
                    found.iter().any(|found| &found.name == name),
                    "{name} for {rp_id} on {origin}"
                );
            }
        }
        assert!(
            select(
                &stored,
                &logins,
                "example.com",
                "https://example.com",
                "ghost"
            )
            .is_none()
        );
    }

    #[test]
    fn an_app_finds_the_relying_party_s_passkeys_but_none_under_exact_host() {
        let stored = passkeys(&[
            ("plain", "example.com", "AQ"),
            ("never", "example.com", "Ag"),
            ("exact", "example.com", "Aw"),
            ("confirm", "example.com", "BA"),
            ("other", "example.org", "BQ"),
        ]);
        let logins = secrets(&[
            ("never", "pw\npasejo-fill: never"),
            ("exact", "pw\npasejo-fill: exact-host"),
            ("confirm", "pw\npasejo-confirm: always"),
        ]);
        let found = find_passkeys_for(&stored, &logins, "s", "example.com", Caller::App, &[]);
        assert_eq!(names(&found), ["confirm", "plain"]);
        assert!(found[0].confirm);
        let allowed = find_passkeys_for(
            &stored,
            &logins,
            "s",
            "example.com",
            Caller::App,
            &["AQ".into()],
        );
        assert_eq!(names(&allowed), ["plain"]);
        for rp_id in ["com", "Example.com", "", "https://example.com"] {
            assert!(
                find_passkeys_for(&stored, &logins, "s", rp_id, Caller::App, &[]).is_empty(),
                "{rp_id}"
            );
        }
    }

    #[test]
    fn select_for_an_app_hands_out_exactly_what_the_app_s_query_returns() {
        let stored = passkeys(&[
            ("plain", "example.com", "AQ"),
            ("never", "example.com", "Ag"),
            ("exact", "example.com", "Aw"),
            ("other", "example.org", "BA"),
        ]);
        let logins = secrets(&[
            ("never", "pw\npasejo-fill: never"),
            ("exact", "pw\npasejo-fill: exact-host"),
        ]);
        for caller in [
            Caller::App,
            Caller::Web("https://example.com"),
            Caller::Web("https://login.example.com"),
            Caller::Web("https://example.org"),
        ] {
            for rp_id in ["example.com", "example.org", "com"] {
                let found = find_passkeys_for(&stored, &logins, "s", rp_id, caller, &[]);
                for name in stored.keys() {
                    assert_eq!(
                        select_for(&stored, &logins, rp_id, caller, name).is_some(),
                        found.iter().any(|found| &found.name == name),
                        "{name} for {rp_id} by {caller:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn lookalikes_name_stored_relying_parties_resembling_the_origin() {
        let stored = passkeys(&[
            ("example", "example.com", "AQ"),
            ("hidden", "github.com", "Ag"),
        ]);
        let logins = secrets(&[("hidden", "pw\npasejo-fill: never")]);
        assert_eq!(
            find_lookalikes(&stored, &logins, "https://examp1e.com"),
            ["example.com"]
        );
        assert!(find_lookalikes(&stored, &logins, "https://g1thub.com").is_empty());
        assert!(find_lookalikes(&stored, &logins, "not an origin").is_empty());
    }
}
