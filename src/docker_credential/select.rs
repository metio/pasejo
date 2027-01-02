// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which secret of a store answers for a registry.

use std::collections::{BTreeMap, BTreeSet};

use pasejo_match::parser;
use pasejo_match::policy::{FillPolicy, Policy, REGISTRY_FIELD};

use crate::docker_credential::registry::Registry;

/// The outcome of looking for the one secret that answers for a registry.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    /// No secret names the registry.
    NotFound,
    /// The names of secrets that all name the registry. A request carries
    /// no username to choose by.
    Several(Vec<String>),
    /// The secret asks for a confirmation nobody can give here.
    NeedsConfirmation(String),
    /// The secret names no user.
    NoUsername(String),
    /// The secret to release.
    Release(String),
}

/// Chooses the secret that answers for `registry`.
///
/// Only a `pasejo-registry` field counts. URL fields and names of secrets
/// say where a password is used in a browser, which is not where a registry
/// login may go.
#[must_use]
pub fn choose(
    secrets: &BTreeMap<String, String>,
    registry: &Registry,
    username_keys: &[String],
) -> Choice {
    let mut candidates: Vec<(&String, &String)> = secrets
        .iter()
        .filter(|(_, secret)| registries(secret).contains(registry))
        .collect();
    if candidates.len() > 1 {
        return Choice::Several(
            candidates
                .into_iter()
                .map(|(name, _)| name.clone())
                .collect(),
        );
    }
    let Some((name, secret)) = candidates.pop() else {
        return Choice::NotFound;
    };
    if Policy::from_secret(secret).confirm {
        Choice::NeedsConfirmation(name.clone())
    } else if username(secret, username_keys).is_none() {
        Choice::NoUsername(name.clone())
    } else {
        Choice::Release(name.clone())
    }
}

/// The username of every registry [`choose`] releases a secret for, by the
/// registry's server URL.
#[must_use]
pub fn list(
    secrets: &BTreeMap<String, String>,
    username_keys: &[String],
) -> BTreeMap<String, String> {
    let named: BTreeSet<Registry> = secrets
        .values()
        .flat_map(|secret| registries(secret))
        .collect();
    named
        .iter()
        .filter_map(|registry| {
            let Choice::Release(name) = choose(secrets, registry, username_keys) else {
                return None;
            };
            let username = username(secrets.get(&name)?, username_keys)?;
            Some((registry.server_url(), username))
        })
        .collect()
}

/// The registries `secret` opted in for: none without a readable
/// `pasejo-registry` field, and none when `pasejo-fill: never` takes the
/// secret out.
fn registries(secret: &str) -> BTreeSet<Registry> {
    let named: BTreeSet<Registry> = parser::fields(secret)
        .filter(|(key, _)| key.eq_ignore_ascii_case(REGISTRY_FIELD))
        .filter_map(|(_, value)| Registry::parse(value))
        .collect();
    if named.is_empty() || Policy::from_secret(secret).fill == FillPolicy::Never {
        return BTreeSet::new();
    }
    named
}

/// The username of `secret`, chosen among several username fields as the
/// browser matcher does.
#[must_use]
pub fn username(secret: &str, username_keys: &[String]) -> Option<String> {
    parser::parse_secret(secret, username_keys, &[])
        .fields
        .into_iter()
        .filter(|(key, _)| username_keys.contains(key))
        .map(|(_, value)| value)
        .next_back()
        .filter(|username| !username.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::constants::{default_uri_keys, default_username_keys};

    fn store(secrets: &[(&str, &str)]) -> BTreeMap<String, String> {
        secrets
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect()
    }

    fn pick(secrets: &[(&str, &str)], registry: &str) -> Choice {
        choose(
            &store(secrets),
            &Registry::parse(registry).unwrap(),
            &default_username_keys(),
        )
    }

    const LOGIN: &str = "hunter2\nusername: alice\npasejo-registry: registry.example.com";

    #[test]
    fn a_secret_that_names_the_registry_is_released() {
        assert_eq!(
            pick(&[("ci", LOGIN)], "https://registry.example.com/v2/"),
            Choice::Release("ci".into())
        );
    }

    #[test]
    fn a_secret_without_the_field_never_answers() {
        let secret = "hunter2\nusername: alice\nurl: https://registry.example.com";
        assert_eq!(
            pick(&[("registry.example.com", secret)], "registry.example.com"),
            Choice::NotFound
        );
        assert!(
            list(
                &store(&[("registry.example.com", secret)]),
                &default_username_keys()
            )
            .is_empty()
        );
    }

    #[test]
    fn another_host_or_port_gets_nothing() {
        for other in [
            "example.com",
            "sub.registry.example.com",
            "registry.example.com:5000",
        ] {
            assert_eq!(pick(&[("ci", LOGIN)], other), Choice::NotFound, "{other}");
        }
    }

    #[test]
    fn a_field_that_names_no_registry_opts_in_for_nothing() {
        let secret = "hunter2\nusername: alice\npasejo-registry: http://registry.example.com";
        assert_eq!(
            pick(&[("ci", secret)], "registry.example.com"),
            Choice::NotFound
        );
    }

    #[test]
    fn the_field_repeats_and_its_key_ignores_case() {
        let secret = "hunter2\nusername: alice\nPasejo-Registry: ghcr.io\npasejo-registry: quay.io";
        for registry in ["ghcr.io", "quay.io"] {
            assert_eq!(
                pick(&[("ci", secret)], registry),
                Choice::Release("ci".into()),
                "{registry}"
            );
        }
    }

    #[test]
    fn several_secrets_for_one_registry_are_named() {
        assert_eq!(
            pick(&[("a", LOGIN), ("b", LOGIN)], "registry.example.com"),
            Choice::Several(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn one_secret_naming_a_registry_twice_is_one_candidate() {
        let secret = "hunter2\nusername: alice\npasejo-registry: docker.io\npasejo-registry: index.docker.io";
        assert_eq!(
            pick(&[("hub", secret)], "https://index.docker.io/v1/"),
            Choice::Release("hub".into())
        );
    }

    #[test]
    fn fill_never_takes_a_secret_out_and_exact_host_does_not() {
        let never = format!("{LOGIN}\npasejo-fill: never");
        let exact = format!("{LOGIN}\npasejo-fill: exact-host");
        assert_eq!(
            pick(&[("a", &never), ("b", &exact)], "registry.example.com"),
            Choice::Release("b".into())
        );
        assert_eq!(
            pick(&[("a", &never)], "registry.example.com"),
            Choice::NotFound
        );
    }

    #[test]
    fn a_secret_asking_for_confirmation_is_refused() {
        let secret = format!("{LOGIN}\npasejo-confirm: always");
        assert_eq!(
            pick(&[("ci", &secret)], "registry.example.com"),
            Choice::NeedsConfirmation("ci".into())
        );
    }

    #[test]
    fn a_secret_without_a_username_is_refused() {
        for secret in [
            "hunter2\npasejo-registry: registry.example.com",
            "hunter2\nusername:  \npasejo-registry: registry.example.com",
        ] {
            assert_eq!(
                pick(&[("ci", secret)], "registry.example.com"),
                Choice::NoUsername("ci".into()),
                "{secret:?}"
            );
        }
    }

    #[test]
    fn the_username_is_the_one_the_browser_matcher_reports() {
        let secret = "hunter2\nusername:  alice \nemail: a@example.com\nurl: https://example.com";
        let keys = default_username_keys();
        let matches = pasejo_match::matcher::find_matches(
            &store(&[("a", secret)]),
            "team",
            "https://example.com",
            &default_uri_keys(),
            &keys,
        );
        assert_eq!(username(secret, &keys).unwrap(), matches[0].username);
        assert_eq!(
            username("hunter2\nusername: <token>", &keys).as_deref(),
            Some("<token>")
        );
    }

    #[test]
    fn list_holds_exactly_the_registries_get_answers() {
        let secrets = store(&[
            ("plain", LOGIN),
            (
                "hub",
                "a\nlogin: bob\npasejo-registry: docker.io\npasejo-registry: [::1]:5000",
            ),
            (
                "twice-1",
                "b\nusername: c\npasejo-registry: twice.example\npasejo-registry: once.example",
            ),
            (
                "twice-2",
                "b\nusername: d\npasejo-registry: twice.example:443",
            ),
            (
                "confirm",
                "b\nusername: e\npasejo-registry: confirm.example\npasejo-confirm: always",
            ),
            (
                "never",
                "b\nusername: f\npasejo-registry: never.example\npasejo-fill: never",
            ),
            ("anonymous", "b\npasejo-registry: anonymous.example"),
            ("web", "b\nusername: g\nurl: https://web.example"),
        ]);
        let keys = default_username_keys();
        let listed = list(&secrets, &keys);
        assert_eq!(
            listed,
            store(&[
                ("registry.example.com", "alice"),
                ("https://index.docker.io/v1/", "bob"),
                ("[::1]:5000", "bob"),
                ("once.example", "c"),
            ])
        );
        for (server_url, listed_username) in &listed {
            let registry = Registry::parse(server_url).unwrap();
            let Choice::Release(name) = choose(&secrets, &registry, &keys) else {
                panic!("{server_url} is listed and not answered");
            };
            assert_eq!(
                username(&secrets[&name], &keys).as_ref(),
                Some(listed_username)
            );
        }
        for server_url in [
            "twice.example",
            "confirm.example",
            "never.example",
            "anonymous.example",
            "web.example",
        ] {
            let registry = Registry::parse(server_url).unwrap();
            assert!(
                !matches!(choose(&secrets, &registry, &keys), Choice::Release(_)),
                "{server_url} is answered and not listed"
            );
        }
    }
}
