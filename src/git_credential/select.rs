// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which secret of a store answers a request of git.

use crate::browser::matcher::{Match, find_matches};
use crate::git_credential::protocol::Request;
use crate::models::password_store::PasswordStore;

/// The origin `request` names, as `<protocol>://<host>`.
///
/// `None` for a protocol other than `https` and `http`, and for a host that
/// is missing or carries more than a host and a port. The matcher reads the
/// scheme from the origin, so a request over plain text never receives a
/// credential stored for `https`.
#[must_use]
pub fn origin(request: &Request) -> Option<String> {
    let protocol = request
        .protocol
        .as_deref()
        .filter(|protocol| matches!(*protocol, "https" | "http"))?;
    let host = request.host.as_deref().filter(|host| {
        !host.is_empty()
            && !host.contains(|character: char| {
                matches!(character, '/' | '@' | '?' | '#' | '\\')
                    || character.is_whitespace()
                    || character.is_control()
            })
    })?;
    Some(format!("{protocol}://{host}"))
}

/// The outcome of looking for the one secret that answers a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Choice {
    /// No secret names the host, or none has the requested username.
    Nothing,
    /// The names of secrets that fit equally well.
    Several(Vec<String>),
    /// The secret asks for a confirmation nobody can give here.
    NeedsConfirmation(String),
    /// The secret to release.
    Release(String),
}

/// Chooses the secret of `store` that answers a request for `origin`.
///
/// Only a URL field naming the host itself counts: a registrable-domain or
/// name match would hand one host the password of another. With a
/// `username`, the secrets of that user are candidates, and without any,
/// those that name no user.
#[must_use]
pub fn choose(
    store: &PasswordStore,
    store_name: &str,
    origin: &str,
    username: Option<&str>,
    uri_keys: &[String],
    username_keys: &[String],
) -> Choice {
    let mut candidates: Vec<Match> =
        find_matches(store, store_name, origin, uri_keys, username_keys)
            .into_iter()
            .filter(|candidate| candidate.exact_host)
            .collect();
    if let Some(username) = username.filter(|username| !username.is_empty()) {
        let wanted = if candidates
            .iter()
            .any(|candidate| candidate.username == username)
        {
            username
        } else {
            ""
        };
        candidates.retain(|candidate| candidate.username == wanted);
    }
    if candidates.len() > 1 {
        return Choice::Several(
            candidates
                .into_iter()
                .map(|candidate| candidate.name)
                .collect(),
        );
    }
    match candidates.pop() {
        None => Choice::Nothing,
        Some(candidate) if candidate.confirm => Choice::NeedsConfirmation(candidate.name),
        Some(candidate) => Choice::Release(candidate.name),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::constants::{default_uri_keys, default_username_keys};

    fn request(protocol: &str, host: &str) -> Request {
        Request {
            protocol: Some(protocol.into()),
            host: Some(host.into()),
            username: None,
        }
    }

    fn pick(secrets: &[(&str, &str)], origin: &str, username: Option<&str>) -> Choice {
        let mut store = PasswordStore::default();
        store.secrets = secrets
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        choose(
            &store,
            "team",
            origin,
            username,
            &default_uri_keys(),
            &default_username_keys(),
        )
    }

    fn release(name: &str) -> Choice {
        Choice::Release(name.into())
    }

    #[test]
    fn web_protocols_give_an_origin() {
        for (protocol, host, expected) in [
            ("https", "example.com", "https://example.com"),
            ("http", "example.com", "http://example.com"),
            ("https", "example.com:8443", "https://example.com:8443"),
            ("https", "[::1]:8443", "https://[::1]:8443"),
        ] {
            assert_eq!(origin(&request(protocol, host)).as_deref(), Some(expected));
        }
    }

    #[test]
    fn other_protocols_give_none() {
        for protocol in ["smtp", "cert", "HTTPS", "ssh", ""] {
            assert_eq!(origin(&request(protocol, "example.com")), None);
        }
        assert_eq!(
            origin(&Request {
                host: Some("example.com".into()),
                ..Request::default()
            }),
            None
        );
    }

    #[test]
    fn hosts_carrying_more_than_a_host_give_none() {
        for host in [
            "",
            "example.com/a",
            "user@example.com",
            "example.com?a",
            "example.com#a",
            "example.com\\a",
            "exam ple.com",
            "example.com\r",
            "example.com\u{7}",
        ] {
            assert_eq!(origin(&request("https", host)), None, "{host:?}");
        }
        assert_eq!(
            origin(&Request {
                protocol: Some("https".into()),
                ..Request::default()
            }),
            None
        );
    }

    #[test]
    fn only_a_url_naming_the_host_itself_is_released() {
        let secrets = [("git", "pw\nurl: https://example.com")];
        assert_eq!(pick(&secrets, "https://example.com", None), release("git"));
        assert_eq!(
            pick(&secrets, "https://gitlab.example.com", None),
            Choice::Nothing
        );
        assert_eq!(
            pick(&[("example.com", "pw")], "https://example.com", None),
            Choice::Nothing
        );
    }

    #[test]
    fn the_port_is_ignored() {
        let secrets = [("git", "pw\nurl: https://example.com")];
        assert_eq!(
            pick(&secrets, "https://example.com:8443", None),
            release("git")
        );
    }

    #[test]
    fn plain_text_requests_get_only_plain_text_urls() {
        for url in ["https://example.com", "example.com"] {
            let value = format!("pw\nurl: {url}");
            assert_eq!(
                pick(&[("git", &value)], "http://example.com", None),
                Choice::Nothing
            );
        }
        assert_eq!(
            pick(
                &[("git", "pw\nurl: http://example.com")],
                "http://example.com",
                None
            ),
            release("git")
        );
    }

    #[test]
    fn a_username_selects_its_secret_before_one_without_a_username() {
        let secrets = [
            ("alice", "pw\nusername: alice\nurl: https://example.com"),
            ("bob", "pw\nusername: bob\nurl: https://example.com"),
            ("token", "pw\nurl: https://example.com"),
        ];
        let origin = "https://example.com";
        assert_eq!(pick(&secrets, origin, Some("bob")), release("bob"));
        assert_eq!(pick(&secrets, origin, Some("carol")), release("token"));
        assert_eq!(pick(&secrets[..2], origin, Some("carol")), Choice::Nothing);
        assert_eq!(
            pick(&secrets[..2], origin, None),
            Choice::Several(vec!["alice".into(), "bob".into()])
        );
    }

    #[test]
    fn several_secrets_of_one_user_release_none() {
        let value = "pw\nusername: alice\nurl: https://example.com";
        assert_eq!(
            pick(
                &[("a", value), ("b", value)],
                "https://example.com",
                Some("alice")
            ),
            Choice::Several(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn a_secret_asking_for_confirmation_is_named_but_not_released() {
        assert_eq!(
            pick(
                &[(
                    "git",
                    "pw\nurl: https://example.com\npasejo-confirm: always"
                )],
                "https://example.com",
                None
            ),
            Choice::NeedsConfirmation("git".into())
        );
    }

    #[test]
    fn a_secret_never_to_be_filled_does_not_match() {
        assert_eq!(
            pick(
                &[("git", "pw\nurl: https://example.com\npasejo-fill: never")],
                "https://example.com",
                None
            ),
            Choice::Nothing
        );
    }
}
