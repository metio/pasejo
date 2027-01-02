// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The name of a registry, as a client requests it and as a secret states
//! it.

use url::{Host, Url};

/// Every name of Docker Hub.
const DOCKER_HUB: [&str; 3] = ["docker.io", "index.docker.io", "registry-1.docker.io"];

/// The key docker uses for Docker Hub, whatever name the image has.
const DOCKER_HUB_SERVER_URL: &str = "https://index.docker.io/v1/";

/// The paths under which docker keeps the tokens of its browser login
/// beside the Docker Hub login. A password is no answer for them.
const DOCKER_HUB_TOKENS: [&str; 2] = ["/v1/access-token", "/v1/refresh-token"];

const HTTPS_PORT: u16 = 443;

/// A registry, named by host and port. Two spellings of one registry are
/// equal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Registry {
    host: Host<String>,
    port: u16,
}

impl Registry {
    /// Reads `<host>[:<port>]`, with an optional `https://` in front and a
    /// path behind, which is dropped. `None` for everything else: other
    /// schemes, user information, a query, and text a URL parser would have
    /// to repair.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.contains(|character: char| {
            matches!(character, '\\' | '@' | '?' | '#')
                || character.is_whitespace()
                || character.is_control()
        }) {
            return None;
        }
        let rest = match text.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => rest,
            Some(_) => return None,
            None => text,
        };
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.is_empty() || authority.ends_with(':') {
            return None;
        }
        let url = Url::parse(&format!("https://{rest}")).ok()?;
        let port = url.port().unwrap_or(HTTPS_PORT);
        let host = match url.host()? {
            Host::Domain(domain) => {
                let domain = domain.strip_suffix('.').unwrap_or(domain);
                if domain.is_empty() || domain.ends_with('.') {
                    return None;
                }
                Host::Domain(domain.to_owned())
            }
            Host::Ipv4(address) => Host::Ipv4(address),
            Host::Ipv6(address) => Host::Ipv6(address),
        };
        let registry = Self { host, port };
        if !registry.names_docker_hub() {
            return Some(registry);
        }
        if DOCKER_HUB_TOKENS.contains(&url.path().trim_end_matches('/')) {
            return None;
        }
        Some(Self {
            host: Host::Domain(DOCKER_HUB[0].to_owned()),
            port,
        })
    }

    fn names_docker_hub(&self) -> bool {
        self.port == HTTPS_PORT
            && matches!(&self.host, Host::Domain(domain) if DOCKER_HUB.contains(&domain.as_str()))
    }

    /// The key a client looks this registry up by.
    #[must_use]
    pub fn server_url(&self) -> String {
        if self.names_docker_hub() {
            DOCKER_HUB_SERVER_URL.to_owned()
        } else if self.port == HTTPS_PORT {
            self.host.to_string()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry(text: &str) -> Registry {
        Registry::parse(text).unwrap_or_else(|| panic!("{text} names a registry"))
    }

    /// Spellings of one registry per line, with the key `list` prints.
    const SPELLINGS: [(&str, &[&str]); 10] = [
        (
            "registry.example.com",
            &[
                "registry.example.com",
                " Registry.Example.COM ",
                "registry.example.com:443",
                "registry.example.com.",
                "https://registry.example.com",
                "HTTPS://registry.example.com/",
                "registry.example.com/team/image",
                "https://registry.example.com:443/v2/",
            ],
        ),
        (
            "registry.example.com:5000",
            &[
                "registry.example.com:5000",
                "https://registry.example.com:5000/v2/",
            ],
        ),
        ("registry.example.com:6000", &["registry.example.com:6000"]),
        ("registry.example.com:80", &["registry.example.com:80"]),
        ("example.com", &["example.com"]),
        (
            "xn--bcher-kva.example",
            &["bücher.example", "BÜCHER.example", "xn--bcher-kva.example"],
        ),
        ("localhost:5000", &["localhost:5000"]),
        ("[::1]", &["[::1]", "[0:0:0:0:0:0:0:1]:443"]),
        ("[::1]:5000", &["[::1]:5000", "https://[::1]:5000/v2/"]),
        (
            "https://index.docker.io/v1/",
            &[
                "docker.io",
                "index.docker.io",
                "registry-1.docker.io",
                "https://index.docker.io/v1/",
                "https://index.docker.io/v1",
                "docker.io/library/alpine",
            ],
        ),
    ];

    #[test]
    fn spellings_of_one_registry_are_equal_and_different_registries_are_not() {
        for (key, spellings) in SPELLINGS {
            for spelling in spellings {
                assert_eq!(registry(spelling), registry(key), "{spelling}");
            }
            for (other, _) in SPELLINGS {
                assert_eq!(registry(other) == registry(key), other == key, "{other}");
            }
        }
    }

    #[test]
    fn the_server_url_names_the_registry_it_came_from() {
        for (key, spellings) in SPELLINGS {
            for spelling in spellings {
                let server_url = registry(spelling).server_url();
                assert_eq!(server_url, key, "{spelling}");
                assert_eq!(registry(&server_url), registry(spelling));
            }
        }
    }

    #[test]
    fn docker_hub_is_a_registry_on_the_https_port_only() {
        let other = registry("docker.io:5000");
        assert_ne!(other, registry("docker.io"));
        assert_eq!(other.server_url(), "docker.io:5000");
        assert_ne!(registry("hub.docker.io"), registry("docker.io"));
    }

    #[test]
    fn the_token_keys_of_docker_hub_name_no_registry() {
        for key in [
            "https://index.docker.io/v1/access-token",
            "https://index.docker.io/v1/refresh-token",
            "https://index.docker.io/v1/access-token/",
            "index.docker.io/v1/refresh-token",
        ] {
            assert_eq!(Registry::parse(key), None, "{key}");
        }
        assert_eq!(
            registry("https://registry.example.com/v1/access-token"),
            registry("registry.example.com")
        );
    }

    #[test]
    fn text_that_is_no_registry_is_refused() {
        for text in [
            "",
            "  ",
            "https://",
            "https:///registry.example.com",
            "http://registry.example.com",
            "ftp://registry.example.com",
            "https://https://registry.example.com",
            "https:registry.example.com",
            "alice@registry.example.com",
            "https://alice:hunter2@registry.example.com",
            "registry.example.com?a=b",
            "registry.example.com#a",
            "registry.example.com\\a",
            "registry.example.com other.example.com",
            "registry.\texample.com",
            "registry.example.com:",
            "registry.example.com:port",
            "registry.example.com:65536",
            "registry.example.com..",
            ".",
            "[::1",
            "::1",
        ] {
            assert_eq!(Registry::parse(text), None, "{text:?}");
        }
    }
}
