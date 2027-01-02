// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The bridge's configuration file.

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use anyhow::{Context, Result};
use pasejo_protocol::api::valid_tenant;
use pasejo_protocol::encoding::unb64;
use pasejo_protocol::{Hash, Id};
use serde::{Deserialize, Serialize};

use crate::access::{Access, Credentials};

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

const fn default_timeout() -> u64 {
    10
}

fn default_label() -> String {
    "pasejo-bridge".to_owned()
}

/// What names the machine the bridge signs in as.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignIn {
    /// The `[[workload]]` rules in the server's configuration.
    #[default]
    Rules,
    /// The organization's membership log, which binds the SPIFFE ID of a
    /// JWT-SVID to the machine.
    Binding,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// The address the API listens on.
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// The pasejo server's base URL.
    pub server: String,
    /// The organization whose stores the bridge serves.
    pub org: String,
    /// The organization's genesis hash, base64url, as `pasejo server status`
    /// shows it after `pasejo org join`.
    pub genesis: String,
    /// The device file written by `pasejo-bridge keygen`.
    pub device_file: PathBuf,
    /// The workload token the bridge signs in with, read again whenever the
    /// session expires or the server ends it: a projected service-account
    /// token with the audience `pasejo-server`, or a JWT-SVID with the
    /// audience `pasejo-bridge audience` prints. Exclusive with
    /// `workload_token_command`.
    #[serde(default)]
    pub workload_token_file: Option<PathBuf>,
    /// A command printing the workload token, the program followed by its
    /// arguments, run without a shell whenever the bridge signs in.
    /// Exclusive with `workload_token_file`.
    #[serde(default)]
    pub workload_token_command: Option<Vec<String>>,
    /// Whether the server's rules or the organization's binding of the
    /// token's SPIFFE ID sign the bridge in. The server is told which one,
    /// whatever the token holds.
    #[serde(default)]
    pub workload_sign_in: SignIn,
    /// The device label shown to approvers.
    #[serde(default = "default_label")]
    pub label: String,
    /// Seconds before a request to the server gives up.
    #[serde(default = "default_timeout")]
    pub timeout_seconds: u64,
    /// The bearer tokens callers present, each mapped to the tenant label
    /// the server records with its reads and to the stores it may read.
    #[serde(default)]
    pub credentials: Vec<Credential>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub tenant: String,
    /// Lowercase hex SHA-256 of the bearer token, as `pasejo-bridge
    /// credential` prints it.
    pub token_sha256: String,
    /// The stores this credential may read, each by identifier or label
    /// exactly as requests name it. Required and never empty: a credential
    /// reads nothing it does not list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stores: Option<Vec<String>>,
}

/// The `[[credentials]]` entry granting `tenant` the token with SHA-256
/// `hash` and `stores`, checked as [`Settings::parse`] checks it.
///
/// # Errors
///
/// Fails for a malformed tenant label and for stores [`Settings::parse`]
/// refuses.
pub fn credential_entry(tenant: &str, hash: &str, stores: &[String]) -> Result<String> {
    #[derive(Serialize)]
    struct Entry<'a> {
        credentials: [&'a Credential; 1],
    }
    if !valid_tenant(tenant) {
        anyhow::bail!(
            "a tenant label has 1 to {} ASCII letters, digits, '-', '.', '_' or '/'",
            pasejo_protocol::api::MAX_TENANT_LEN
        );
    }
    check_stores(tenant, Some(stores))?;
    let credential = Credential {
        tenant: tenant.to_owned(),
        token_sha256: hash.to_owned(),
        stores: Some(stores.to_vec()),
    };
    toml::to_string(&Entry {
        credentials: [&credential],
    })
    .context("cannot write the credential entry")
}

/// Where the bridge's workload token comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    File(PathBuf),
    Command(Vec<String>),
}

/// A checked configuration.
pub struct Settings {
    pub config: Config,
    pub token: TokenSource,
    pub org: Id,
    pub genesis: Hash,
    pub credentials: Credentials,
}

impl Settings {
    /// Reads and checks the configuration at `path`.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or does not check.
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("cannot read configuration {}", path.display()))?;
        Self::parse(&text)
    }

    /// Parses and checks a configuration.
    ///
    /// # Errors
    ///
    /// Fails for malformed TOML, identifiers, hashes, tenant labels or token
    /// hashes, for repeated tenants or tokens, when no credential is
    /// configured, and for a credential without stores or with a malformed
    /// or repeated store.
    pub fn parse(text: &str) -> Result<Self> {
        let config: Config = toml::from_str(text).context("malformed configuration")?;
        let org = Id::from_str(&config.org).context("malformed organization identifier")?;
        let genesis: [u8; 32] = unb64(&config.genesis)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .context("malformed genesis hash")?;
        let token = match (&config.workload_token_file, &config.workload_token_command) {
            (Some(file), None) => TokenSource::File(file.clone()),
            (None, Some(command)) if !command.is_empty() => TokenSource::Command(command.clone()),
            (None, Some(_)) => anyhow::bail!("workload_token_command names no program"),
            (Some(_), Some(_)) => anyhow::bail!(
                "the configuration names both workload_token_file and workload_token_command"
            ),
            (None, None) => anyhow::bail!(
                "the configuration names neither workload_token_file nor workload_token_command"
            ),
        };
        if config.credentials.is_empty() {
            anyhow::bail!("the configuration names no credentials, so no caller could read");
        }
        let mut tenants = BTreeSet::new();
        let mut hashes = BTreeSet::new();
        let mut credentials = Vec::with_capacity(config.credentials.len());
        for credential in &config.credentials {
            if !valid_tenant(&credential.tenant) {
                anyhow::bail!("malformed tenant label '{}'", credential.tenant);
            }
            let hash = parse_hex(&credential.token_sha256).with_context(|| {
                format!("malformed token hash for tenant '{}'", credential.tenant)
            })?;
            if !tenants.insert(credential.tenant.clone()) {
                anyhow::bail!("tenant '{}' appears twice", credential.tenant);
            }
            if !hashes.insert(hash) {
                anyhow::bail!("two tenants share one token");
            }
            let stores = check_stores(&credential.tenant, credential.stores.as_deref())?;
            credentials.push((hash, Access::new(credential.tenant.clone(), stores)));
        }
        Ok(Self {
            config,
            token,
            org,
            genesis: Hash(genesis),
            credentials: Credentials::new(credentials),
        })
    }
}

/// The allow list of `tenant`'s credential. A store appears once, is not
/// empty and holds no control character and no `/`, since a request names
/// it in one path segment.
fn check_stores(tenant: &str, stores: Option<&[String]>) -> Result<BTreeSet<String>> {
    let stores = match stores {
        Some(stores) if !stores.is_empty() => stores,
        _ => anyhow::bail!(
            "the credential of tenant '{tenant}' names no stores; list the stores it may read"
        ),
    };
    let mut allowed = BTreeSet::new();
    for store in stores {
        if store.is_empty() || store.contains('/') || store.chars().any(char::is_control) {
            anyhow::bail!("malformed store '{store}' for tenant '{tenant}'");
        }
        if !allowed.insert(store.clone()) {
            anyhow::bail!("store '{store}' appears twice for tenant '{tenant}'");
        }
    }
    Ok(allowed)
}

fn parse_hex(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 {
        return None;
    }
    let mut out = [0; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(text.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    text.bytes()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        .then_some(out)
}

/// Lowercase hex.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn config(credentials: &str) -> String {
        format!(
            "server = \"https://pasejo.example\"\norg = \"{}\"\ngenesis = \"{}\"\ndevice_file = \"/etc/pasejo/device.json\"\nworkload_token_file = \"/var/run/token\"\n{credentials}",
            Id::random(),
            pasejo_protocol::encoding::b64(&[7; 32]),
        )
    }

    fn credential(tenant: &str, hash: &str) -> String {
        format!(
            "[[credentials]]\ntenant = \"{tenant}\"\ntoken_sha256 = \"{hash}\"\nstores = [\"{tenant}-store\"]\n"
        )
    }

    fn credential_with(tenant: &str, hash: &str, stores: &str) -> String {
        format!("[[credentials]]\ntenant = \"{tenant}\"\ntoken_sha256 = \"{hash}\"\n{stores}")
    }

    #[test]
    fn a_complete_configuration_takes_defaults() {
        let hash = hex(&[1; 32]);
        let settings = Settings::parse(&config(&credential("team-a", &hash))).unwrap();
        assert_eq!(settings.config.listen, default_listen());
        assert_eq!(settings.config.timeout_seconds, 10);
        assert_eq!(settings.config.label, "pasejo-bridge");
        assert_eq!(settings.config.workload_sign_in, SignIn::Rules);
        assert_eq!(settings.genesis, Hash([7; 32]));
        assert_eq!(
            settings.credentials,
            Credentials::new(vec![(
                [1; 32],
                Access::new("team-a".to_owned(), ["team-a-store".to_owned()].into())
            )])
        );
        assert_eq!(settings.token, TokenSource::File("/var/run/token".into()));
    }

    #[test]
    fn a_token_command_replaces_the_token_file() {
        let text = config(&credential("team-a", &hex(&[1; 32]))).replace(
            "workload_token_file = \"/var/run/token\"",
            "workload_token_command = [\"ortie\", \"token\", \"--audience\", \"pasejo-server\"]",
        );
        let settings = Settings::parse(&text).unwrap();
        assert_eq!(
            settings.token,
            TokenSource::Command(
                ["ortie", "token", "--audience", "pasejo-server"]
                    .map(str::to_owned)
                    .to_vec()
            )
        );
    }

    #[test]
    fn the_configuration_names_the_sign_in() {
        let text = |value: &str| {
            format!(
                "workload_sign_in = {value}\n{}",
                config(&credential("team-a", &hex(&[1; 32])))
            )
        };
        for (value, sign_in) in [
            ("\"rules\"", SignIn::Rules),
            ("\"binding\"", SignIn::Binding),
        ] {
            let settings = Settings::parse(&text(value)).unwrap();
            assert_eq!(settings.config.workload_sign_in, sign_in);
        }
        for value in ["\"spiffe\"", "\"Binding\"", "\"\"", "true"] {
            assert!(Settings::parse(&text(value)).is_err(), "{value}");
        }
    }

    #[test]
    fn malformed_configurations_are_refused() {
        let good = hex(&[1; 32]);
        let other = hex(&[2; 32]);
        for (case, text) in [
            ("no credentials", config("")),
            ("bad tenant", config(&credential("team a", &good))),
            ("empty tenant", config(&credential("", &good))),
            ("short hash", config(&credential("a", "abcd"))),
            (
                "upper-case hash",
                config(&credential("a", &good.to_uppercase().replace('1', "A"))),
            ),
            ("non-hex hash", config(&credential("a", &"zz".repeat(32)))),
            (
                "repeated tenant",
                config(&(credential("a", &good) + &credential("a", &other))),
            ),
            (
                "shared token",
                config(&(credential("a", &good) + &credential("b", &good))),
            ),
            (
                "unknown key",
                config(&(credential("a", &good) + "colour = \"red\"\n")),
            ),
            (
                "no token source",
                config(&credential("a", &good)).replace("workload_token_file = \"/var/run/token\"\n", ""),
            ),
            (
                "two token sources",
                config(&credential("a", &good)).replace(
                    "workload_token_file = \"/var/run/token\"",
                    "workload_token_file = \"/var/run/token\"\nworkload_token_command = [\"ortie\"]",
                ),
            ),
            (
                "empty token command",
                config(&credential("a", &good)).replace(
                    "workload_token_file = \"/var/run/token\"",
                    "workload_token_command = []",
                ),
            ),
            (
                "bad org",
                config(&credential("a", &good)).replace("org = \"", "org = \"x"),
            ),
            ("no stores", config(&credential_with("a", &good, ""))),
            ("empty stores", config(&credential_with("a", &good, "stores = []\n"))),
            (
                "empty store",
                config(&credential_with("a", &good, "stores = [\"\"]\n")),
            ),
            (
                "store with a slash",
                config(&credential_with("a", &good, "stores = [\"a/b\"]\n")),
            ),
            (
                "store with a control character",
                config(&credential_with("a", &good, "stores = [\"a\\nb\"]\n")),
            ),
            (
                "repeated store",
                config(&credential_with("a", &good, "stores = [\"x\", \"x\"]\n")),
            ),
            (
                "bad genesis",
                config(&credential("a", &good)).replace("genesis = \"", "genesis = \"!"),
            ),
        ] {
            assert!(Settings::parse(&text).is_err(), "{case}");
        }
    }

    #[test]
    fn credential_entries_parse_back() {
        let hash = hex(&[3; 32]);
        let stores = ["prod".to_owned(), "it's \"odd\"".to_owned()];
        let entry = credential_entry("ns/team-a", &hash, &stores).unwrap();
        let settings = Settings::parse(&config(&entry)).unwrap();
        assert_eq!(
            settings.credentials,
            Credentials::new(vec![(
                [3; 32],
                Access::new("ns/team-a".to_owned(), stores.into_iter().collect())
            )])
        );
        assert!(credential_entry("team a", &hash, &["prod".to_owned()]).is_err());
        assert!(credential_entry("team-a", &hash, &[]).is_err());
        assert!(credential_entry("team-a", &hash, &["a/b".to_owned()]).is_err());
    }

    #[test]
    fn hex_round_trips() {
        let bytes: [u8; 32] = std::array::from_fn(|index| u8::try_from(index * 7).unwrap());
        assert_eq!(parse_hex(&hex(&bytes)), Some(bytes));
    }
}
