// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Finding a registered server or organization, signing its requests with
//! this device's key, and keeping its organization logs verified.

use std::fs;

use anyhow::{Context, Result};
use pasejo_client::session::session_valid;
use pasejo_client::transport::{DEFAULT_TIMEOUT, system_clock};
use pasejo_client::workload::{
    DEFAULT_TOKEN_COMMAND_TIMEOUT, TokenCommandError, run_token_command,
};
use pasejo_client::{Client, DeviceIdentity};
use pasejo_protocol::Id;
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::{Hash, unb64};
use pasejo_protocol::log::OrgLog;
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::models::configuration::{
    Configuration, OrgRegistration, ServerRegistration, WorkloadTokenSource,
};
use crate::remote::device::DeviceFiles;
use crate::remote::errors::Localize;
use crate::remote::notice;

/// A server URL as registrations store it.
pub fn normalize_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_owned()
}

/// The server registered under `url`, or the only one when `url` is
/// `None`.
///
/// # Errors
///
/// Fails for unknown URLs, and without a URL when none or several servers
/// are registered.
pub fn server<'a>(
    configuration: &'a Configuration,
    url: Option<&str>,
) -> Result<&'a ServerRegistration> {
    match url {
        Some(url) => {
            let url = normalize_url(url);
            configuration
                .servers
                .iter()
                .find(|server| server.url == url)
                .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_server(&url)))
        }
        None => match configuration.servers.as_slice() {
            [] => anyhow::bail!(i18n::error_remote_no_server()),
            [server] => Ok(server),
            _ => anyhow::bail!(i18n::error_remote_server_ambiguous()),
        },
    }
}

/// The organization named or identified by `org`, or the only one when
/// `org` is `None`, with the server it belongs to.
///
/// # Errors
///
/// Fails for unknown organizations, and without `org` when none or several
/// are registered.
pub fn org<'a>(
    configuration: &'a Configuration,
    org: Option<&str>,
) -> Result<(&'a ServerRegistration, &'a OrgRegistration)> {
    let all: Vec<(&ServerRegistration, &OrgRegistration)> = configuration
        .servers
        .iter()
        .flat_map(|server| server.orgs.iter().map(move |org| (server, org)))
        .collect();
    match org {
        Some(wanted) => {
            let matching: Vec<_> = all
                .iter()
                .filter(|(_, org)| org.id == wanted || org.name.eq_ignore_ascii_case(wanted))
                .collect();
            match matching.as_slice() {
                [] => anyhow::bail!(i18n::error_remote_unknown_org(wanted)),
                [found] => Ok(**found),
                _ => anyhow::bail!(i18n::error_remote_org_ambiguous(wanted)),
            }
        }
        None => match all.as_slice() {
            [] => anyhow::bail!(i18n::error_remote_no_org()),
            [found] => Ok(*found),
            _ => anyhow::bail!(i18n::error_remote_org_required()),
        },
    }
}

/// Parses an identifier from the configuration.
///
/// # Errors
///
/// Fails for malformed identifiers.
pub fn parse_id(text: &str) -> Result<Id> {
    text.parse::<Id>()
        .map_err(|_| anyhow::anyhow!(i18n::error_remote_invalid_id(text)))
}

/// Parses a base64url hash from the configuration.
///
/// # Errors
///
/// Fails for malformed hashes.
pub fn parse_hash(text: &str) -> Result<Hash> {
    unb64(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(Hash)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_invalid_id(text)))
}

/// A client for one registered server, signed in.
pub struct Remote {
    pub server: ServerRegistration,
    pub client: Client,
    pub files: DeviceFiles,
    /// Whether [`Remote::log`] names the pending devices of this device's
    /// user.
    announces: bool,
}

impl Remote {
    /// A client for `server` without a session.
    ///
    /// # Errors
    ///
    /// Fails when the device's signing key cannot be read, and when the
    /// key or the pinned checkpoint key is not a composite key.
    pub fn offline(server: &ServerRegistration) -> Result<Self> {
        Self::offline_as(server, ClientKind::Cli)
    }

    /// [`Self::offline`] for a program of `kind`.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::offline`].
    pub fn offline_as(server: &ServerRegistration, kind: ClientKind) -> Result<Self> {
        let id = parse_id(&server.device)?;
        server.pinned_checkpoint_key()?;
        let files = DeviceFiles::new(id)?;
        let device = DeviceIdentity {
            id,
            signer: files.signer()?,
            kind: DeviceKind::Age,
            recipient: server.recipient.clone(),
            label: server.label.clone(),
            protection: None,
            attestation: server.attestation.clone(),
        };
        Ok(Self {
            server: server.clone(),
            client: Client::new(&server.url, device, system_clock(), DEFAULT_TIMEOUT)
                .identify_as(kind)
                .key_exchange(&key_exchange(&server.url)),
            files,
            announces: notice::enabled(server, kind),
        })
    }

    /// A client for `server` with a valid session, renewed through the
    /// registered workload token when the stored one has expired.
    ///
    /// # Errors
    ///
    /// Fails when no valid session exists and none can be renewed.
    pub fn connect(server: &ServerRegistration) -> Result<Self> {
        Self::connect_as(server, ClientKind::Cli)
    }

    /// [`Self::connect`] for a program of `kind`.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::connect`].
    pub fn connect_as(server: &ServerRegistration, kind: ClientKind) -> Result<Self> {
        let mut remote = Self::offline_as(server, kind)?;
        let now = remote.client.now();
        match remote.files.session()? {
            Some(session) if session_valid(&session, now) => {
                remote.client.set_session(Some(session));
            }
            _ => {
                let Some(source) = server.workload_token_source()? else {
                    anyhow::bail!(i18n::error_remote_not_logged_in(&server.url));
                };
                remote.workload_login(source)?;
            }
        }
        Ok(remote)
    }

    /// Signs in with a workload token read from `source` and stores the
    /// session.
    ///
    /// # Errors
    ///
    /// Fails when no token can be read or the server refuses it.
    pub fn workload_login(&mut self, source: WorkloadTokenSource<'_>) -> Result<()> {
        let token = read_workload_token(source)?;
        let session = self.client.workload_login(token.trim(), None).localized()?;
        self.files.save_session(&session)
    }

    /// The verified membership log of `org`, extended from the local cache
    /// and stored back. Pending devices of this device's user are named on
    /// standard error when a check for them is due.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, or the log does not verify against
    /// the pinned genesis.
    pub fn log(&self, org: &OrgRegistration) -> Result<OrgLog> {
        let id = parse_id(&org.id)?;
        let pinned = parse_hash(&org.genesis)?;
        let known = self
            .files
            .cached_log(id)
            .ok()
            .flatten()
            .and_then(|entries| OrgLog::replay(entries).ok())
            .filter(|log| log.genesis_hash() == pinned);
        let log = self.client.fetch_log(id, known, Some(pinned)).localized()?;
        self.files.save_log(id, &log)?;
        if self.announces {
            notice::announce(self, &log);
        }
        Ok(log)
    }
}

/// The workload token `source` gives: the file's content or the command's
/// output.
///
/// # Errors
///
/// Fails when the file cannot be read or the command gives no token.
pub fn read_workload_token(source: WorkloadTokenSource<'_>) -> Result<Zeroizing<String>> {
    match source {
        WorkloadTokenSource::File(path) => {
            let display = path.display().to_string();
            Ok(Zeroizing::new(fs::read_to_string(path).with_context(
                || i18n::error_remote_workload_token_unreadable(&display),
            )?))
        }
        WorkloadTokenSource::Command(command) => {
            run_token_command(command, DEFAULT_TOKEN_COMMAND_TIMEOUT)
                .map_err(localize_token_command)
        }
    }
}

fn localize_token_command(error: TokenCommandError) -> anyhow::Error {
    let program = error.program().to_owned();
    let message = match &error {
        TokenCommandError::NoProgram => i18n::error_remote_workload_token_command_malformed(""),
        TokenCommandError::Spawn { .. } => {
            i18n::error_remote_workload_token_command_unstartable(&program)
        }
        TokenCommandError::Failed { status, .. } => status.code().map_or_else(
            || i18n::error_remote_workload_token_command_ended(&program),
            |code| i18n::error_remote_workload_token_command_failed(&program, &code.to_string()),
        ),
        TokenCommandError::TimedOut { timeout, .. } => {
            i18n::error_remote_workload_token_command_timed_out(
                &program,
                &timeout.as_secs().to_string(),
            )
        }
        TokenCommandError::Empty { .. } => {
            i18n::error_remote_workload_token_command_empty(&program)
        }
        TokenCommandError::NotText { .. } => {
            i18n::error_remote_workload_token_command_not_text(&program)
        }
    };
    match error {
        TokenCommandError::Spawn { source, .. } => anyhow::Error::new(source).context(message),
        _ => anyhow::anyhow!(message),
    }
}

/// Splits a workload token command line into the program and its
/// arguments, with shell quoting rules but without running a shell.
///
/// # Errors
///
/// Fails for unbalanced quotes and for a line naming no program.
pub fn split_workload_token_command(line: &str) -> Result<Vec<String>> {
    match shlex::split(line) {
        Some(command) if !command.is_empty() => Ok(command),
        _ => anyhow::bail!(i18n::error_remote_workload_token_command_malformed(line)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registration(url: &str, orgs: &[(&str, &str)]) -> ServerRegistration {
        ServerRegistration {
            url: url.into(),
            orgs: orgs
                .iter()
                .map(|(id, name)| OrgRegistration {
                    id: (*id).into(),
                    name: (*name).into(),
                    genesis: String::new(),
                })
                .collect(),
            ..ServerRegistration::default()
        }
    }

    fn configuration(servers: Vec<ServerRegistration>) -> Configuration {
        Configuration {
            servers,
            ..Configuration::default()
        }
    }

    #[test]
    fn urls_lose_surrounding_space_and_trailing_slashes() {
        assert_eq!(
            normalize_url(" https://pasejo.example/ "),
            "https://pasejo.example"
        );
        assert_eq!(
            normalize_url("https://pasejo.example//"),
            "https://pasejo.example"
        );
        assert_eq!(
            normalize_url("https://pasejo.example/sub"),
            "https://pasejo.example/sub"
        );
    }

    #[test]
    fn the_only_server_is_the_default_and_urls_select_among_several() {
        i18n::init_for_tests();
        let none = configuration(Vec::new());
        assert!(
            server(&none, None)
                .unwrap_err()
                .to_string()
                .contains("No server is registered")
        );

        let one = configuration(vec![registration("https://a.example", &[])]);
        assert_eq!(server(&one, None).unwrap().url, "https://a.example");
        assert_eq!(
            server(&one, Some("https://a.example/")).unwrap().url,
            "https://a.example"
        );

        let two = configuration(vec![
            registration("https://a.example", &[]),
            registration("https://b.example", &[]),
        ]);
        assert!(
            server(&two, None)
                .unwrap_err()
                .to_string()
                .contains("Several servers")
        );
        assert_eq!(
            server(&two, Some("https://b.example")).unwrap().url,
            "https://b.example"
        );
        let unknown = server(&two, Some("https://c.example"))
            .unwrap_err()
            .to_string();
        assert!(unknown.contains("https://c.example"), "{unknown}");
    }

    #[test]
    fn organizations_are_found_by_identifier_or_name() {
        i18n::init_for_tests();
        let a = "0123456789abcdef0123456789abcdef";
        let b = "fedcba9876543210fedcba9876543210";
        let c = "00112233445566778899aabbccddeeff";
        let config = configuration(vec![
            registration("https://a.example", &[(a, "Acme")]),
            registration("https://b.example", &[(b, "acme"), (c, "Other")]),
        ]);
        let (found_server, found) = org(&config, Some(c)).unwrap();
        assert_eq!(
            (found_server.url.as_str(), found.name.as_str()),
            ("https://b.example", "Other")
        );
        assert_eq!(org(&config, Some("OTHER")).unwrap().1.id, c);
        assert_eq!(org(&config, Some(a)).unwrap().0.url, "https://a.example");
        assert!(
            org(&config, Some("acme"))
                .unwrap_err()
                .to_string()
                .contains("Several organizations")
        );
        assert!(
            org(&config, Some("nope"))
                .unwrap_err()
                .to_string()
                .contains("'nope'")
        );
        assert!(
            org(&config, None)
                .unwrap_err()
                .to_string()
                .contains("--org")
        );

        let single = configuration(vec![registration("https://a.example", &[(a, "Acme")])]);
        assert_eq!(org(&single, None).unwrap().1.id, a);
        let empty = configuration(vec![registration("https://a.example", &[])]);
        assert!(
            org(&empty, None)
                .unwrap_err()
                .to_string()
                .contains("pasejo org create")
        );
    }

    #[test]
    fn identifiers_and_hashes_from_the_configuration_are_checked() {
        i18n::init_for_tests();
        let id = "0123456789abcdef0123456789abcdef";
        assert_eq!(parse_id(id).unwrap().to_string(), id);
        for bad in [
            "",
            "0123",
            "0123456789ABCDEF0123456789ABCDEFXX",
            "not hex at all, really not hex!",
        ] {
            assert!(
                parse_id(bad)
                    .unwrap_err()
                    .to_string()
                    .contains("not a valid identifier"),
                "{bad}"
            );
        }
        let hash = pasejo_protocol::encoding::b64(&[5; 32]);
        assert_eq!(parse_hash(&hash).unwrap().0, [5; 32]);
        assert!(parse_hash(&pasejo_protocol::encoding::b64(&[5; 31])).is_err());
        assert!(parse_hash("%%%").is_err());
    }

    #[test]
    fn token_command_lines_split_with_shell_quoting() {
        i18n::init_for_tests();
        assert_eq!(
            split_workload_token_command("ortie token --scope 'read write'").unwrap(),
            ["ortie", "token", "--scope", "read write"]
        );
        for bad in ["", "   ", "ortie 'unbalanced"] {
            assert!(
                split_workload_token_command(bad)
                    .unwrap_err()
                    .to_string()
                    .contains("names no program"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_registration_names_at_most_one_token_source() {
        i18n::init_for_tests();
        let mut server = registration("https://pasejo.example", &[]);
        assert!(!server.is_machine());
        assert_eq!(server.workload_token_source().unwrap(), None);
        server.workload_token_command = Some(vec!["ortie".into()]);
        assert!(server.is_machine());
        assert_eq!(
            server.workload_token_source().unwrap(),
            Some(WorkloadTokenSource::Command(&["ortie".to_owned()]))
        );
        server.workload_token = Some("token".into());
        let refused = server.workload_token_source().unwrap_err().to_string();
        assert!(refused.contains("https://pasejo.example"), "{refused}");
        assert!(refused.contains("both"), "{refused}");
    }

    #[cfg(unix)]
    #[test]
    fn a_token_command_gives_its_trimmed_output_or_a_localized_error() {
        i18n::init_for_tests();
        let command = ["sh", "-c", "printf ' header.payload.signature\\n'"].map(str::to_owned);
        assert_eq!(
            read_workload_token(WorkloadTokenSource::Command(&command))
                .unwrap()
                .as_str(),
            "header.payload.signature"
        );
        for (script, expected) in [
            ("exit 4", "failed with exit code 4"),
            ("kill -9 $$", "was ended by a signal"),
            ("true", "printed no token"),
            ("printf '\\377'", "not text"),
        ] {
            let command = ["sh", "-c", script].map(str::to_owned);
            let error = read_workload_token(WorkloadTokenSource::Command(&command))
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{script}: {error}");
            assert!(error.contains("sh"), "{script}: {error}");
        }
        let missing = ["/nonexistent/pasejo-token".to_owned()];
        let error = format!(
            "{:#}",
            read_workload_token(WorkloadTokenSource::Command(&missing)).unwrap_err()
        );
        assert!(error.contains("cannot be started"), "{error}");
        assert!(error.contains("/nonexistent/pasejo-token"), "{error}");
    }
}

/// The key exchanges a connection to the server at `url` accepts: the
/// hybrid group alone under `require_post_quantum_tls`, otherwise every
/// group, with a warning the first time a handshake with `url` settles on a
/// classic one.
#[must_use]
pub fn key_exchange(url: &str) -> pasejo_client::tls::KeyExchange {
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex, PoisonError};

    use pasejo_client::tls::KeyExchange;

    static WARNED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

    if crate::models::configuration::Configuration::cached()
        .ok()
        .and_then(|configuration| configuration.require_post_quantum_tls)
        .unwrap_or(crate::models::configuration::DEFAULT_REQUIRE_POST_QUANTUM_TLS)
    {
        return KeyExchange::PostQuantum;
    }
    let server = url.to_owned();
    KeyExchange::Observed(Arc::new(move |group| {
        let mut warned = WARNED.lock().unwrap_or_else(PoisonError::into_inner);
        if warned
            .get_or_insert_with(HashSet::new)
            .insert(server.clone())
        {
            crate::cli::i18n::remote_classic_key_exchange(&server, &format!("{group:?}"));
        }
    }))
}
