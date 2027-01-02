// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Finding a registered server or organization, signing its requests with
//! this device's key, and keeping its organization logs verified.

use std::fs;
use std::sync::Arc;

use anyhow::{Context, Result};
use pasejo_client::transport::{DEFAULT_TIMEOUT, Renewal, system_clock};
use pasejo_client::workload::{
    DEFAULT_TOKEN_COMMAND_TIMEOUT, TokenCommandError, run_token_command,
};
use pasejo_client::{Client, DeviceIdentity, Session};
use pasejo_protocol::api::{ClientKind, ErrorCode};
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::{Hash, unb64};
use pasejo_protocol::envelope::PublicKey;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::spiffe::audience::{Origin, audience};
use pasejo_protocol::{Id, Millis};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::models::configuration::{
    Configuration, OrgRegistration, ServerRegistration, SignIn, WorkloadTokenSource,
};
use crate::remote::device::{DeviceFiles, SessionFile};
use crate::remote::errors::{Localize, localize};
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

/// What a command does on a server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// It works in this organization.
    Org(Id),
    /// It concerns the account, whatever its organizations.
    Account,
}

/// A stored session with less time left is replaced before a command
/// starts.
const RENEWAL_MARGIN: Millis = 30_000;

/// What a stored session is worth to a command that starts.
#[derive(Debug)]
enum Stored {
    /// There is none, or it has ended.
    Missing,
    /// It ends soon and can be replaced.
    Ending,
    Valid(Session),
}

/// Judges the stored `session` at `now`, for a device that can sign in
/// without a person when `renewable`.
fn stored(session: Option<Session>, now: Millis, renewable: bool) -> Stored {
    match session {
        Some(session) if session.expires > now => {
            if renewable && session.expires - now < RENEWAL_MARGIN {
                Stored::Ending
            } else {
                Stored::Valid(session)
            }
        }
        _ => Stored::Missing,
    }
}

/// The organization a machine signs in to by its SPIFFE ID.
#[derive(Debug, Clone)]
struct Binding {
    org: Id,
    /// The audience the token must carry.
    audience: String,
}

/// A sign-in without a person.
#[derive(Debug, Clone)]
pub struct MachineSignIn {
    source: WorkloadTokenSource,
    binding: Option<Binding>,
}

impl MachineSignIn {
    /// Where the session is kept.
    fn file(&self) -> SessionFile {
        self.binding
            .as_ref()
            .map_or(SessionFile::Account, |binding| {
                SessionFile::Org(binding.org)
            })
    }

    /// Reads a token, signs `client`'s device in with it and keeps the
    /// session in `files`. The client itself keeps the session it has.
    fn session(&self, client: &Client, files: &DeviceFiles) -> Result<Session> {
        let binding = self.binding.as_ref();
        let token = read_workload_token(
            &self.source,
            binding.map(|binding| binding.audience.as_str()),
        )?;
        let session = client
            .workload_session(token.trim(), binding.map(|binding| binding.org))
            .map_err(|error| match binding {
                Some(binding) => refused_workload(error, &binding.audience),
                None => localize(error),
            })?;
        files.save_session(self.file(), &session)?;
        Ok(session)
    }

    /// This sign-in as what replaces a session the server refuses.
    fn renewal(self, files: DeviceFiles) -> Renewal {
        Arc::new(move |client| Ok(self.session(client, &files)?))
    }
}

/// Words the refusal of a token meant for one organization. The server does
/// not say which check of the token failed.
fn refused_workload(error: pasejo_client::Error, audience: &str) -> anyhow::Error {
    let message = match error.code() {
        Some(ErrorCode::Unauthorized) => i18n::error_remote_workload_refused(audience),
        Some(ErrorCode::Forbidden) => i18n::error_remote_workload_unbound(),
        _ => return localize(error),
    };
    anyhow::Error::new(error).context(message)
}

/// The audience of a JWT-SVID that signs the device holding `key` in to
/// `server`. It follows from the registration alone: a server that named its
/// own origin could ask for a token meant for another one.
///
/// # Errors
///
/// Fails when the registered address has no origin in the canonical form.
pub fn workload_audience(server: &ServerRegistration, key: &PublicKey) -> Result<String> {
    let url = server.public_origin.as_deref().unwrap_or(&server.url);
    let origin = Origin::of_url(url)
        .map_err(|_| anyhow::anyhow!(i18n::error_remote_workload_origin(url)))?;
    Ok(audience(&origin, key))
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

    /// A client for `server` with a valid session for `scope`. A machine
    /// signs in with its token when the stored session has ended or is about
    /// to, and again when the server refuses the session meanwhile.
    ///
    /// # Errors
    ///
    /// Fails when no valid session exists and none can be renewed, and when
    /// the device's sign-in does not reach `scope`.
    pub fn connect(server: &ServerRegistration, scope: Scope) -> Result<Self> {
        Self::connect_as(server, ClientKind::Cli, scope)
    }

    /// [`Self::connect`] for a program of `kind`.
    ///
    /// # Errors
    ///
    /// Fails like [`Self::connect`].
    pub fn connect_as(server: &ServerRegistration, kind: ClientKind, scope: Scope) -> Result<Self> {
        require_signed_in_before(server)?;
        let mut remote = Self::offline_as(server, kind)?;
        let Some(machine) = remote.machine_sign_in(scope)? else {
            let session = remote.files.session(SessionFile::Account)?;
            let Stored::Valid(session) = stored(session, remote.client.now(), false) else {
                anyhow::bail!(i18n::error_remote_not_logged_in(&server.url));
            };
            remote.client.set_session(Some(session));
            return Ok(remote);
        };
        let session = match remote.stored_session(&machine)? {
            Some(session) => session,
            None => machine.session(&remote.client, &remote.files)?,
        };
        remote.client.set_session(Some(session));
        remote.client = remote
            .client
            .renew_with(machine.renewal(remote.files.clone()));
        Ok(remote)
    }

    /// The stored session `machine` can go on with: its own, or the one of
    /// an emergency window.
    fn stored_session(&self, machine: &MachineSignIn) -> Result<Option<Session>> {
        for file in [machine.file(), SessionFile::Account] {
            let session = self.files.session(file)?;
            if let Stored::Valid(session) = stored(session, self.client.now(), true) {
                return Ok(Some(session));
            }
        }
        Ok(None)
    }

    /// How this device signs in for `scope` without a person, or `None`
    /// when it takes one.
    ///
    /// # Errors
    ///
    /// Fails like [`ServerRegistration::sign_in`], when a machine that signs
    /// in to organizations has no session for `scope`, and when the audience
    /// of its token cannot be named.
    pub fn machine_sign_in(&self, scope: Scope) -> Result<Option<MachineSignIn>> {
        let url = &self.server.url;
        let (source, orgs) = match self.server.sign_in()? {
            SignIn::Person => return Ok(None),
            SignIn::Machine(source) => {
                return Ok(Some(MachineSignIn {
                    source,
                    binding: None,
                }));
            }
            SignIn::Workload { source, orgs } => (source, orgs),
        };
        let Scope::Org(org) = scope else {
            anyhow::bail!(i18n::error_remote_workload_account(url));
        };
        if !orgs.contains(&org) {
            anyhow::bail!(i18n::error_remote_workload_org_unlisted(
                url,
                &org.to_string()
            ));
        }
        let audience = self.workload_audience()?;
        Ok(Some(MachineSignIn {
            source,
            binding: Some(Binding { org, audience }),
        }))
    }

    /// The audience a JWT-SVID must carry to sign this device in, as
    /// [`workload_audience`] names it.
    ///
    /// # Errors
    ///
    /// Fails like [`workload_audience`].
    pub fn workload_audience(&self) -> Result<String> {
        workload_audience(&self.server, &self.client.device.signer.public_key())
    }

    /// Signs in through `machine` and keeps the session.
    ///
    /// # Errors
    ///
    /// Fails when no token can be read or the server refuses it.
    pub fn sign_in(&mut self, machine: &MachineSignIn) -> Result<()> {
        let session = machine.session(&self.client, &self.files)?;
        self.client.set_session(Some(session));
        Ok(())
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

/// Refuses a machine that signs in to organizations and never did.
///
/// # Errors
///
/// Fails for such a registration, naming the command to run.
pub fn require_signed_in_before(server: &ServerRegistration) -> Result<()> {
    match server.workload_orgs.first() {
        Some(org) if server.never_signed_in() => {
            anyhow::bail!(i18n::error_remote_workload_not_signed_in(&server.url, org))
        }
        _ => Ok(()),
    }
}

/// The workload token `source` gives: the file's content, or the output of
/// the command, which is told the `audience` the token must carry.
///
/// # Errors
///
/// Fails when the file cannot be read or the command gives no token.
pub fn read_workload_token(
    source: &WorkloadTokenSource,
    audience: Option<&str>,
) -> Result<Zeroizing<String>> {
    match source {
        WorkloadTokenSource::File(path) => {
            let display = path.display().to_string();
            Ok(Zeroizing::new(fs::read_to_string(path).with_context(
                || i18n::error_remote_workload_token_unreadable(&display),
            )?))
        }
        WorkloadTokenSource::Command(command) => {
            run_token_command(command, audience, DEFAULT_TOKEN_COMMAND_TIMEOUT)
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
    fn a_stored_session_is_replaced_shortly_before_it_ends_if_it_can_be() {
        let now = 1_000_000;
        for (left, renewable, expected) in [
            (0, true, "missing"),
            (0, false, "missing"),
            (1, true, "ending"),
            (1, false, "valid"),
            (RENEWAL_MARGIN - 1, true, "ending"),
            (RENEWAL_MARGIN - 1, false, "valid"),
            (RENEWAL_MARGIN, true, "valid"),
            (RENEWAL_MARGIN + 1, true, "valid"),
        ] {
            let session = Session {
                token: Zeroizing::new("token".into()),
                expires: now + left,
                user: None,
            };
            let phase = match stored(Some(session), now, renewable) {
                Stored::Missing => "missing",
                Stored::Ending => "ending",
                Stored::Valid(_) => "valid",
            };
            assert_eq!(phase, expected, "{left} ms left, renewable: {renewable}");
        }
        assert!(matches!(stored(None, now, true), Stored::Missing));
    }

    #[test]
    fn the_audience_names_the_public_origin_and_the_key_of_the_device() {
        use pasejo_protocol::envelope::Signer as _;

        i18n::init_for_tests();
        let key = pasejo_protocol::composite::CompositeKey::generate().public_key();
        let mut server = registration("https://PASEJO.example:443/sub", &[]);
        let registered = workload_audience(&server, &key).unwrap();
        assert!(
            registered.starts_with("https://pasejo.example#pasejo-key-"),
            "{registered}"
        );
        server.public_origin = Some("https://public.example".into());
        let public = workload_audience(&server, &key).unwrap();
        assert!(public.starts_with("https://public.example#"), "{public}");
        assert_eq!(
            registered.split_once('#'),
            Some(("https://pasejo.example", public.split_once('#').unwrap().1))
        );
        server.public_origin = Some("https://user@public.example".into());
        let refused = workload_audience(&server, &key).unwrap_err().to_string();
        assert!(refused.contains("https://user@public.example"), "{refused}");
    }

    #[cfg(unix)]
    #[test]
    fn a_token_command_gives_its_trimmed_output_or_a_localized_error() {
        i18n::init_for_tests();
        let command = ["sh", "-c", "printf ' header.payload.signature\\n'"].map(str::to_owned);
        assert_eq!(
            read_workload_token(&WorkloadTokenSource::Command(command.to_vec()), None)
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
            let error = read_workload_token(&WorkloadTokenSource::Command(command.to_vec()), None)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{script}: {error}");
            assert!(error.contains("sh"), "{script}: {error}");
        }
        let missing = ["/nonexistent/pasejo-token".to_owned()];
        let error = format!(
            "{:#}",
            read_workload_token(&WorkloadTokenSource::Command(missing.to_vec()), None).unwrap_err()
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
