// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo server`: registering this installation as a device of a server,
//! signing in and out.

use std::fs;
use std::path::{Path, PathBuf, absolute};
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use pasejo_client::session::{Poll, session_valid};
use pasejo_protocol::Id;
use pasejo_protocol::api::Me;
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::org_fingerprint;

use crate::cli::i18n;
use crate::commands::org::user_label;
use crate::models::cli::{ServerCommands, ServerKeysArgs, ServerLoginArgs, ServerLogoutArgs};
use crate::models::configuration::{CheckpointPin, Configuration, ServerRegistration};
use crate::recipients::protection;
use crate::remote::connect::{
    self, Remote, normalize_url, parse_hash, split_workload_token_command,
};
use crate::remote::device::DeviceFiles;
use crate::remote::errors::Localize;
use crate::remote::onboarding;

pub fn dispatch(command: &ServerCommands, configuration: &Configuration) -> Result<()> {
    match command {
        ServerCommands::Login(args) => login(configuration, args),
        ServerCommands::Logout(args) => logout(configuration, args),
        ServerCommands::Status => status(configuration),
        ServerCommands::Keys(args) => keys(configuration, args),
    }
}

/// `pasejo server keys`: records a new recipient for this device in every
/// organization of the server with a `device.keys` entry the device signs
/// itself, then keeps it in the configuration. Stores whose keys the device
/// holds get a new epoch once their pending actions run.
///
/// The attestation is checked before any server is contacted, and every
/// organization's log before the first one is changed, so keys one of them
/// refuses change no organization.
fn keys(configuration: &Configuration, args: &ServerKeysArgs) -> Result<()> {
    let recipient = match &args.recipient {
        Some(recipient) => recipient.clone(),
        None => derive_recipient(configuration)?,
    };
    crate::remote::funnel::validate_recipient(&recipient)?;
    let attestation = attestation(
        args.attestation.as_deref(),
        args.attestation_from_yubikey,
        &recipient,
    )?;
    protection::require_post_quantum(
        &recipient,
        args.allow_classic,
        i18n::error_classic_device_recipient_needs_allow_classic,
    )?;
    let server = connect::server(configuration, args.url.as_deref())?;
    let url = server.url.clone();
    let mut changes = Vec::new();
    for org in &server.orgs {
        let context = crate::commands::org::OrgContext::open(configuration, Some(&org.id))?;
        let device = context.remote.client.device.id;
        let current = context
            .log
            .state()
            .active_device(device)
            .map(|record| record.recipient.clone());
        if current.as_deref() == Some(recipient.as_str()) {
            continue;
        }
        context
            .remote
            .client
            .try_keys(&context.log, &recipient, attestation.clone())
            .localized()
            .with_context(|| i18n::error_remote_device_keys_refused(&org.name))?;
        changes.push((org, context));
    }
    for (org, mut context) in changes {
        let mut log = context.log.clone();
        context
            .remote
            .client
            .change_keys(&mut log, &recipient, attestation.clone())
            .localized()?;
        context.remote.files.save_log(context.id(), &log)?;
        i18n::remote_device_keys_changed(&org.name);
    }
    let mut configuration = configuration.clone();
    if let Some(registration) = configuration
        .servers
        .iter_mut()
        .find(|registration| registration.url == url)
    {
        // An attestation covers one recipient, so only an unchanged one
        // keeps what the registration holds.
        if attestation.is_some() || registration.recipient != recipient {
            registration.attestation = attestation;
        }
        registration.recipient = recipient;
    }
    configuration.save_configuration()
}

/// The label a device gets when none is given: the host name.
fn default_label() -> String {
    ["HOSTNAME", "COMPUTERNAME"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .or_else(|| {
            fs::read_to_string("/etc/hostname")
                .ok()
                .map(|text| text.trim().to_owned())
                .filter(|value| !value.is_empty())
        })
        .unwrap_or_else(|| "pasejo".to_owned())
}

/// The recipient of the first global identity whose public half pasejo can
/// derive: a post-quantum or X25519 identity, or an SSH key with a `.pub`
/// file beside it.
fn derive_recipient(configuration: &Configuration) -> Result<String> {
    for identity in &configuration.identities {
        if let Some(recipient) = recipient_of(&identity.file) {
            return Ok(recipient);
        }
    }
    anyhow::bail!(i18n::error_remote_recipient_required())
}

#[allow(deprecated)] // Classic identities still name a device recipient.
fn recipient_of(path: &Path) -> Option<String> {
    let text = zeroize::Zeroizing::new(fs::read_to_string(path).ok()?);
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("AGE-SECRET-KEY-PQ-")
            && let Ok(identity) = line.parse::<age::pq::Identity>()
        {
            return Some(identity.to_public().to_string());
        }
        if line.starts_with("AGE-SECRET-KEY-")
            && let Ok(identity) = line.parse::<age::x25519::Identity>()
        {
            return Some(identity.to_public().to_string());
        }
    }
    let mut public = path.as_os_str().to_owned();
    public.push(".pub");
    let line = fs::read_to_string(PathBuf::from(public)).ok()?;
    let recipient = line
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    recipient
        .parse::<age::ssh::Recipient>()
        .ok()
        .map(|_| recipient)
}

/// The attestation of the device's `recipient` a command asks for: recorded
/// from a YubiKey, read from `file`, or none.
fn attestation(
    file: Option<&Path>,
    from_yubikey: bool,
    recipient: &str,
) -> Result<Option<DeviceAttestation>> {
    if from_yubikey {
        return crate::remote::yubikey::record(recipient).map(Some);
    }
    file.map(|path| crate::remote::attestation::read(path, recipient))
        .transpose()
}

fn login(configuration: &Configuration, args: &ServerLoginArgs) -> Result<()> {
    if args.emergency {
        return emergency_login(configuration, &args.url);
    }
    let url = normalize_url(&args.url);
    let mut configuration = configuration.clone();
    let workload_token = args
        .workload_token
        .as_ref()
        .map(|path| absolute(path).context(i18n::error_could_not_resolve_store_path()))
        .transpose()?;
    let workload_token_command = args
        .workload_token_command
        .as_deref()
        .map(split_workload_token_command)
        .transpose()?;
    let index = if let Some(index) = configuration
        .servers
        .iter()
        .position(|server| server.url == url)
    {
        if workload_token.is_some() || workload_token_command.is_some() {
            let server = &mut configuration.servers[index];
            server.workload_token.clone_from(&workload_token);
            server
                .workload_token_command
                .clone_from(&workload_token_command);
        }
        if let Some(attestation) = attestation(
            args.attestation.as_deref(),
            args.attestation_from_yubikey,
            &configuration.servers[index].recipient,
        )? {
            configuration.servers[index].attestation = Some(attestation);
        }
        index
    } else {
        let recipient = match &args.recipient {
            Some(recipient) => recipient.clone(),
            None => derive_recipient(&configuration)?,
        };
        crate::remote::funnel::validate_recipient(&recipient)?;
        let attestation = attestation(
            args.attestation.as_deref(),
            args.attestation_from_yubikey,
            &recipient,
        )?;
        protection::require_post_quantum(
            &recipient,
            args.allow_classic,
            i18n::error_classic_device_recipient_needs_allow_classic,
        )?;
        let device = Id::random();
        DeviceFiles::new(device)?.create_signing_key()?;
        configuration.servers.push(ServerRegistration {
            url: url.clone(),
            device: device.to_string(),
            label: args.label.clone().unwrap_or_else(default_label),
            recipient,
            checkpoint_key: None,
            workload_token,
            workload_token_command,
            orgs: Vec::new(),
            attestation,
        });
        configuration.servers.len() - 1
    };
    let mut remote = Remote::offline(&configuration.servers[index])?;
    let info = remote.client.server_info().localized()?;
    let registration = &mut configuration.servers[index];
    match registration.pinned_checkpoint_key()? {
        None => registration.checkpoint_key = Some(CheckpointPin::Key(info.checkpoint_key)),
        Some(pinned) if *pinned == info.checkpoint_key => {}
        Some(_) => anyhow::bail!(i18n::error_remote_checkpoint_key_changed(&url)),
    }
    if let Some(source) = registration.workload_token_source()? {
        remote.workload_login(source)?;
    } else {
        device_login(&mut remote)?;
    }
    let me = remote.client.me().localized()?;
    configuration.save_configuration()?;
    i18n::remote_logged_in(&url, &account_label(&me));
    onboarding::print(&onboarding::steps(
        &me,
        info.checkout,
        &configuration.servers[index],
    ));
    Ok(())
}

/// The signed-in account as the CLI names it.
pub fn account_label(me: &Me) -> String {
    user_label(me.user, &me.name, &me.email, me.machine)
}

/// Signs an already registered device in while the server's emergency
/// window is open. The device proves itself with its signing key, so no
/// identity provider is involved and no new device can be created.
fn emergency_login(configuration: &Configuration, url: &str) -> Result<()> {
    let url = normalize_url(url);
    let server = configuration
        .servers
        .iter()
        .find(|server| server.url == url)
        .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_emergency_unregistered(&url)))?;
    let mut remote = Remote::offline(server)?;
    let info = remote.client.server_info().localized()?;
    if server.pinned_checkpoint_key()? != Some(&info.checkpoint_key) {
        anyhow::bail!(i18n::error_remote_checkpoint_key_changed(&url));
    }
    let session = remote.client.emergency_login().localized()?;
    remote.files.save_session(&session)?;
    let me = remote.client.me().localized()?;
    i18n::remote_emergency_logged_in(
        &url,
        &account_label(&me),
        &crate::commands::audit::rfc3339(session.expires),
    );
    Ok(())
}

/// Signs in through the device authorization grant: the user approves this
/// device in a browser while the client polls.
fn device_login(remote: &mut Remote) -> Result<()> {
    let authorization = remote.client.start_login().localized()?;
    i18n::remote_login_visit(
        &authorization.verification_uri_complete,
        &authorization.user_code,
    );
    i18n::remote_login_key_fingerprint(&remote.client.device.key_fingerprint());
    let mut interval = authorization.interval.max(1);
    let deadline = remote.client.now() + authorization.expires_in * 1000;
    loop {
        thread::sleep(Duration::from_secs(interval));
        match remote.client.poll_login(&authorization).localized()? {
            Poll::Pending => {}
            Poll::SlowDown => interval += 5,
            Poll::Done(session) => return remote.files.save_session(&session),
        }
        if remote.client.now() > deadline {
            anyhow::bail!(i18n::error_remote_login_expired());
        }
    }
}

fn logout(configuration: &Configuration, args: &ServerLogoutArgs) -> Result<()> {
    let server = connect::server(configuration, args.url.as_deref())?.clone();
    let files = match Remote::offline(&server) {
        Ok(mut remote) => {
            if let Some(session) = remote.files.session()?
                && session_valid(&session, remote.client.now())
            {
                remote.client.set_session(Some(session));
                // The session ends locally whether or not the server answers.
                let _ = remote.client.logout();
            }
            remote.files.clear_session()?;
            remote.files
        }
        // A registration whose keys this release cannot use can still be
        // forgotten, which is how such a device is registered again.
        Err(_) if args.forget => DeviceFiles::new(connect::parse_id(&server.device)?)?,
        Err(error) => return Err(error),
    };
    if args.forget {
        let mut configuration = configuration.clone();
        configuration
            .servers
            .retain(|registered| registered.url != server.url);
        configuration.save_configuration()?;
        files.remove()?;
    }
    i18n::remote_logged_out(&server.url);
    Ok(())
}

/// The server's account page, where passkeys and recovery codes are managed.
fn account_page_url(server_url: &str) -> String {
    format!("{}/auth/account", server_url.trim_end_matches('/'))
}

fn status(configuration: &Configuration) -> Result<()> {
    if configuration.servers.is_empty() {
        i18n::remote_no_servers();
    }
    for server in &configuration.servers {
        let remote = Remote::offline(server)?;
        let session = remote
            .files
            .session()?
            .filter(|session| session_valid(session, remote.client.now()));
        i18n::remote_status_server(
            &server.url,
            &server.label,
            &server.device,
            &remote.client.device.fingerprint(),
            if session.is_some() { "yes" } else { "no" },
        );
        i18n::remote_status_account(&account_page_url(&server.url));
        for org in &server.orgs {
            i18n::remote_status_org(
                &org.name,
                &org.id,
                &org_fingerprint(&parse_hash(&org.genesis)?),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod account_page_tests {
    use super::account_page_url;

    #[test]
    fn account_page_url_ignores_a_trailing_slash() {
        assert_eq!(
            account_page_url("https://pasejo.example"),
            "https://pasejo.example/auth/account"
        );
        assert_eq!(
            account_page_url("https://pasejo.example/"),
            "https://pasejo.example/auth/account"
        );
    }
}
