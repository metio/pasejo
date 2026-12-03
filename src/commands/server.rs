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
use pasejo_protocol::attestation::DeviceAttestation;
use pasejo_protocol::device::org_fingerprint;
use pasejo_protocol::encoding::b64;

use crate::cli::i18n;
use crate::models::cli::{ServerCommands, ServerKeysArgs, ServerLoginArgs, ServerLogoutArgs};
use crate::models::configuration::{Configuration, ServerRegistration};
use crate::remote::connect::{
    self, Remote, normalize_url, parse_hash, split_workload_token_command,
};
use crate::remote::device::DeviceFiles;
use crate::remote::errors::Localize;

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
fn keys(configuration: &Configuration, args: &ServerKeysArgs) -> Result<()> {
    let recipient = match &args.recipient {
        Some(recipient) => recipient.clone(),
        None => derive_recipient(configuration)?,
    };
    crate::remote::funnel::validate_recipient(&recipient)?;
    let server = connect::server(configuration, args.url.as_deref())?;
    let url = server.url.clone();
    for org in &server.orgs {
        let mut context = crate::commands::org::OrgContext::open(configuration, Some(&org.id))?;
        let device = context.remote.client.device.id;
        let current = context
            .log
            .state()
            .active_device(device)
            .map(|record| record.recipient.clone());
        if current.as_deref() == Some(recipient.as_str()) {
            continue;
        }
        let mut log = context.log.clone();
        context
            .remote
            .client
            .change_keys(&mut log, &recipient, None)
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
        registration.recipient = recipient;
        registration.attestation = None;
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

/// The attestation `args` ask for, of the device's `recipient`: recorded
/// from a YubiKey, read from a file, or none.
fn attestation(args: &ServerLoginArgs, recipient: &str) -> Result<Option<DeviceAttestation>> {
    if args.attestation_from_yubikey {
        return crate::remote::yubikey::record(recipient).map(Some);
    }
    args.attestation
        .as_deref()
        .map(|path| crate::remote::attestation::read(path, recipient))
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
        if let Some(attestation) = attestation(args, &configuration.servers[index].recipient)? {
            configuration.servers[index].attestation = Some(attestation);
        }
        index
    } else {
        let recipient = match &args.recipient {
            Some(recipient) => recipient.clone(),
            None => derive_recipient(&configuration)?,
        };
        crate::remote::funnel::validate_recipient(&recipient)?;
        let attestation = attestation(args, &recipient)?;
        let device = Id::random();
        DeviceFiles::new(device)?.create_signing_key()?;
        configuration.servers.push(ServerRegistration {
            url: url.clone(),
            device: device.to_string(),
            label: args.label.clone().unwrap_or_else(default_label),
            recipient,
            checkpoint_key: String::new(),
            checkpoint_ml_dsa_key: None,
            workload_token,
            workload_token_command,
            orgs: Vec::new(),
            attestation,
        });
        configuration.servers.len() - 1
    };
    let mut remote = Remote::offline(&configuration.servers[index])?;
    let info = remote.client.server_info().localized()?;
    let key = b64(&info.checkpoint_key.0);
    let registration = &mut configuration.servers[index];
    if registration.checkpoint_key.is_empty() {
        registration.checkpoint_key = key;
    } else if registration.checkpoint_key != key {
        anyhow::bail!(i18n::error_remote_checkpoint_key_changed(&url));
    }
    pin_checkpoint_ml_dsa_key(registration, &info, &url)?;
    if let Some(source) = registration.workload_token_source()? {
        remote.workload_login(source)?;
    } else {
        device_login(&mut remote)?;
    }
    let me = remote.client.me().localized()?;
    configuration.save_configuration()?;
    i18n::remote_logged_in(&url, &me.email);
    Ok(())
}

/// Pins the ML-DSA-65 half of the server's checkpoint key once the pinned
/// Ed25519 half endorsed it, and refuses a server whose endorsed half
/// differs from the pinned one or that no longer offers one.
///
/// # Errors
///
/// Fails when the endorsement does not verify or the half changed.
pub fn pin_checkpoint_ml_dsa_key(
    registration: &mut ServerRegistration,
    info: &pasejo_protocol::api::ServerInfo,
    url: &str,
) -> Result<()> {
    let offered = match &info.checkpoint_endorsement {
        Some(endorsement) => Some(
            endorsement
                .verify(&info.checkpoint_key.0)
                .map_err(|_| anyhow::anyhow!(i18n::error_remote_checkpoint_key_changed(url)))?,
        ),
        None => None,
    };
    let offered = offered.and_then(|keys| keys.ml_dsa).map(|key| b64(&key.0));
    match (&registration.checkpoint_ml_dsa_key, offered) {
        (None, offered) => registration.checkpoint_ml_dsa_key = offered,
        (Some(pinned), Some(offered)) if *pinned == offered => {}
        (Some(_), _) => anyhow::bail!(i18n::error_remote_checkpoint_key_changed(url)),
    }
    Ok(())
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
    if server.checkpoint_key != b64(&info.checkpoint_key.0) {
        anyhow::bail!(i18n::error_remote_checkpoint_key_changed(&url));
    }
    pin_checkpoint_ml_dsa_key(&mut server.clone(), &info, &url)?;
    let session = remote.client.emergency_login().localized()?;
    remote.files.save_session(&session)?;
    let me = remote.client.me().localized()?;
    i18n::remote_emergency_logged_in(
        &url,
        &me.email,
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
    i18n::remote_device_fingerprint(&remote.client.device.fingerprint());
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
    let mut remote = Remote::offline(&server)?;
    if let Some(session) = remote.files.session()?
        && session_valid(&session, remote.client.now())
    {
        remote.client.set_session(Some(session));
        // The session ends locally whether or not the server answers.
        let _ = remote.client.logout();
    }
    remote.files.clear_session()?;
    if args.forget {
        let mut configuration = configuration.clone();
        configuration
            .servers
            .retain(|registered| registered.url != server.url);
        configuration.save_configuration()?;
        remote.files.remove()?;
    }
    i18n::remote_logged_out(&server.url);
    Ok(())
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
        for org in &server.orgs {
            let pinned = org
                .anchor_pin()
                .map_or_else(|| org.genesis.clone(), |(_, hash)| hash);
            i18n::remote_status_org(&org.name, &org.id, &org_fingerprint(&parse_hash(&pinned)?));
        }
    }
    Ok(())
}
