// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org paper-device`: an admin's paper device, created from one of
//! their devices and used from its key file alone to approve a new device
//! after every other one is lost.

use std::path::Path;

use anyhow::Result;
use pasejo_admin::{Operation, Refusal};
use pasejo_client::paper::{Handover, PaperError, PaperKey, PaperSession};
use pasejo_client::transport::{DEFAULT_TIMEOUT, system_clock};
use pasejo_client::{Error, Unavailable};
use pasejo_protocol::Id;
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::log::{OrgLog, Role};

use crate::cli::i18n;
use crate::commands::org::{OrgContext, declined};
use crate::models::cli::{
    OrgPaperDeviceApproveArgs, OrgPaperDeviceCommands, OrgPaperDeviceCreateArgs,
    OrgPaperDeviceRevokeArgs,
};
use crate::models::configuration::Configuration;
use crate::remote::connect::{key_exchange, parse_id};
use crate::remote::errors::Localize;
use crate::remote::paper;

pub fn dispatch(command: &OrgPaperDeviceCommands, configuration: &Configuration) -> Result<()> {
    match command {
        OrgPaperDeviceCommands::Create(args) => create(configuration, args),
        OrgPaperDeviceCommands::Approve(args) => approve(args),
        OrgPaperDeviceCommands::Revoke(args) => revoke(args),
    }
}

/// What a failed attempt to add a paper device leaves behind.
#[derive(Debug, PartialEq, Eq)]
enum Aftermath {
    /// The log holds the device; what failed came after it.
    Recorded,
    /// The server may have added the device.
    Unknown,
    /// The device was refused, so nobody accepts its keys.
    Refused,
}

/// Judges the `error` adding `device` ended with, given the log after it.
fn aftermath(log: &OrgLog, device: Id, error: &anyhow::Error) -> Aftermath {
    if log.state().active_device(device).is_some() {
        Aftermath::Recorded
    } else if error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<Error>())
        .any(Error::outcome_unknown)
    {
        Aftermath::Unknown
    } else {
        Aftermath::Refused
    }
}

fn create(configuration: &Configuration, args: &OrgPaperDeviceCreateArgs) -> Result<()> {
    let path = args.output.display().to_string();
    if args.output.exists() {
        anyhow::bail!(i18n::error_remote_paper_key_exists(&path));
    }
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let user = context.remote.client.user().localized()?;
    if context.log.state().members.get(&user) != Some(&Role::Admin) {
        anyhow::bail!(i18n::error_remote_paper_requires_admin(&context.org.name));
    }
    let identities = OrgContext::identities(configuration)?;
    let (key, record) =
        PaperKey::generate(&context.remote.server.url, &context.log, user, &args.label);
    if let Some(policy) = context
        .remote
        .client
        .paper_exclusion(&context.log, &record)
        .localized()?
    {
        anyhow::bail!(i18n::error_remote_policy(policy));
    }
    // The file comes first: a device in the log whose keys were never
    // written could only ever be revoked.
    paper::write(&key, &args.output)?;
    let org_name = context.org.name.clone();
    let added = context.change_with(
        &Operation::AddPaperDevice {
            device: record.clone(),
        },
        |refusal| match refusal {
            Refusal::NotAdmin => {
                anyhow::bail!(i18n::error_remote_paper_requires_admin(&org_name))
            }
            refusal => Err(declined(refusal)),
        },
    );
    if let Err(error) = &added {
        match aftermath(&context.log, record.id, error) {
            Aftermath::Recorded => {}
            Aftermath::Unknown => {
                return added.map_err(|error| {
                    error.context(i18n::error_remote_paper_outcome_unknown(
                        &record.id.to_string(),
                        &path,
                    ))
                });
            }
            Aftermath::Refused => {
                let _ = std::fs::remove_file(&args.output);
                return added;
            }
        }
    }
    let handover = context
        .remote
        .client
        .hand_over(&context.log, user, record.id, &identities);
    for (store, _) in &handover.missed {
        i18n::remote_paper_keys_not_wrapped(&store.to_string(), &record.id.to_string());
    }
    i18n::remote_paper_device_created(
        &record.id.to_string(),
        &record.fingerprint(),
        &path,
        &handover.wrapped.len().to_string(),
    );
    added?;
    context.remote.files.save_log(context.id(), &context.log)
}

/// Runs `work` in a session of the paper key file at `path`, and ends the
/// session whatever comes of it.
fn in_session<T>(
    path: &Path,
    work: impl FnOnce(&mut PaperSession) -> Result<T, PaperError>,
) -> Result<T> {
    let key = paper::read(path)?;
    let client = key.client(
        system_clock(),
        DEFAULT_TIMEOUT,
        &[],
        &key_exchange(&key.server),
        ClientKind::Cli,
    );
    PaperSession::open(key, client)
        .and_then(|mut session| {
            let result = work(&mut session);
            session.close();
            result
        })
        .map_err(|error| paper::worded(error, path))
}

/// Names the stores whose keys the approved `device` did not receive.
fn report_missed(handover: &Handover, device: &str) {
    for (store, error) in &handover.missed {
        let store = store.to_string();
        if handover.excluded && matches!(error, Error::Unavailable(Unavailable::NoWrapping)) {
            i18n::remote_paper_keys_excluded(&store, device);
        } else {
            i18n::remote_paper_keys_not_wrapped(&store, device);
        }
    }
}

fn approve(args: &OrgPaperDeviceApproveArgs) -> Result<()> {
    let device = parse_id(&args.device)?;
    let handover = in_session(&args.key, |session| {
        session.approve(device, &args.fingerprint)
    })?;
    report_missed(&handover, &args.device);
    i18n::remote_paper_device_approved(&args.device, &handover.wrapped.len().to_string());
    Ok(())
}

fn revoke(args: &OrgPaperDeviceRevokeArgs) -> Result<()> {
    let device = parse_id(&args.device)?;
    in_session(&args.key, |session| session.revoke(device))?;
    i18n::remote_paper_device_revoked(&args.device);
    Ok(())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::api::ErrorCode;
    use pasejo_protocol::composite::CompositeKey;
    use pasejo_protocol::device::{DeviceKind, DeviceRecord};
    use pasejo_protocol::envelope::Signer as _;
    use pasejo_protocol::log::{Settings, genesis};

    use super::*;

    /// A log and the active device that founded it.
    fn log() -> (OrgLog, Id) {
        let key = CompositeKey::generate();
        let device = Id::random();
        let founder = DeviceRecord {
            id: device,
            user: Id::random(),
            kind: DeviceKind::Age,
            recipient: age::pq::Identity::generate().to_public().to_string(),
            signing_key: key.public_key(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        };
        let envelope = genesis(
            Id::random(),
            "Acme",
            founder,
            Settings::default(),
            1_000,
            &key,
        )
        .unwrap();
        (OrgLog::genesis(envelope).unwrap(), device)
    }

    #[test]
    fn the_key_file_goes_only_when_the_device_was_refused() {
        i18n::init_for_tests();
        let (log, active) = log();
        let absent = Id::random();
        let api = |status, code| Error::Api {
            status,
            code,
            message: "detail".into(),
            current_version: None,
            policy: None,
        };
        let localized = |error: Error| Err::<(), _>(error).localized().unwrap_err();
        let unsaved = anyhow::anyhow!("disk full").context("could not save the log");
        assert_eq!(aftermath(&log, active, &unsaved), Aftermath::Recorded);
        for unknown in [Error::Transport("reset".into()), api(502, None)] {
            assert_eq!(
                aftermath(&log, absent, &localized(unknown)),
                Aftermath::Unknown
            );
        }
        for refused in [
            localized(api(403, Some(ErrorCode::Policy))),
            declined(Refusal::NotAdmin),
            unsaved,
        ] {
            assert_eq!(aftermath(&log, absent, &refused), Aftermath::Refused);
        }
    }
}
