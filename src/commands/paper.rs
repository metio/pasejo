// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org paper-device`: an admin's paper device, created from one of
//! their devices and used from its key file alone to approve a new device
//! after every other one is lost.

use anyhow::Result;
use pasejo_admin::{Operation, Refusal};
use pasejo_client::Client;
use pasejo_client::keys::KeyRing;
use pasejo_protocol::Id;
use pasejo_protocol::log::{Body, OrgLog, Role};

use crate::cli::i18n;
use crate::commands::org::{OrgContext, confirm_device, declined};
use crate::models::cli::{
    OrgPaperDeviceApproveArgs, OrgPaperDeviceCommands, OrgPaperDeviceCreateArgs,
    OrgPaperDeviceRevokeArgs,
};
use crate::models::configuration::Configuration;
use crate::remote::connect::parse_id;
use crate::remote::errors::Localize;
use crate::remote::evidence;
use crate::remote::paper::PaperKey;

pub fn dispatch(command: &OrgPaperDeviceCommands, configuration: &Configuration) -> Result<()> {
    match command {
        OrgPaperDeviceCommands::Create(args) => create(configuration, args),
        OrgPaperDeviceCommands::Approve(args) => approve(args),
        OrgPaperDeviceCommands::Revoke(args) => revoke(args),
    }
}

/// Wraps the keys of every store `user` holds a grant on that `identities`
/// open, for `device`; returns how many stores it wrapped.
fn wrap_for(
    client: &Client,
    log: &OrgLog,
    user: Id,
    device: Id,
    identities: &[Box<dyn age::Identity>],
) -> usize {
    let now = client.now();
    let mut wrapped = 0;
    for (store, state) in &log.state().stores {
        if state.deleted || log.state().store_role(*store, user, now).is_none() {
            continue;
        }
        let result = client
            .keys(log, *store, identities)
            .and_then(|ring: KeyRing| client.wrap(log, &ring, &[device]));
        match result {
            Ok(()) => wrapped += 1,
            Err(_) => {
                i18n::remote_paper_keys_not_wrapped(&store.to_string(), &device.to_string());
            }
        }
    }
    wrapped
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
    let (key, record) =
        PaperKey::generate(&context.remote.server.url, &context.log, user, &args.label);
    // The file comes first: a device in the log whose keys were never
    // written could only ever be revoked.
    key.write(&args.output)?;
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
    if let Err(error) = added {
        let _ = std::fs::remove_file(&args.output);
        return Err(error);
    }
    let identities = OrgContext::identities(configuration)?;
    let wrapped = wrap_for(
        &context.remote.client,
        &context.log,
        user,
        record.id,
        &identities,
    );
    context.remote.files.save_log(context.id(), &context.log)?;
    i18n::remote_paper_device_created(
        &record.id.to_string(),
        &record.fingerprint(),
        &path,
        &wrapped.to_string(),
    );
    Ok(())
}

/// A paper device signed in from its key file, with its verified log.
struct PaperSession {
    key: PaperKey,
    client: Client,
    log: OrgLog,
}

impl PaperSession {
    fn open(path: &std::path::Path) -> Result<Self> {
        let key = PaperKey::read(path)?;
        let mut client = key.client()?;
        client.paper_login().localized()?;
        let log = client
            .fetch_log(key.org, None, Some(key.genesis()?))
            .localized()?;
        key.check(&log)?;
        Ok(Self { key, client, log })
    }

    fn close(mut self) {
        let _ = self.client.logout();
    }
}

fn approve(args: &OrgPaperDeviceApproveArgs) -> Result<()> {
    let device = parse_id(&args.device)?;
    let mut session = PaperSession::open(&args.key)?;
    let result = (|| {
        let enrollment = session
            .client
            .enrollments(session.key.org)
            .localized()?
            .into_iter()
            .find(|enrollment| enrollment.device.id == device)
            .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_unknown_device(&args.device)))?;
        if enrollment.device.user != session.key.user {
            anyhow::bail!(i18n::error_remote_paper_other_user(&args.device));
        }
        evidence::print(&session.log, &enrollment.device, "");
        confirm_device(&enrollment.device, Some(&args.fingerprint))?;
        session
            .client
            .append_fresh(
                &mut session.log,
                Body::DeviceAdd {
                    device: enrollment.device,
                },
            )
            .localized()?;
        let identities = session.key.identities()?;
        Ok(wrap_for(
            &session.client,
            &session.log,
            session.key.user,
            device,
            &identities,
        ))
    })();
    session.close();
    let wrapped = result?;
    i18n::remote_paper_device_approved(&args.device, &wrapped.to_string());
    Ok(())
}

fn revoke(args: &OrgPaperDeviceRevokeArgs) -> Result<()> {
    let device = parse_id(&args.device)?;
    let mut session = PaperSession::open(&args.key)?;
    let result = (|| {
        let Some(target) = session.log.state().active_device(device) else {
            anyhow::bail!(i18n::error_remote_unknown_device(&args.device));
        };
        if target.user != session.key.user {
            anyhow::bail!(i18n::error_remote_paper_other_user(&args.device));
        }
        session
            .client
            .append_fresh(&mut session.log, Body::DeviceRevoke { device })
            .localized()?;
        Ok(())
    })();
    session.close();
    result?;
    i18n::remote_paper_device_revoked(&args.device);
    Ok(())
}
