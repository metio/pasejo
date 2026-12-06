// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Remote stores: creating and registering them, granting access, rekeying,
//! rotation lists and migrating a file store to a server.

use std::collections::BTreeMap;
use std::io::IsTerminal;

use anyhow::Result;
use pasejo_admin::Refusal;
use pasejo_client::store::{Changes, Snapshot};
use pasejo_protocol::Id;
use pasejo_protocol::api::Action;
use pasejo_protocol::log::StoreRoleChange;
use pasejo_protocol::store::StoreSettings;

use crate::cli::{i18n, prompts};
use crate::commands::org::{Applied, OrgContext, declined, report};
use crate::commands::store_op::{open_store, require_file_store, require_store};
use crate::models::cli::{
    StoreAddRemoteArgs, StoreCreateRemoteArgs, StoreDeleteRemoteArgs, StoreGrantArgs,
    StoreMigrateArgs, StoreRoleArg, StoreRotationArgs,
};
use crate::models::configuration::{Configuration, RemoteLocation, StoreRegistration};
use crate::remote::errors::Localize;
use crate::remote::funnel::{self, Opened, to_params};

/// `pasejo org stores`: every store this device sees, with its label when
/// the device holds its keys.
pub fn list(configuration: &Configuration, org: Option<&str>) -> Result<()> {
    let context = OrgContext::open(configuration, org)?;
    let identities = OrgContext::identities(configuration).unwrap_or_default();
    let stores = context.remote.client.stores(context.id()).localized()?;
    if stores.is_empty() {
        i18n::remote_no_stores();
    }
    for summary in stores {
        let label = context
            .remote
            .client
            .keys(&context.log, summary.id, &identities)
            .and_then(|ring| context.remote.client.index(&context.log, &ring, None))
            .map_or_default(|snapshot| snapshot.plain.label);
        let role = summary
            .role
            .map_or_else(String::new, |role| format!("{role:?}").to_ascii_lowercase());
        let local = configuration
            .stores
            .iter()
            .find(|store| {
                store
                    .remote
                    .as_ref()
                    .is_some_and(|remote| remote.store == summary.id.to_string())
            })
            .map_or_else(String::new, |store| store.name.clone());
        i18n::remote_store_line(&summary.id.to_string(), &label, &role, &local);
    }
    Ok(())
}

/// Registers `store` of `context` under `name` and saves the configuration.
fn register(
    configuration: &Configuration,
    context: &OrgContext,
    store: Id,
    name: &str,
    default: bool,
) -> Result<Configuration> {
    if configuration.canonical_store_name(name).is_some() {
        anyhow::bail!(i18n::error_remote_store_name_taken(name));
    }
    let mut configuration = configuration.clone();
    configuration.stores.push(StoreRegistration {
        path: context.remote.files.store_cache(store),
        name: name.to_owned(),
        remote: Some(RemoteLocation {
            server: context.remote.server.url.clone(),
            org: context.org.id.clone(),
            store: store.to_string(),
        }),
        ..StoreRegistration::default()
    });
    if default {
        configuration.default_store = Some(name.to_owned());
    }
    configuration.save_configuration()?;
    Ok(configuration)
}

pub fn create(configuration: &Configuration, args: &StoreCreateRemoteArgs) -> Result<()> {
    let mut context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let name = args.name.clone().unwrap_or_else(|| args.label.clone());
    if configuration.canonical_store_name(&name).is_some() {
        anyhow::bail!(i18n::error_remote_store_name_taken(&name));
    }
    let (ring, _) = context
        .remote
        .client
        .create_store(&mut context.log, &args.label)
        .localized()?;
    context.remote.files.save_log(context.id(), &context.log)?;
    register(configuration, &context, ring.store, &name, args.default)?;
    i18n::remote_store_created(&name, &ring.store.to_string());
    Ok(())
}

pub fn add(configuration: &Configuration, args: &StoreAddRemoteArgs) -> Result<()> {
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let store = crate::remote::connect::parse_id(&args.store)?;
    if context
        .log
        .state()
        .stores
        .get(&store)
        .is_none_or(|state| state.deleted)
    {
        anyhow::bail!(i18n::error_remote_unknown_store(&args.store));
    }
    let mut configuration = register(configuration, &context, store, &args.name, args.default)?;
    // Opening the store once verifies that this device holds its keys; a
    // store that does not open is not kept.
    let registration = require_store(&configuration, Some(&args.name))?;
    let location = registration.remote.clone().unwrap_or_default();
    match funnel::connect(&configuration, registration, &location) {
        Ok(opened) => {
            i18n::remote_store_added(&args.name, &opened.snapshot.plain.label);
            Ok(())
        }
        Err(error) => {
            configuration.remove_store(&args.name)?;
            Err(error)
        }
    }
}

/// `pasejo store delete-remote`: deletes the selected remote store on its
/// server, after a confirmation, then removes its registration and cache.
/// A deletion that waits for a second admin keeps the registration.
pub fn delete(configuration: &Configuration, args: &StoreDeleteRemoteArgs) -> Result<()> {
    let registration = require_store(configuration, args.store_selection.store.as_ref())?;
    let Some(location) = &registration.remote else {
        anyhow::bail!(i18n::error_remote_store_required(&registration.name));
    };
    let name = registration.name.clone();
    let cache = registration.path.clone();
    let (_, org, store) = funnel::locate(configuration, location)?;
    if !args.force {
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(i18n::error_remote_store_delete_needs_force(&name));
        }
        if !prompts::get_confirmation_from_user(&i18n::prompt_remote_delete_store(&name))? {
            anyhow::bail!(i18n::error_remote_store_delete_not_confirmed(&name));
        }
    }
    let mut context = OrgContext::open(configuration, Some(&org.id))?;
    let applied =
        context.apply(
            &pasejo_admin::Operation::DeleteStore { store },
            |refusal| match refusal {
                Refusal::UnknownStore(_) => {
                    anyhow::bail!(i18n::error_remote_unknown_store(&location.store))
                }
                refusal => Err(declined(refusal)),
            },
        )?;
    if applied == Applied::Recorded {
        let mut configuration = configuration.clone();
        configuration.remove_store(&name)?;
        match std::fs::remove_dir_all(&cache) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
                return Err(error.into());
            }
            _ => {}
        }
        i18n::remote_store_deleted(&name);
    }
    Ok(())
}

/// The remote store selected by `store_name`, connected.
fn connect(configuration: &Configuration, store_name: Option<&String>) -> Result<Opened> {
    let registration = require_store(configuration, store_name)?;
    let Some(location) = &registration.remote else {
        anyhow::bail!(i18n::error_remote_store_required(&registration.name));
    };
    funnel::connect(configuration, registration, location)
}

/// Runs the pending actions of `store`: wrapping keys for newly entitled
/// devices, and a new epoch once someone lost access.
fn settle(configuration: &Configuration, context: &mut OrgContext, store: Id) -> Result<()> {
    let identities = OrgContext::identities(configuration)?;
    let key = context.server_key()?;
    let outcomes = context
        .remote
        .client
        .run_actions_where(&mut context.log, &identities, &key, |action| match action {
            Action::WrapKeys { store: target, .. } | Action::RotateEpoch { store: target, .. } => {
                *target == store
            }
            _ => false,
        })
        .localized()?;
    context.remote.files.save_log(context.id(), &context.log)?;
    let users = context.remote.client.users(context.id()).localized()?;
    report(context, &outcomes, &users);
    Ok(())
}

pub fn grant(configuration: &Configuration, args: &StoreGrantArgs) -> Result<()> {
    let registration = require_store(configuration, args.store_selection.store.as_ref())?;
    let Some(location) = &registration.remote else {
        anyhow::bail!(i18n::error_remote_store_required(&registration.name));
    };
    let (_, org, store) = funnel::locate(configuration, location)?;
    let mut context = OrgContext::open(configuration, Some(&org.id))?;
    let principal = context.principal(&args.principal)?;
    let role = match args.role {
        StoreRoleArg::Reader => StoreRoleChange::Reader,
        StoreRoleArg::Writer => StoreRoleChange::Writer,
        StoreRoleArg::Admin => StoreRoleChange::Admin,
        StoreRoleArg::None => StoreRoleChange::None,
    };
    context.change(&pasejo_admin::Operation::GrantStore {
        store,
        principal,
        role,
        expires: args.expires,
    })?;
    settle(configuration, &mut context, store)
}

pub fn rekey(configuration: &Configuration, store_name: Option<&String>) -> Result<()> {
    let mut opened = connect(configuration, store_name)?;
    let next = opened
        .remote
        .client
        .rekey(&opened.log, &opened.ring, &opened.snapshot)
        .localized()?;
    let count = next.plain.secrets.len() + next.plain.otp.len() + next.plain.passkeys.len();
    opened.advance(next)?;
    i18n::remote_store_rekeyed(&count.to_string());
    Ok(())
}

/// `pasejo store purge`: retires every wrapping of a remote store's keys
/// that a classic key opens. Pending actions rotate the store's keys once a
/// classic device has lost its entitlement or a device changed its keys;
/// rewriting every entry seals it under the new epoch, and the server then
/// deletes the classic wrappings of all epochs and the object versions
/// sealed under an epoch they exposed.
pub fn purge(configuration: &Configuration, store_name: Option<&String>) -> Result<()> {
    let registration = require_store(configuration, store_name)?;
    let Some(location) = &registration.remote else {
        anyhow::bail!(i18n::error_remote_store_required(&registration.name));
    };
    let (_, org, store) = funnel::locate(configuration, location)?;
    let mut context = OrgContext::open(configuration, Some(&org.id))?;
    let state = context.log.state();
    let now = context.remote.client.now();
    let entitled = state.entitled(store, now);
    let mut classic: Vec<String> = entitled
        .full
        .iter()
        .chain(&entitled.names_only)
        .filter_map(|device| state.active_device(*device))
        .filter(|device| !device.post_quantum())
        .map(|device| device.label.clone())
        .collect();
    if let Some(recipient) = &state.recovery
        && entitled
            .full
            .contains(&pasejo_protocol::device::recovery_id(recipient))
        && !pasejo_protocol::device::post_quantum(
            pasejo_protocol::device::DeviceKind::Age,
            recipient,
        )
    {
        classic.push(i18n::remote_recovery_recipient_label());
    }
    if !classic.is_empty() {
        anyhow::bail!(i18n::error_remote_purge_classic_devices(
            &registration.name,
            &classic.join(", ")
        ));
    }
    settle(configuration, &mut context, store)?;
    let mut opened = connect(configuration, store_name)?;
    let next = opened
        .remote
        .client
        .rekey(&opened.log, &opened.ring, &opened.snapshot)
        .localized()?;
    opened.advance(next)?;
    let purged = opened.remote.client.purge(&opened.log, store).localized()?;
    i18n::remote_store_purged(
        &registration.name,
        &purged.wrappings.to_string(),
        &purged.objects.to_string(),
    );
    Ok(())
}

pub fn rotation(configuration: &Configuration, args: &StoreRotationArgs) -> Result<()> {
    let opened = connect(configuration, args.store_selection.store.as_ref())?;
    let context = OrgContext::open(configuration, Some(&opened.org.id))?;
    let user = context.user(&args.user)?;
    let rotation = opened
        .remote
        .client
        .rotation(&opened.log, opened.store, user)
        .localized()?;
    if rotation.ended.is_none() {
        i18n::remote_rotation_access_continues(&args.user);
        return Ok(());
    }
    let names = names_by_id(&opened.snapshot);
    let passkeys: BTreeMap<Id, &String> = opened
        .snapshot
        .plain
        .passkeys
        .iter()
        .map(|(name, entry)| (entry.id, name))
        .collect();
    let lookup = if passkeys.is_empty() {
        pasejo_protocol::store::LookupPlain::default()
    } else {
        opened
            .remote
            .client
            .lookup(&opened.log, &opened.ring, &opened.snapshot)
            .localized()?
    };
    let mut listed = 0;
    for item in rotation.items.iter().filter(|item| !item.rewritten) {
        // A passkey cannot be rotated from pasejo, and a reader could read
        // every passkey the store held while their access lasted, so each
        // one is listed whether or not the server saw it fetched.
        if let Some(name) = passkeys.get(&item.id) {
            let rp_id = lookup
                .passkeys
                .get(*name)
                .map_or("?", |metadata| metadata.rp_id.as_str());
            i18n::remote_rotation_passkey(name, rp_id);
            listed += 1;
        } else if item.fetched {
            let name = names
                .get(&item.id)
                .cloned()
                .unwrap_or_else(|| item.id.to_string());
            i18n::remote_rotation_item(&name);
            listed += 1;
        }
    }
    if listed == 0 {
        i18n::remote_rotation_nothing(&args.user);
    }
    Ok(())
}

fn names_by_id(snapshot: &Snapshot) -> BTreeMap<Id, String> {
    snapshot
        .plain
        .secrets
        .iter()
        .chain(snapshot.plain.otp.iter())
        .chain(snapshot.plain.passkeys.iter())
        .map(|(name, entry)| (entry.id, name.clone()))
        .collect()
}

pub fn migrate(
    configuration: &Configuration,
    args: &StoreMigrateArgs,
    offline: bool,
) -> Result<()> {
    let registration = require_store(configuration, args.store_selection.store.as_ref())?;
    require_file_store(registration)?;
    let name = registration.name.clone();
    let old_path = registration.path().display().to_string();
    let source = open_store(configuration, Some(&name), offline)?;
    let migrated_store = source.store.clone();
    drop(source);
    let mut context = OrgContext::open(configuration, Some(&args.to_remote))?;
    let (ring, snapshot) = context
        .remote
        .client
        .create_store(&mut context.log, &name)
        .localized()?;
    context.remote.files.save_log(context.id(), &context.log)?;
    let mut changes = Changes::default();
    for (secret, value) in &migrated_store.secrets {
        changes.secrets.insert(secret.clone(), Some(value.clone()));
    }
    for (otp, value) in &migrated_store.otp {
        changes.otp.insert(otp.clone(), Some(to_params(value)));
    }
    for (passkey, value) in &migrated_store.passkeys {
        changes
            .passkeys
            .insert(passkey.clone(), Some(value.clone()));
    }
    if migrated_store.settings.passkeys.is_some() {
        changes.settings = Some(StoreSettings {
            passkeys: migrated_store.settings.passkeys,
            ..snapshot.plain.settings.clone()
        });
    }
    let committed = context
        .remote
        .client
        .commit(&context.log, &ring, &snapshot, &changes)
        .localized()?;
    let mut configuration = configuration.clone();
    let cache = context.remote.files.store_cache(ring.store);
    if let Some(entry) = configuration
        .stores
        .iter_mut()
        .find(|store| store.name == name)
    {
        entry.path = cache;
        entry.pull_commands.clear();
        entry.push_commands.clear();
        entry.remote = Some(RemoteLocation {
            server: context.remote.server.url.clone(),
            org: context.org.id.clone(),
            store: ring.store.to_string(),
        });
    }
    configuration.save_configuration()?;
    let migrated =
        committed.plain.secrets.len() + committed.plain.otp.len() + committed.plain.passkeys.len();
    i18n::remote_store_migrated(&name, &migrated.to_string(), &old_path);
    Ok(())
}
