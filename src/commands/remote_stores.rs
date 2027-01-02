// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Remote stores: creating and registering them, granting access, rekeying,
//! rotation lists and migrating a file store to a server.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::IsTerminal;

use anyhow::{Context as _, Result};
use pasejo_admin::stores::{ClassicKey, EntryKind, exposed, needs_lookup};
use pasejo_admin::{Operation, Refusal};
use pasejo_client::Error;
use pasejo_client::admin::Changed;
use pasejo_client::opened::OpenedStore;
use pasejo_client::store::{Changes, Created};
use pasejo_protocol::Id;
use pasejo_protocol::log::StoreRoleChange;
use pasejo_protocol::policy::{ClientFacts, Policy};
use pasejo_protocol::store::StoreSettings;

use crate::cli::{i18n, prompts};
use crate::commands::org::{Applied, OrgContext, declined, report, report_left_out};
use crate::commands::store_op::{open_file_store, require_file_store, require_store};
use crate::models::cli::{
    StoreAddRemoteArgs, StoreCreateRemoteArgs, StoreDeleteRemoteArgs, StoreGrantArgs,
    StoreMigrateArgs, StoreRoleArg, StoreRotationArgs,
};
use crate::models::configuration::{Configuration, RemoteLocation, StoreRegistration};
use crate::remote::errors::Localize;
use crate::remote::funnel::{self, Opened};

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
    create_in(
        configuration,
        &mut context,
        &args.label,
        &name,
        args.default,
    )
}

/// Creates a store labelled `label` in the organization of `context` and
/// registers it as `name`, which the caller checked to be free. A creation
/// that fails partway deletes its unfinished store, since no later attempt
/// completes it.
///
/// # Errors
///
/// Fails when the policy, the log or the server refuse a step, naming what
/// is left of the store and the command to run next.
pub fn create_in(
    configuration: &Configuration,
    context: &mut OrgContext,
    label: &str,
    name: &str,
    default: bool,
) -> Result<()> {
    let store = Id::random();
    let org = context.org.id.clone();
    let advice = |left: &Left| advice(left, store, label, name, default, &org);
    let (policy, facts) = context
        .administration()
        .with_context(|| advice(&Left::Nothing))?;
    let created =
        context
            .remote
            .client
            .create_store_as(&mut context.log, &policy, facts, store, label);
    let unanswered = created.as_ref().is_err_and(Error::outcome_unknown);
    let created = match context.administered(created) {
        Ok(created) => created,
        Err(error) => {
            let left = remove_unfinished(context, &policy, facts, store, unanswered);
            return Err(error.context(advice(&left)));
        }
    };
    report_left_out(context, &created.left_out);
    context
        .remote
        .files
        .save_log(context.id(), &context.log)
        .and_then(|()| register(configuration, context, store, name, default))
        .with_context(|| advice(&Left::Store))?;
    i18n::remote_store_created(name, &store.to_string());
    Ok(())
}

/// What a failed creation left of its store.
#[derive(Debug, PartialEq, Eq)]
enum Left {
    /// The log holds no live store under its identifier.
    Nothing,
    /// The unfinished store stays until a second admin co-signs its
    /// deletion.
    Proposed(Id),
    /// The unfinished store could not be deleted, or nobody knows whether
    /// it exists.
    Unknown,
    /// The store is complete, and only its registration failed.
    Store,
}

/// Deletes `store` when a failed creation recorded it. Only this process
/// knows its identifier and it holds no entry, so nothing is lost with it.
/// The log is fetched first, because the answer to a recorded entry may be
/// what got lost. `unanswered` says that the failed request may still be
/// carried out.
fn remove_unfinished(
    context: &mut OrgContext,
    policy: &Policy,
    facts: ClientFacts,
    store: Id,
    unanswered: bool,
) -> Left {
    let left =
        delete_unfinished(context, policy, facts, store, unanswered).unwrap_or_else(|error| {
            log::debug!("{error:#}");
            Left::Unknown
        });
    if let Err(error) = context.remote.files.save_log(context.id(), &context.log) {
        log::debug!("{error:#}");
    }
    left
}

fn delete_unfinished(
    context: &mut OrgContext,
    policy: &Policy,
    facts: ClientFacts,
    store: Id,
    unanswered: bool,
) -> pasejo_client::Result<Left> {
    let client = &context.remote.client;
    context.log = client.fetch_log(context.id(), Some(context.log.clone()), None)?;
    let live = context
        .log
        .state()
        .stores
        .get(&store)
        .is_some_and(|state| !state.deleted);
    if !live {
        // A server behind a proxy that gave up may record the store after
        // this fetch.
        return Ok(if unanswered {
            Left::Unknown
        } else {
            Left::Nothing
        });
    }
    let deletion = Operation::DeleteStore { store };
    Ok(
        match client.change(&mut context.log, policy, facts, &deletion)? {
            Changed::Recorded(_) => Left::Nothing,
            Changed::Proposed(proposal) => Left::Proposed(proposal.id),
        },
    )
}

/// The message for a creation that left `left` of `store`, ending with the
/// command to run next.
fn advice(left: &Left, store: Id, label: &str, name: &str, default: bool, org: &str) -> String {
    let default = if default { " --default" } else { "" };
    // A leading dash would make a name or label read as an option.
    let separator = if name.starts_with('-') { '=' } else { ' ' };
    let name = format!("--name{separator}{}", quoted(name));
    let dashed = label.starts_with('-');
    let label = quoted(label);
    let retry = if dashed {
        format!("pasejo store create-remote {name}{default} --org {org} -- {label}")
    } else {
        format!("pasejo store create-remote {label} {name}{default} --org {org}")
    };
    let id = store.to_string();
    match left {
        Left::Nothing => i18n::error_remote_store_not_created(&retry),
        Left::Proposed(proposal) => {
            i18n::error_remote_store_deletion_proposed(&id, &proposal.to_string(), &retry)
        }
        Left::Unknown => i18n::error_remote_store_left_over(
            &id,
            &format!("pasejo org stores --org {org}"),
            &retry,
        ),
        Left::Store => i18n::error_remote_store_not_registered(&format!(
            "pasejo store add-remote {id} {name}{default} --org {org}"
        )),
    }
}

/// `text` as one word of a shell command. Only a NUL byte cannot be quoted,
/// and no argument of a process holds one.
fn quoted(text: &str) -> Cow<'_, str> {
    shlex::try_quote(text).unwrap_or(Cow::Borrowed(text))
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
            i18n::remote_store_added(&args.name, &opened.backend.snapshot().plain.label);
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
    let (policy, facts) = context.administration()?;
    let settled = context.remote.client.settle(
        &mut context.log,
        &policy,
        facts,
        &mut BTreeMap::new(),
        &identities,
        &key,
        Some(store),
    );
    let outcomes = context.administered(settled)?;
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
        .rekey(
            opened.backend.log(),
            opened.backend.ring(),
            opened.backend.snapshot(),
        )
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
    let mut opened = connect(configuration, store_name)?;
    let mut context = OrgContext::open(configuration, Some(&org.id))?;
    let identities = OrgContext::identities(configuration)?;
    let key = context.server_key()?;
    let (policy, facts) = context.administration()?;
    // Fetched before the purge, which cannot be undone: a failure to name
    // people afterwards would hide that it succeeded.
    let users = context.remote.client.users(context.id()).localized()?;
    let mut rings = BTreeMap::from([(store, opened.backend.ring().clone())]);
    let result = context.remote.client.purge_classic(
        &mut context.log,
        &policy,
        facts,
        &mut rings,
        &identities,
        &key,
        store,
        opened.backend.snapshot().pin(),
    );
    let purge = match result {
        Err(Error::Declined(Refusal::ClassicKeys(blockers))) => {
            let classic: Vec<String> = blockers
                .into_iter()
                .map(|blocker| match blocker {
                    ClassicKey::Device { label, .. } => label,
                    ClassicKey::Recovery => i18n::remote_recovery_recipient_label(),
                })
                .collect();
            anyhow::bail!(i18n::error_remote_purge_classic_devices(
                &registration.name,
                &classic.join(", ")
            ));
        }
        result => context.administered(result)?,
    };
    context.remote.files.save_log(context.id(), &context.log)?;
    report(&context, &purge.outcomes, &users);
    opened.advance(purge.snapshot)?;
    let purged = purge.purged;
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
        .rotation(opened.backend.log(), opened.store, user)
        .localized()?;
    if rotation.ended.is_none() {
        i18n::remote_rotation_access_continues(&args.user);
        return Ok(());
    }
    let lookup = if needs_lookup(&opened.backend.snapshot().plain) {
        Some(opened.backend.lookup().localized()?.plain)
    } else {
        None
    };
    let listed = exposed(&rotation, &opened.backend.snapshot().plain, lookup.as_ref());
    for item in &listed {
        let name = item.name.clone().unwrap_or_else(|| item.id.to_string());
        if item.kind == Some(EntryKind::Passkey) {
            i18n::remote_rotation_passkey(&name, item.rp_id.as_deref().unwrap_or("?"));
        } else {
            i18n::remote_rotation_item(&name);
        }
    }
    if listed.is_empty() {
        i18n::remote_rotation_nothing(&args.user);
    }
    Ok(())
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
    let source = open_file_store(configuration, Some(&name), offline)?;
    let migrated_store = source.store.clone();
    drop(source);
    let mut context = OrgContext::open(configuration, Some(&args.to_remote))?;
    let (policy, facts) = context.administration()?;
    let created = context
        .remote
        .client
        .create_store(&mut context.log, &policy, facts, &name);
    let Created {
        ring,
        snapshot,
        left_out,
    } = context.administered(created)?;
    report_left_out(&context, &left_out);
    context.remote.files.save_log(context.id(), &context.log)?;
    let mut changes = Changes::default();
    for (secret, value) in &migrated_store.secrets {
        changes.secrets.insert(secret.clone(), Some(value.clone()));
    }
    for (otp, value) in &migrated_store.otp {
        changes.otp.insert(otp.clone(), Some(value.to_params()));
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

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "0123456789abcdef0123456789abcdef";

    /// The words of the command `message` ends with.
    fn command(message: &str) -> Vec<String> {
        let start = message.rfind(": pasejo ").unwrap() + 2;
        shlex::split(&message[start..]).unwrap()
    }

    #[test]
    fn a_failed_creation_ends_with_the_command_for_what_it_left() {
        i18n::init_for_tests();
        let store = Id([1; 16]);
        let id = store.to_string();
        let proposal = Id([2; 16]);
        let retry = [
            "pasejo",
            "store",
            "create-remote",
            "my team's",
            "--name",
            "at work",
            "--org",
            ORG,
        ];
        let register = [
            "pasejo",
            "store",
            "add-remote",
            id.as_str(),
            "--name",
            "at work",
            "--org",
            ORG,
        ];
        let proposed = proposal.to_string();
        let list = format!("'pasejo org stores --org {ORG}'");
        for (left, words, named) in [
            (Left::Nothing, retry, vec!["nothing of it is left"]),
            (
                Left::Proposed(proposal),
                retry,
                vec![id.as_str(), proposed.as_str()],
            ),
            (Left::Unknown, retry, vec![id.as_str(), list.as_str()]),
            (Left::Store, register, vec!["could not be registered"]),
        ] {
            let message = advice(&left, store, "my team's", "at work", false, ORG);
            assert_eq!(command(&message), words, "{message}");
            for part in named {
                assert!(message.contains(part), "{part}: {message}");
            }
        }
    }

    #[test]
    fn the_command_parses_with_a_leading_dash_in_label_and_name() {
        use clap::Parser as _;

        use crate::models::cli::{Cli, Commands, StoreCommands};

        i18n::init_for_tests();
        let message = advice(&Left::Nothing, Id([1; 16]), "-x y", "-x y", false, ORG);
        let cli = Cli::try_parse_from(command(&message)).unwrap();
        let Commands::Store { command } = cli.command else {
            panic!("{message}");
        };
        let StoreCommands::CreateRemote(args) = command else {
            panic!("{message}");
        };
        assert_eq!(args.label, "-x y");
        assert_eq!(args.name.as_deref(), Some("-x y"));
    }

    #[test]
    fn the_command_keeps_the_choice_of_a_default_store() {
        i18n::init_for_tests();
        for left in [Left::Nothing, Left::Store] {
            let message = advice(&left, Id([1; 16]), "team", "team", true, ORG);
            assert!(
                command(&message).contains(&"--default".to_owned()),
                "{message}"
            );
        }
    }
}
