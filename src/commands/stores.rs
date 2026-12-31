// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, path};

use anyhow::Context;
use pasejo_protocol::policy::Action;
use zeroize::Zeroizing;

use crate::cli::{i18n, merger, prompts};
use crate::commands::remote_stores;
use crate::commands::store_op::{
    acquire_store_lock, open_store_fetching, require_file_store, require_store,
};
use crate::integrity::{self, Pending};
use crate::models::cli::StoreCommands;
use crate::models::configuration::{Configuration, encrypt_store_to_path};
use crate::remote::funnel::Fetch;

pub fn dispatch(
    command: &StoreCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        StoreCommands::Ack(args) => {
            acknowledge(configuration, args.store_selection.store.as_ref(), args.yes)
        }
        StoreCommands::Add(args) => {
            let mut owned = configuration.clone();
            add(&mut owned, args.path.as_path(), &args.name, args.default)
        }
        StoreCommands::Decrypt(args) => decrypt(
            configuration,
            args.store_selection.store.as_ref(),
            args.store_path.as_ref(),
            args.yes_i_know,
            offline,
        ),
        StoreCommands::List(_) => {
            list(configuration);
            Ok(())
        }
        StoreCommands::Merge(args) => merge(
            configuration,
            args.store_selection.store.as_ref(),
            &args.common_ancestor,
            &args.current_version,
            &args.other_version,
        ),
        StoreCommands::Remove(args) => {
            let mut owned = configuration.clone();
            remove(&mut owned, args.store.as_ref(), args.remove_data)
        }
        StoreCommands::SetDefault(args) => {
            let mut owned = configuration.clone();
            set_default(&mut owned, &args.name)
        }
        StoreCommands::Exec(args) => exec(
            configuration,
            args.store_selection.store.as_ref(),
            &args.command,
        ),
        StoreCommands::CreateRemote(args) => remote_stores::create(configuration, args),
        StoreCommands::AddRemote(args) => remote_stores::add(configuration, args),
        StoreCommands::DeleteRemote(args) => remote_stores::delete(configuration, args),
        StoreCommands::Grant(args) => remote_stores::grant(configuration, args),
        StoreCommands::Rekey(args) => remote_stores::rekey(configuration, args.store.as_ref()),
        StoreCommands::Purge(args) => remote_stores::purge(configuration, args.store.as_ref()),
        StoreCommands::Rotation(args) => remote_stores::rotation(configuration, args),
        StoreCommands::Migrate(args) => remote_stores::migrate(configuration, args, offline),
    }
}

fn add(
    configuration: &mut Configuration,
    store_path: &Path,
    store_name: &str,
    default: bool,
) -> anyhow::Result<()> {
    if configuration.find_store(store_name).is_some() {
        anyhow::bail!(i18n::error_store_name_already_exists());
    }

    crate::remote::policy::allow_file_store(configuration)?;
    let absolute_path = path::absolute(store_path)?;

    if absolute_path.is_dir() {
        anyhow::bail!(i18n::error_store_path_is_directory());
    }

    if let Some(parent) = absolute_path.parent() {
        fs::create_dir_all(parent)?;
        configuration.add_store(&absolute_path.display().to_string(), store_name)?;
        i18n::store_add_success(store_name, &absolute_path.display().to_string());
        if default {
            set_default(configuration, store_name)?;
        }
        if absolute_path.exists() && integrity::mark_first_contact(&absolute_path)? {
            confirm_first_contact(configuration, store_name);
        }
        Ok(())
    } else {
        anyhow::bail!(i18n::error_cannot_create_store_path());
    }
}

fn remove(
    configuration: &mut Configuration,
    store_name: Option<&String>,
    remove_data: bool,
) -> anyhow::Result<()> {
    let registration = require_store(configuration, store_name)?;
    let (name, path, remote) = (
        registration.name.clone(),
        registration.path.clone(),
        registration.remote.is_some(),
    );

    // The configuration holds the only reference to the store's path, so
    // the file must be deleted before the registration is erased. A delete
    // that fails after the configuration is updated would orphan the file
    // on disk with no way to find it again. (The inverse — delete succeeds,
    // then the config save fails — leaves a registration pointing at a
    // missing file; that is the deliberately-chosen lesser evil, since the
    // config save is atomic and far less likely to fail than the unlink.)
    let deleted = if remote {
        delete_cache_dir_if_requested(&path, remove_data)?
    } else {
        delete_store_file_if_requested(&path, remove_data)?
    };
    configuration.remove_store(&name)?;
    // Another registration of the same file shares its pin.
    if !remote
        && !configuration
            .stores
            .iter()
            .any(|store| store.path() == path)
    {
        integrity::forget(&path);
    }
    // Distinct message when the encrypted data file was actually deleted —
    // an irreversible action that the plain "removed" line would hide.
    if deleted {
        i18n::store_remove_success_with_data(&name);
    } else {
        i18n::store_remove_success(&name);
    }
    Ok(())
}

/// Returns whether the encrypted store file was deleted.
fn delete_store_file_if_requested(path: &Path, remove_data: bool) -> anyhow::Result<bool> {
    if remove_data && path.exists() {
        fs::remove_file(path)?;
        return Ok(true);
    }
    Ok(false)
}

/// Returns whether the cache directory of a remote store was deleted. The
/// store on the server stays.
fn delete_cache_dir_if_requested(path: &Path, remove_data: bool) -> anyhow::Result<bool> {
    if remove_data && path.is_dir() {
        fs::remove_dir_all(path)?;
        return Ok(true);
    }
    Ok(false)
}

/// Asks for the recipients of a store just added from an existing file to be
/// confirmed, when somebody is there to ask and an identity is configured that
/// could open it. Otherwise, and when the store stays unconfirmed, it names the
/// command that asks later; every flow refuses the store until then.
fn confirm_first_contact(configuration: &Configuration, store_name: &str) {
    let askable = std::io::stdin().is_terminal()
        && configuration
            .find_store(store_name)
            .is_some_and(|store| !configuration.all_identity_files(store).is_empty());
    if askable {
        match acknowledge(configuration, Some(&store_name.to_owned()), false) {
            Ok(()) => return,
            Err(error) => log::warn!("{error:#}"),
        }
    }
    i18n::store_add_unconfirmed(store_name);
}

fn set_default(configuration: &mut Configuration, store_name: &str) -> anyhow::Result<()> {
    configuration.set_default_store(store_name)?;
    i18n::store_set_default(store_name);
    Ok(())
}

fn decrypt(
    configuration: &Configuration,
    store_name: Option<&String>,
    store_path: Option<&PathBuf>,
    yes_i_know: bool,
    offline: bool,
) -> anyhow::Result<()> {
    let registration = require_store(configuration, store_name)?;
    if !yes_i_know {
        anyhow::bail!(i18n::error_decrypt_requires_yes_i_know());
    }
    let store = if let Some(path) = store_path {
        // An arbitrary external file (e.g. a backup) — not necessarily a
        // registered store, so no registered-store lock applies.
        configuration.decrypt_store_from_path(registration, path)?
    } else {
        open_store_fetching(
            configuration,
            store_name,
            offline,
            &Fetch::WithPasskeys,
            Some(Action::Export),
        )?
        .store
    };

    // The full plaintext store; wrap so the buffer is scrubbed after it is
    // printed instead of left in a freed heap page.
    let content = Zeroizing::new(toml::to_string(&store)?);
    println!("{}", *content);

    Ok(())
}

fn list(configuration: &Configuration) {
    let default = configuration.default_store_name();
    for store in &configuration.stores {
        let is_default = default
            .as_deref()
            .is_some_and(|default| default.eq_ignore_ascii_case(&store.name));
        i18n::list_store(&store.name, &store.path, is_default);
    }
}

fn merge(
    configuration: &Configuration,
    store_name: Option<&String>,
    common_ancestor: &Path,
    current_version: &Path,
    other_version: &Path,
) -> anyhow::Result<()> {
    let registration = require_store(configuration, store_name)?;
    require_file_store(registration)?;
    // `--current-version` is the file we both read and write. When it is
    // the registered store itself, hold the store lock across that
    // read→write window so a manual merge can't interleave with a funnel
    // operation (otp show, secret add) and lose one of the two writes. In
    // the git-merge-driver case `current_version` is a private temp file
    // (`%A`) that nothing else touches; taking the store lock there would
    // deadlock against the pasejo process whose pull hook runs the merge.
    let _lock = if same_file::is_same_file(current_version, registration.path()).unwrap_or(false) {
        Some(acquire_store_lock(registration.path())?)
    } else {
        None
    };
    let common_ancestor_store = configuration
        .decrypt_store_from_path(registration, common_ancestor)
        .context(i18n::error_cannot_decrypt_common_ancestor_store())?;
    let current_version_store = configuration
        .decrypt_store_from_path(registration, current_version)
        .context(i18n::error_cannot_decrypt_current_version_store())?;
    let other_version_store = configuration
        .decrypt_store_from_path(registration, other_version)
        .context(i18n::error_cannot_decrypt_other_version_store())?;

    // A forged other version would make this merge write the current
    // version's secrets to whatever recipients it lists, so both versions
    // must pass the pin before anything is written.
    integrity::verify_merge(
        &registration.name,
        registration.path(),
        &common_ancestor_store,
        &current_version_store,
        &other_version_store,
    )?;

    match pasejo_store::merge::merge_stores(
        &common_ancestor_store,
        &current_version_store,
        &other_version_store,
    ) {
        Ok(merged) => {
            let prepared = integrity::prepare(registration.path(), &merged)?;
            encrypt_store_to_path(&prepared, current_version)?;
            integrity::record_merge(registration.path(), &prepared)
        }
        Err(conflicts) => Err(merger::conflict_error(&conflicts)),
    }
}

/// Shows what changed in a store against this device's pin, or every
/// recipient of a store nobody confirmed yet, and pins the store as found
/// once the person trusts it.
fn acknowledge(
    configuration: &Configuration,
    store_name: Option<&String>,
    yes: bool,
) -> anyhow::Result<()> {
    let registration = require_store(configuration, store_name)?;
    require_file_store(registration)?;
    let _lock = acquire_store_lock(registration.path())?;
    let store = configuration.decrypt_store_from_path(registration, registration.path())?;
    let name = &registration.name;
    let mut lines = vec![];
    let pending = integrity::pending(registration.path(), &store)?;
    match &pending {
        Pending::Nothing => {
            i18n::store_ack_nothing(name);
            return Ok(());
        }
        Pending::FirstContact => {
            lines.push(i18n::store_ack_recipients(name));
            lines.extend(
                store
                    .recipients
                    .iter()
                    .map(|recipient| format!("  {}", integrity::describe(recipient))),
            );
        }
        Pending::Changed(changes) => {
            lines.push(i18n::store_ack_changes(name));
            lines.extend(integrity::change_lines(changes));
        }
        Pending::RefusedOther(changes, _) => {
            lines.push(i18n::store_ack_other_version(name));
            lines.extend(integrity::change_lines(changes));
        }
    }
    for line in &lines {
        log::warn!("{line}");
    }
    let trusted = if yes {
        true
    } else if std::io::stdin().is_terminal() {
        prompts::get_confirmation_from_user(&i18n::prompt_store_ack(name))?
    } else {
        anyhow::bail!(i18n::error_store_ack_needs_yes(name));
    };
    if !trusted {
        anyhow::bail!(i18n::error_store_ack_declined(name));
    }
    integrity::acknowledge(registration.path(), &store, pending)?;
    i18n::store_ack_success(name);
    Ok(())
}

fn exec(
    configuration: &Configuration,
    store_name: Option<&String>,
    command: &[String],
) -> anyhow::Result<()> {
    let registration = require_store(configuration, store_name)?;
    let store_path = registration.path();
    if let Some(parent) = store_path.parent() {
        if let Some((binary, rest)) = command.split_first() {
            let status = Command::new(binary)
                .args(rest)
                .env("PASEJO_EXEC_STORE_PATH", store_path)
                .env("PASEJO_EXEC_STORE_PARENT", parent)
                .env("PASEJO_EXEC_COMMAND", binary)
                .current_dir(parent)
                .status()
                .with_context(|| i18n::error_failed_to_run_command(binary))?;
            if !status.success() {
                let exit = status
                    .code()
                    .map_or_else(|| String::from("signal"), |c| c.to_string());
                anyhow::bail!(i18n::error_command_exited_with(binary, &exit));
            }
        }
    } else {
        anyhow::bail!(i18n::error_cannot_get_store_parent())
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use assert_fs::TempDir;
    use assert_fs::prelude::*;

    use super::*;

    #[test]
    fn delete_store_file_if_requested_does_nothing_when_remove_data_is_false() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();

        delete_store_file_if_requested(file.path(), false).unwrap();

        assert!(
            file.path().exists(),
            "file must remain when remove_data=false"
        );
    }

    #[test]
    fn delete_store_file_if_requested_deletes_existing_file() {
        let temp = TempDir::new().unwrap();
        let file = temp.child("store");
        file.write_str("payload").unwrap();

        delete_store_file_if_requested(file.path(), true).unwrap();

        assert!(!file.path().exists());
    }

    #[test]
    fn delete_store_file_if_requested_is_noop_when_file_already_missing() {
        let temp = TempDir::new().unwrap();
        let missing = temp.child("never-existed");

        delete_store_file_if_requested(missing.path(), true).unwrap();
    }

    #[test]
    fn delete_store_file_if_requested_fails_when_path_is_a_directory() {
        // A path pointing at a directory triggers a reliable remove_file
        // failure across platforms — used here to confirm the helper
        // surfaces the error to its caller instead of swallowing it.
        let temp = TempDir::new().unwrap();
        let dir = temp.child("not-a-file");
        dir.create_dir_all().unwrap();

        let result = delete_store_file_if_requested(dir.path(), true);

        assert!(result.is_err());
        assert!(dir.path().exists(), "directory must remain on failure");
    }

    #[test]
    fn delete_cache_dir_if_requested_removes_the_directory_only_when_asked() {
        let temp = TempDir::new().unwrap();
        let dir = temp.child("cache");
        dir.child("pin.json").write_str("null").unwrap();

        assert!(!delete_cache_dir_if_requested(dir.path(), false).unwrap());
        assert!(dir.path().exists());
        assert!(delete_cache_dir_if_requested(dir.path(), true).unwrap());
        assert!(!dir.path().exists());
        assert!(!delete_cache_dir_if_requested(dir.path(), true).unwrap());
    }
}
