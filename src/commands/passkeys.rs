// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo passkey`: listing and removing the passkeys of a store, and the
//! store setting that decides whether it accepts passkeys.
//!
//! A passkey's private key is never printed. Listing reads only what a
//! query may see (relying party, user name), from the lookup object of a
//! remote store.

use pasejo_protocol::passkey::PasskeyError;

use crate::cli::{i18n, prompts};
use crate::commands::store_op::{OpenStore, StoreMutation, with_store_fetching};
use crate::models::cli::{PasskeyCommands, PasskeySetting};
use crate::models::configuration::Configuration;
use crate::models::password_store::PasswordStore;
use crate::remote::funnel::{Fetch, Opened};

pub fn dispatch(
    command: &PasskeyCommands,
    configuration: &Configuration,
    offline: bool,
) -> anyhow::Result<()> {
    match command {
        PasskeyCommands::List(args) => {
            list(configuration, args.store_selection.store.as_ref(), offline)
        }
        PasskeyCommands::Remove(args) => remove(
            configuration,
            args.store_selection.store.as_ref(),
            args.force,
            &args.name,
            offline,
        ),
        PasskeyCommands::Setting(args) => setting(
            configuration,
            args.store_selection.store.as_ref(),
            args.value,
            offline,
        ),
    }
}

fn list(
    configuration: &Configuration,
    store_name: Option<&String>,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::Lookup,
        |_, store| {
            for (name, passkey) in &store.passkeys {
                i18n::passkey_list_item(name, &passkey.rp_id, &passkey.user_name);
            }
            Ok(((), StoreMutation::Unchanged))
        },
    )
}

fn remove(
    configuration: &Configuration,
    store_name: Option<&String>,
    force: bool,
    name: &str,
    offline: bool,
) -> anyhow::Result<()> {
    with_store_fetching(
        configuration,
        store_name,
        offline,
        &Fetch::Names,
        |_, store| {
            if !store.passkeys.contains_key(name) {
                anyhow::bail!(i18n::error_no_passkey_found(name));
            }
            let allowed =
                force || prompts::get_confirmation_from_user(&i18n::prompt_remove_passkey())?;
            if !allowed {
                anyhow::bail!(i18n::error_not_allowed_to_remove_passkey(name));
            }
            store.passkeys.remove(name);
            i18n::passkey_removed(name);
            Ok(((), StoreMutation::Modified))
        },
    )
}

fn setting(
    configuration: &Configuration,
    store_name: Option<&String>,
    value: Option<PasskeySetting>,
    offline: bool,
) -> anyhow::Result<()> {
    let allows = value == Some(PasskeySetting::Allow);
    // Only the passkeys themselves say whether one holds a PRF secret.
    let fetch = if allows {
        Fetch::Passkeys
    } else {
        Fetch::Names
    };
    let mut open = crate::commands::store_op::open_store_fetching(
        configuration,
        store_name,
        offline,
        &fetch,
        None,
    )?;
    let readers = readers(&open);
    let wanted = value.map(|value| match value {
        PasskeySetting::Allow => Some(true),
        PasskeySetting::Refuse => Some(false),
        PasskeySetting::Default => None,
    });
    let changed = wanted.is_some_and(|wanted| wanted != open.store.settings.passkeys);
    if let Some(wanted) = wanted {
        open.store.settings.passkeys = wanted;
    }
    if changed {
        crate::commands::store_op::persist(open.registration, &mut open.remote, &open.store)?;
    }
    let OpenStore {
        lock, hooks, store, ..
    } = open;
    drop(lock);
    print_setting(&store, readers);
    if allows && store.holds_prf_passkey() {
        i18n::passkey_setting_allowed_prf();
    }
    if changed {
        crate::commands::store_op::push(hooks.as_ref())?;
    }
    Ok(())
}

fn print_setting(store: &PasswordStore, readers: usize) {
    match store.settings.passkeys {
        Some(true) => i18n::passkey_setting_allowed(),
        Some(false) => i18n::passkey_setting_refused(),
        None if pasejo_protocol::passkey::allowed(None, readers) => {
            i18n::passkey_setting_default_accepts();
        }
        None => i18n::passkey_setting_default_refuses(),
    }
}

/// How many people read the opened store: the people with a grant on a
/// remote store, the recipients of a file store. A person holding several
/// keys of a file store counts once per key, since the file does not say
/// whose keys they are.
pub fn readers(open: &OpenStore<'_>) -> usize {
    open.remote
        .as_ref()
        .map_or(open.store.recipients.len(), |opened| remote_readers(opened))
}

/// How many people hold a grant on an opened remote store now.
pub fn remote_readers(opened: &Opened) -> usize {
    opened
        .backend
        .log()
        .state()
        .store_users(opened.store, opened.remote.client.now())
        .len()
}

/// Whether the opened store accepts new passkeys.
pub fn accepts(open: &OpenStore<'_>) -> bool {
    pasejo_protocol::passkey::allowed(open.store.settings.passkeys, readers(open))
}

/// The localized reason a passkey is unusable.
pub fn invalid(name: &str, error: &PasskeyError) -> String {
    let reason = match error {
        PasskeyError::RpId => "rp-id",
        PasskeyError::CredentialId => "credential-id",
        PasskeyError::UserHandle => "user-handle",
        PasskeyError::UserName => "user-name",
        PasskeyError::Algorithm(_) => "algorithm",
        PasskeyError::Key => "key",
        PasskeyError::Prf => "prf",
    };
    i18n::error_invalid_passkey(name, reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_passkey_error_has_its_own_localized_reason() {
        i18n::init_for_tests();
        let reasons: Vec<String> = [
            PasskeyError::RpId,
            PasskeyError::CredentialId,
            PasskeyError::UserHandle,
            PasskeyError::UserName,
            PasskeyError::Algorithm(-257),
            PasskeyError::Key,
            PasskeyError::Prf,
        ]
        .iter()
        .map(|error| invalid("x", error))
        .collect();
        for (index, reason) in reasons.iter().enumerate() {
            assert!(!reason.contains("No localization"), "{reason}");
            assert!(
                reasons[index + 1..].iter().all(|other| other != reason),
                "{reason}"
            );
        }
    }
}
