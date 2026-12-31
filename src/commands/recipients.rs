// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::time::Duration;

use anyhow::{Context, Result};
use pasejo_store::recipient::mixed_protection;

use crate::cli::atomic_write;
use crate::cli::i18n;
use crate::commands::store_op::{
    OpenStore, StoreMutation, open_or_create_store, push, require_file_store, require_store,
    with_file_store,
};
use crate::models::cli::RecipientCommands;
use crate::models::configuration::{
    Configuration, DEFAULT_KEY_DOWNLOAD_TIMEOUT_SECONDS, decrypt_store_bytes, encrypt_store,
    encrypt_store_to_bytes,
};
use crate::models::password_store::Recipient;
use crate::recipients;
use crate::recipients::{protection, public_key};

pub fn dispatch(
    command: &RecipientCommands,
    configuration: &Configuration,
    offline: bool,
) -> Result<()> {
    let store_name = match command {
        RecipientCommands::Add(args) => args.store_selection.store.as_ref(),
        RecipientCommands::Remove(args) => args.store_selection.store.as_ref(),
        RecipientCommands::List(args) => args.store_selection.store.as_ref(),
    };
    require_file_store(require_store(configuration, store_name)?)?;
    match command {
        RecipientCommands::Add(args) => {
            let download_timeout = Duration::from_secs(
                configuration
                    .key_download_timeout_seconds
                    .unwrap_or(DEFAULT_KEY_DOWNLOAD_TIMEOUT_SECONDS),
            );
            add(
                configuration,
                args.store_selection.store.as_ref(),
                &public_key::get(&args.keys, download_timeout)?,
                args.name.as_ref(),
                args.replace,
                args.allow_classic,
                offline,
            )
        }
        RecipientCommands::Remove(args) => remove(
            configuration,
            args.store_selection.store.as_ref(),
            &args.public_key,
            args.ignore_unknown,
            offline,
        ),
        RecipientCommands::List(args) => {
            list(configuration, args.store_selection.store.as_ref(), offline)
        }
    }
}

/// Recipient `add` is the bootstrap path: if the store file does not yet
/// exist on disk we cannot pull or decrypt, so we start from an empty
/// `PasswordStore`. This makes it the one command that can't use
/// [`with_file_store`]; it goes through [`open_or_create_store`] so both the
/// bootstrap and the update of an existing store happen under the store
/// lock.
///
/// With `replace`, the new keys become the store's only recipients. age
/// refuses to encrypt to post-quantum and classic recipients together, so
/// replacing every recipient in one write is how a store moves to
/// post-quantum keys. The store is written only when one of the configured
/// identities opens the new file, so a replacement cannot lock its user
/// out.
///
/// A store without classic recipients takes a classic one only with
/// `allow_classic`, because whoever breaks a classic key with a quantum
/// computer could decrypt the store. Mixing classic recipients into a
/// post-quantum store stays refused regardless, since age refuses to
/// encrypt to both.
fn add(
    configuration: &Configuration,
    store_name: Option<&String>,
    public_keys: &[(String, String)],
    name: Option<&String>,
    replace: bool,
    allow_classic: bool,
    offline: bool,
) -> Result<()> {
    let OpenStore {
        registration,
        hooks,
        lock,
        mut store,
        ..
    } = open_or_create_store(configuration, store_name, offline)?;
    let was_classic = protection::first_classic(&store.recipients).is_some();

    for public_key in public_keys {
        if let Some(recipient) = store
            .recipients
            .iter_mut()
            .find(|recipient| public_key::normalize(&recipient.public_key) == public_key.0)
        {
            if let Some(name) = name {
                name.clone_into(&mut recipient.name);
            }
        } else {
            store.recipients.push(Recipient {
                public_key: public_key.0.clone(),
                name: name.map_or(&public_key.1, |value| value).clone(),
            });
        }
    }

    let replaced: Vec<Recipient> = if replace {
        let (kept, dropped) =
            std::mem::take(&mut store.recipients)
                .into_iter()
                .partition(|recipient| {
                    public_keys
                        .iter()
                        .any(|key| public_key::normalize(&recipient.public_key) == key.0)
                });
        store.recipients = kept;
        dropped
    } else {
        vec![]
    };

    if let Some(classic) = protection::first_classic(&store.recipients)
        && !allow_classic
        && !was_classic
        && mixed_protection(store.recipients.iter().map(|r| r.public_key.as_str())).is_none()
    {
        anyhow::bail!(i18n::error_classic_recipient_needs_allow_classic(
            &protection::label(classic)
        ));
    }

    if replace {
        if !replaced.is_empty() {
            pasejo_store::integrity::rotate_store_key(&mut store);
        }
        let prepared = crate::integrity::prepare(registration.path(), &store)?;
        let encrypted =
            encrypt_store_to_bytes(&prepared).context(i18n::error_cannot_encrypt_store())?;
        let identities = configuration
            .read_identities(registration)
            .context(i18n::error_replacement_locks_identities_out())?;
        decrypt_store_bytes(&encrypted, &identities)
            .context(i18n::error_replacement_locks_identities_out())?;
        atomic_write::write(registration.path(), &encrypted)?;
        crate::integrity::record(registration.path(), &prepared)?;
    } else {
        encrypt_store(registration, &store).context(i18n::error_cannot_encrypt_store())?;
    }
    drop(lock);

    for recipient in &replaced {
        i18n::recipient_removed(&recipient.public_key);
    }
    for public_key in public_keys {
        i18n::recipient_added(&public_key.0);
    }
    if !allow_classic {
        protection::warn_if_classic(&registration.name, &store.recipients);
    }

    if configuration.identities.is_empty() && registration.identities.is_empty() {
        i18n::no_identities_exist_yet(&registration.name);
    }

    push(hooks.as_ref())?;
    Ok(())
}

fn remove(
    configuration: &Configuration,
    store_name: Option<&String>,
    public_key: &str,
    ignore_unknown: bool,
    offline: bool,
) -> Result<()> {
    let public_key = public_key::normalize(public_key);
    let matches =
        |recipient: &Recipient| public_key::normalize(&recipient.public_key) == public_key;
    with_file_store(configuration, store_name, offline, |_, store| {
        if !store.recipients.is_empty() && store.recipients.iter().all(matches) {
            anyhow::bail!(i18n::error_cannot_remove_last_recipient())
        }
        if !store.recipients.iter().any(matches) {
            if ignore_unknown {
                i18n::recipient_does_not_exist_ignored(&public_key);
                return Ok(((), StoreMutation::Unchanged));
            }
            anyhow::bail!(i18n::error_recipient_not_found_in_store());
        }
        store.recipients.retain(|recipient| !matches(recipient));
        // The removed recipient knows the current store key; the next
        // version carries a fresh one.
        pasejo_store::integrity::rotate_store_key(store);
        i18n::recipient_removed(&public_key);
        Ok(((), StoreMutation::Modified))
    })
}

fn list(configuration: &Configuration, store_name: Option<&String>, offline: bool) -> Result<()> {
    with_file_store(configuration, store_name, offline, |_, store| {
        for recipient in &store.recipients {
            println!(
                "{}",
                recipients::format_recipient(&recipient.public_key, &recipient.name)
            );
        }
        Ok(((), StoreMutation::Unchanged))
    })
}
