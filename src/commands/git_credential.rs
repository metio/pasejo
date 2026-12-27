// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::env;
use std::io;
use std::mem;
use std::time::Duration;

use anyhow::Result;
use pasejo_match::matcher::{self, Credential};
use pasejo_protocol::policy::Action;

use crate::cli::environment_variables::PASEJO_HOOK_LOCKED_STORES;
use crate::cli::i18n;
use crate::commands::store_op::{self, Prompts};
use crate::git_credential::protocol::{self, Answer, Request};
use crate::git_credential::select::{self, Choice};
use crate::hooks::reentry;
use crate::models::cli::GitCredentialArgs;
use crate::models::configuration::{Configuration, StoreRegistration};
use crate::remote::funnel::Fetch;

/// How long a request waits for another pasejo process to release the store.
/// Git waits for its helper without a limit of its own.
const GIT_CREDENTIAL_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Answers git's request on standard input. Git moves on to its next helper
/// or its prompt when nothing is written, so every outcome without a
/// credential is a success with empty output.
pub fn dispatch(
    args: &GitCredentialArgs,
    configuration: &Configuration,
    offline: bool,
) -> Result<()> {
    if args.operation != "get" {
        // `store`, `erase` and operations git may add later: the helper is
        // read-only, and gitcredentials(7) asks such helpers to ignore them.
        return Ok(protocol::drain(io::stdin().lock())?);
    }
    let Some(request) = Request::read(io::stdin().lock())? else {
        return Ok(());
    };
    let Some(origin) = select::origin(&request) else {
        return Ok(());
    };
    let registration = match store_op::require_store(configuration, args.store.store.as_ref()) {
        Ok(registration) => registration,
        Err(error) => {
            log::warn!("{error:#}");
            return Ok(());
        }
    };
    let lock_path = store_op::store_lock_path(registration.path());
    if reentry::listed(
        env::var_os(PASEJO_HOOK_LOCKED_STORES).as_deref(),
        &lock_path,
    ) {
        i18n::git_credential_store_in_pull_hook(&registration.name);
        return Ok(());
    }
    match credential(
        args,
        configuration,
        registration,
        &request,
        &origin,
        offline,
    ) {
        Ok(Some(credential)) => answer(registration, &credential),
        Ok(None) => Ok(()),
        Err(error) => {
            i18n::git_credential_failed(&registration.name, &format!("{error:#}"));
            Ok(())
        }
    }
}

/// The credential of the one secret of `registration` that answers
/// `request`. The store lock is released on return.
fn credential(
    args: &GitCredentialArgs,
    configuration: &Configuration,
    registration: &StoreRegistration,
    request: &Request,
    origin: &str,
    offline: bool,
) -> Result<Option<Credential>> {
    let lock = store_op::try_acquire_store_lock(registration.path(), GIT_CREDENTIAL_LOCK_WAIT)?;
    let mut opened = store_op::open_locked(
        configuration,
        registration,
        lock,
        offline,
        false,
        &Fetch::Lookup,
        Some(Action::Fill),
        Prompts::PinentryWithPassphrases,
    )?;
    let name = match select::choose(
        &opened.store,
        &registration.name,
        origin,
        request.username.as_deref(),
        &args.uri_keys,
        &args.username_keys,
    ) {
        Choice::Nothing => return Ok(None),
        Choice::Several(names) => {
            i18n::git_credential_several_matches(
                &registration.name,
                request.host.as_deref().unwrap_or_default(),
                &names.join(", "),
            );
            return Ok(None);
        }
        Choice::NeedsConfirmation(name) => {
            i18n::git_credential_needs_confirmation(&registration.name, &name);
            return Ok(None);
        }
        Choice::Release(name) => name,
    };
    if let Some(remote) = &opened.remote {
        let Some(mut value) = remote.fetch_secret(&name)? else {
            return Ok(None);
        };
        opened
            .store
            .secrets
            .insert(name.clone(), mem::take(&mut *value));
    }
    Ok(matcher::reveal(
        &opened.store.secrets,
        &registration.name,
        origin,
        &name,
        &args.uri_keys,
        &args.username_keys,
        || None,
    )
    // Git would try an empty password instead of asking for one.
    .filter(|credential| !credential.password.is_empty()))
}

fn answer(registration: &StoreRegistration, credential: &Credential) -> Result<()> {
    let answer = Answer {
        username: &credential.username,
        password: &credential.password,
    };
    if !answer.is_safe() {
        i18n::git_credential_unsafe_value(&registration.name, &credential.name);
        return Ok(());
    }
    Ok(answer.write(io::stdout().lock())?)
}
