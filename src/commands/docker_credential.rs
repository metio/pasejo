// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::env;
use std::io;
use std::mem;
use std::process;
use std::time::Duration;

use anyhow::Result;
use pasejo_match::parser;
use pasejo_protocol::policy::Action;
use zeroize::Zeroizing;

use crate::cli::environment_variables::PASEJO_HOOK_LOCKED_STORES;
use crate::cli::i18n;
use crate::commands::store_op::{self, Prompts, ReadStore};
use crate::docker_credential::protocol::{
    self, Answer, NO_SERVER_URL, NO_USERNAME, NOT_FOUND, Reply,
};
use crate::docker_credential::registry::Registry;
use crate::docker_credential::select::{self, Choice};
use crate::hooks::reentry;
use crate::models::cli::{DockerCredentialArgs, DockerCredentialOperation};
use crate::models::configuration::{Configuration, StoreRegistration};
use crate::remote::funnel::Fetch;

/// How long a request waits for another pasejo process to release the store.
/// Clients wait for their helper without a limit of their own.
const DOCKER_CREDENTIAL_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Answers a client's request on standard output. A refusal ends the
/// process with status 1 here: clients read its message from standard
/// output, so the error `main` would print adds nothing.
pub fn dispatch(
    args: &DockerCredentialArgs,
    configuration: &Configuration,
    offline: bool,
) -> Result<()> {
    let reply = reply(args, configuration, offline)?;
    reply.write(io::stdout().lock())?;
    if matches!(reply, Reply::Refusal(_)) {
        process::exit(1);
    }
    Ok(())
}

fn reply(
    args: &DockerCredentialArgs,
    configuration: &Configuration,
    offline: bool,
) -> Result<Reply> {
    match args.operation {
        DockerCredentialOperation::Get => {
            let server_url = protocol::read_server_url(io::stdin().lock())?;
            if server_url.as_deref() == Some("") {
                return Ok(Reply::Refusal(NO_SERVER_URL.to_owned()));
            }
            let Some((server_url, registry)) = server_url
                .and_then(|server_url| Registry::parse(&server_url).map(|name| (server_url, name)))
            else {
                return Ok(Reply::Refusal(NOT_FOUND.to_owned()));
            };
            Ok(from_store(args, configuration, |registration| {
                get(
                    args,
                    configuration,
                    registration,
                    &server_url,
                    &registry,
                    offline,
                )
            }))
        }
        DockerCredentialOperation::List => Ok(from_store(args, configuration, |registration| {
            let opened = open(configuration, registration, offline)?;
            let usernames = select::list(&opened.store.secrets, &args.username_keys);
            Ok(Reply::logins(&usernames)?)
        })),
        DockerCredentialOperation::Store | DockerCredentialOperation::Erase => {
            protocol::drain(io::stdin().lock())?;
            let message = i18n::docker_credential_read_only();
            log::warn!("{message}");
            Ok(Reply::Refusal(message))
        }
        DockerCredentialOperation::Version => Ok(Reply::Answer(Zeroizing::new(
            format!(
                "docker-credential-pasejo (pasejo) {}\n",
                env!("CARGO_PKG_VERSION")
            )
            .into_bytes(),
        ))),
    }
}

/// What `answer` makes of the selected store. A failure is explained on
/// standard error and refused without its details, which may name paths.
fn from_store(
    args: &DockerCredentialArgs,
    configuration: &Configuration,
    answer: impl FnOnce(&StoreRegistration) -> Result<Reply>,
) -> Reply {
    let registration = match store_op::require_store(configuration, args.store.store.as_ref()) {
        Ok(registration) => registration,
        Err(error) => {
            log::warn!("{error:#}");
            return refused();
        }
    };
    if registration.remote.is_none()
        && reentry::listed(
            env::var_os(PASEJO_HOOK_LOCKED_STORES).as_deref(),
            &store_op::store_lock_path(registration.path()),
        )
    {
        i18n::docker_credential_store_in_pull_hook(&registration.name);
        return refused();
    }
    answer(registration).unwrap_or_else(|error| {
        i18n::docker_credential_failed(&registration.name, &format!("{error:#}"));
        refused()
    })
}

fn refused() -> Reply {
    Reply::Refusal(i18n::docker_credential_refused())
}

fn open(
    configuration: &Configuration,
    registration: &StoreRegistration,
    offline: bool,
) -> Result<ReadStore> {
    store_op::read_store(
        configuration,
        registration,
        DOCKER_CREDENTIAL_LOCK_WAIT,
        offline,
        &Fetch::Lookup,
        Action::Fill,
        Prompts::PinentryWithPassphrases,
    )
}

/// The login of the one secret of `registration` that names `registry`.
fn get(
    args: &DockerCredentialArgs,
    configuration: &Configuration,
    registration: &StoreRegistration,
    server_url: &str,
    registry: &Registry,
    offline: bool,
) -> Result<Reply> {
    let ReadStore { mut store, remote } = open(configuration, registration, offline)?;
    let mut choice = select::choose(&store.secrets, registry, &args.username_keys);
    if let (Choice::Release(name), Some(remote)) = (&choice, &remote) {
        let Some(mut value) = remote.fetch_secret(name)? else {
            return Ok(Reply::Refusal(NOT_FOUND.to_owned()));
        };
        store.secrets.insert(name.clone(), mem::take(&mut *value));
        // The lookup text chose the secret; the secret itself decides.
        choice = select::choose(&store.secrets, registry, &args.username_keys);
    }
    let name = match choice {
        Choice::Release(name) => name,
        refusal => return Ok(refuse(registration, registry, &refusal)),
    };
    let secret = &store.secrets[&name];
    let username =
        Zeroizing::new(select::username(secret, &args.username_keys).unwrap_or_default());
    let password = Zeroizing::new(
        parser::parse_secret(secret, &[], &[])
            .password
            .unwrap_or_default(),
    );
    Ok(Reply::login(&Answer {
        server_url,
        username: &username,
        secret: &password,
    })?)
}

/// Explains on standard error why no secret is released for `registry`.
fn refuse(registration: &StoreRegistration, registry: &Registry, choice: &Choice) -> Reply {
    let store = &registration.name;
    match choice {
        Choice::Several(names) => {
            i18n::docker_credential_several_matches(
                store,
                &registry.server_url(),
                &names.join(", "),
            );
            refused()
        }
        Choice::NeedsConfirmation(name) => {
            i18n::docker_credential_needs_confirmation(store, name);
            refused()
        }
        Choice::NoUsername(name) => {
            i18n::docker_credential_no_username(store, name);
            Reply::Refusal(NO_USERNAME.to_owned())
        }
        Choice::NotFound | Choice::Release(_) => Reply::Refusal(NOT_FOUND.to_owned()),
    }
}
