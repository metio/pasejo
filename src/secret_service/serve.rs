// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Serves the planned collections until interrupted or replaced.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use pasejo_secret_service::backend::Collection;
use pasejo_secret_service::{ServeError, ServeOptions};

use super::collection::FileCollection;
use super::events::LoggingEvents;
use super::plan::Plan;
use super::prompter::PinentryPrompter;
use super::release;
use crate::browser::release_log::ReleaseLog;
use crate::cli::i18n;
use crate::models::configuration::Configuration;

pub fn run(
    configuration: &'static Configuration,
    plan: &Plan<'_>,
    replace: bool,
    offline: bool,
) -> Result<()> {
    make_undumpable();
    let log = ReleaseLog::<release::Access>::in_data_dir()
        .context(i18n::error_secret_service_release_log_no_data_dir())?;
    let collections: Vec<Arc<dyn Collection>> = plan
        .collections
        .iter()
        .map(|planned| {
            Arc::new(FileCollection::new(
                configuration,
                planned,
                plan.push_debounce,
                offline,
            )) as Arc<dyn Collection>
        })
        .collect();
    let stores: HashMap<String, String> = plan
        .collections
        .iter()
        .map(|planned| (planned.label.clone(), planned.registration.name.clone()))
        .collect();
    let (handle, stop) = pasejo_secret_service::stop_handle();
    ctrlc::set_handler(move || handle.stop())
        .context(i18n::error_secret_service_signal_handler())?;
    let outcome = pasejo_secret_service::serve(ServeOptions {
        collections,
        default: plan.default,
        prompter: Arc::new(PinentryPrompter),
        events: Arc::new(LoggingEvents { log, stores }),
        replace,
        stop,
    });
    match outcome {
        Ok(()) => Ok(()),
        Err(ServeError::NameTaken { pid, executable }) => {
            let owner = match (pid, executable) {
                (Some(pid), Some(executable)) => format!("{executable} ({pid})"),
                (Some(pid), None) => pid.to_string(),
                _ => i18n::secret_service_owner_unknown(),
            };
            if replace {
                anyhow::bail!(i18n::error_secret_service_replace_refused(&owner))
            }
            anyhow::bail!(i18n::error_secret_service_name_taken(&owner))
        }
        Err(ServeError::NameLost) => anyhow::bail!(i18n::error_secret_service_name_lost()),
        Err(ServeError::Bus(error)) => {
            Err(anyhow::Error::new(error).context(i18n::error_secret_service_bus()))
        }
    }
}

/// Keeps other processes of the same user from attaching with ptrace or
/// reading `/proc/<pid>/mem`, and keeps core dumps from holding decrypted
/// secrets. A failure leaves the daemon dumpable and is only logged.
fn make_undumpable() {
    // SAFETY: PR_SET_DUMPABLE with plain integer arguments touches no memory.
    let result = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if result != 0 {
        log::warn!(
            "prctl(PR_SET_DUMPABLE) failed: {}",
            std::io::Error::last_os_error()
        );
    }
}
