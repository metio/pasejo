// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo provider`: the secretspec provider endpoint and its registration.

use std::io::Write;

use anyhow::{Context, Result, bail};

use crate::cli::{atomic_write, i18n};
use crate::models::cli::{ProviderArgs, ProviderCommands, ProviderRegisterArgs};
use crate::models::configuration::Configuration;
use crate::secretspec::{endpoint, registration};

pub fn dispatch(args: &ProviderArgs, configuration: &'static Configuration) -> Result<()> {
    match &args.command {
        None => endpoint::serve(configuration),
        Some(ProviderCommands::Register(args)) => register(args),
    }
}

/// Writes the claim secretspec finds `pasejo provider` by, naming the
/// running executable, or prints it with `--print`.
fn register(args: &ProviderRegisterArgs) -> Result<()> {
    if !registration::is_valid_scheme(&args.scheme) {
        bail!(i18n::error_provider_register_invalid_scheme(&args.scheme));
    }
    let executable = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .context(i18n::error_browser_install_manifest_no_current_exe())?;
    let claim = registration::claim(&executable);
    if args.print {
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(claim.as_bytes())?;
        return Ok(stdout.flush()?);
    }
    let directory = registration::user_directory(|name| std::env::var_os(name))
        .context(i18n::error_provider_register_no_directory())?;
    let path = directory.join(registration::file_name(&args.scheme));
    std::fs::create_dir_all(&directory)
        .map_err(anyhow::Error::from)
        .and_then(|()| atomic_write::write(&path, claim.as_bytes()))
        .with_context(|| i18n::error_provider_register_write_failed(&path))?;
    i18n::provider_registered(&args.scheme, &path);
    Ok(())
}
