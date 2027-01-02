// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo provider`: the secretspec provider endpoint and its registration.

use std::fs::DirBuilder;
use std::io::{self, Write};
use std::path::Path;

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
    create_directories(&directory)
        .map_err(anyhow::Error::from)
        .and_then(|()| atomic_write::write(&path, claim.as_bytes()))
        .with_context(|| i18n::error_provider_register_write_failed(&path))?;
    #[cfg(unix)]
    warn_about_hazards(&path, &executable);
    i18n::provider_registered(&args.scheme, &path);
    Ok(())
}

/// Creates `directory` and its missing parents. On Unix they are private to
/// the user whatever the umask, because secretspec refuses a claim below a
/// directory its group or others can write to. Existing directories keep
/// their mode.
fn create_directories(directory: &Path) -> io::Result<()> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(directory)
}

/// Warns about everything that makes secretspec refuse the claim just
/// written. The registration stands either way: only the user can decide to
/// change a directory other software shares.
#[cfg(unix)]
fn warn_about_hazards(claim: &Path, executable: &Path) {
    use crate::secretspec::registration::{Hazard, Stat};

    let stat = |path: &Path| std::fs::symlink_metadata(path).map(|data| Stat::from(&data));
    let Ok(claim) = std::fs::canonicalize(claim) else {
        return;
    };
    // This process created the claim, so its owner is the effective user.
    let Ok(Stat { uid: user, .. }) = stat(&claim) else {
        return;
    };
    for hazard in registration::hazards(&claim, executable, user, stat) {
        match hazard {
            Hazard::WritableDirectory(path) => i18n::provider_register_writable_directory(&path),
            Hazard::ForeignDirectory(path) => i18n::provider_register_foreign_directory(&path),
            Hazard::WritableExecutable(path) => i18n::provider_register_writable_executable(&path),
        }
    }
}
