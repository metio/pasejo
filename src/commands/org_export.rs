// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org export`: the organization's archive, signed by its server,
//! written to a file for `pasejo-server import` on another server.

use std::fs;

use anyhow::Result;
use pasejo_client::archive::{self, ExportError};
use pasejo_protocol::api::ErrorCode;

use crate::cli::{atomic_write, i18n};
use crate::commands::org::OrgContext;
use crate::models::cli::OrgExportArgs;
use crate::models::configuration::Configuration;
use crate::remote::errors;

pub fn export(configuration: &Configuration, args: &OrgExportArgs) -> Result<()> {
    let output = args.output.display().to_string();
    if !args.force && fs::symlink_metadata(&args.output).is_ok() {
        anyhow::bail!(i18n::error_org_export_output_exists(&output));
    }
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let server = &context.remote.server;
    let pinned = context.server_key()?;
    let mut source = context
        .remote
        .client
        .export_org_reader(context.id(), archive::LIMIT)
        .map_err(|error| {
            if error.code() == Some(ErrorCode::Forbidden) {
                anyhow::Error::new(error)
                    .context(i18n::error_org_export_admin_only(&context.org.name))
            } else {
                let message = errors::message(&error);
                anyhow::Error::new(error).context(message)
            }
        })?;
    atomic_write::write_streamed(&args.output, |file, tmp| {
        archive::copy_checked(&mut source, file, &pinned)
            .map(|_| ())
            .map_err(|error| localize(error, &server.url, tmp))
    })?;
    i18n::org_exported(&context.org.name, &output);
    println!("{}", archive::import_key(&pinned));
    Ok(())
}

/// Words why the archive of the server at `url` was not written to `tmp`,
/// keeping the cause in the chain.
fn localize(error: ExportError, url: &str, tmp: &str) -> anyhow::Error {
    match error {
        ExportError::NotAnArchive => anyhow::anyhow!(i18n::error_org_export_not_an_archive()),
        ExportError::OtherKey => anyhow::anyhow!(i18n::error_org_export_key_mismatch(url)),
        ExportError::Download(cause) => {
            anyhow::Error::new(cause).context(i18n::error_org_export_download_failed())
        }
        ExportError::Write(cause) => {
            anyhow::Error::new(cause).context(i18n::error_failed_to_write_file(tmp))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn every_failure_is_worded_and_keeps_its_cause() {
        i18n::init_for_tests();
        let worded = |error| localize(error, "https://pasejo.example", "archive.tmp");
        assert_eq!(
            worded(ExportError::NotAnArchive).to_string(),
            i18n::error_org_export_not_an_archive()
        );
        let other = worded(ExportError::OtherKey).to_string();
        assert!(other.contains("https://pasejo.example"), "{other}");
        let download = worded(ExportError::Download(io::Error::other("connection reset")));
        assert_eq!(
            download.to_string(),
            i18n::error_org_export_download_failed()
        );
        assert!(format!("{download:#}").contains("connection reset"));
        let write = worded(ExportError::Write(io::Error::other("disk full")));
        assert!(write.to_string().contains("archive.tmp"), "{write}");
        assert!(format!("{write:#}").contains("disk full"));
    }
}
