// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org export`: the organization's archive, signed by its server,
//! written to a file for `pasejo-server import` on another server.

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result};
use pasejo_protocol::api::ErrorCode;
use serde::Deserialize;

use crate::cli::{atomic_write, i18n};
use crate::commands::org::OrgContext;
use crate::models::cli::OrgExportArgs;
use crate::models::configuration::Configuration;
use crate::remote::errors;

/// The largest archive an export writes. The archive streams to the file,
/// so the limit bounds the disk it takes, not the memory.
const ARCHIVE_LIMIT: u64 = 4 * 1024 * 1024 * 1024;

/// The format `pasejo-server import` reads.
const FORMAT: &str = "pasejo-org-export/v1";

/// The fields of an archive file the export checks. The archive itself and
/// its signature are checked by `pasejo-server import`.
#[derive(Deserialize)]
struct Header {
    format: String,
    /// The Ed25519 half of the server's checkpoint key, which signs the
    /// archive.
    key: String,
    archive: ArchiveHeader,
}

#[derive(Deserialize)]
struct ArchiveHeader {
    /// The ML-DSA-65 half of the checkpoint key when the server's key is
    /// hybrid; the archive's Ed25519 signature covers it.
    #[serde(default)]
    server_ml_dsa_key: Option<String>,
}

/// The checkpoint key pinned for the server: the Ed25519 half the import
/// takes, and the ML-DSA-65 half once one was pinned.
struct Pinned<'a> {
    key: &'a str,
    ml_dsa_key: Option<&'a str>,
}

pub fn export(configuration: &Configuration, args: &OrgExportArgs) -> Result<()> {
    let output = args.output.display().to_string();
    if !args.force && fs::symlink_metadata(&args.output).is_ok() {
        anyhow::bail!(i18n::error_org_export_output_exists(&output));
    }
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let server = &context.remote.server;
    let pinned = Pinned {
        key: &server.checkpoint_key,
        ml_dsa_key: server.checkpoint_ml_dsa_key.as_deref(),
    };
    let mut archive = context
        .remote
        .client
        .export_org_reader(context.id(), ARCHIVE_LIMIT)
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
        copy(&mut archive, file, tmp)?;
        check(file, &pinned, &server.url)
    })?;
    i18n::org_exported(&context.org.name, &output);
    println!("{}", pinned.key);
    Ok(())
}

/// Copies the archive into `file` as it arrives, telling a broken download
/// apart from a failed write.
fn copy(archive: &mut impl Read, file: &mut File, tmp: &str) -> Result<()> {
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let read = match archive.read(&mut buffer) {
            Ok(0) => return Ok(()),
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(
                    anyhow::Error::new(error).context(i18n::error_org_export_download_failed())
                );
            }
        };
        file.write_all(&buffer[..read])
            .with_context(|| i18n::error_failed_to_write_file(tmp))?;
    }
}

/// Refuses a file that is not an archive, or that names another server key
/// than the one pinned for the server. The key printed for the import is
/// the pinned Ed25519 half, so an archive naming another key would not
/// import. Once an ML-DSA-65 half is pinned, the archive must name that
/// half too, or its hybrid checkpoints would verify against another key.
fn check(file: &mut File, pinned: &Pinned<'_>, url: &str) -> Result<()> {
    file.seek(SeekFrom::Start(0))
        .context(i18n::error_org_export_not_an_archive())?;
    let header: Header = serde_json::from_reader(BufReader::new(&mut *file))
        .context(i18n::error_org_export_not_an_archive())?;
    if header.format != FORMAT {
        anyhow::bail!(i18n::error_org_export_not_an_archive());
    }
    let ml_dsa_differs = pinned
        .ml_dsa_key
        .is_some_and(|key| header.archive.server_ml_dsa_key.as_deref() != Some(key));
    if header.key != pinned.key || ml_dsa_differs {
        anyhow::bail!(i18n::error_org_export_key_mismatch(url));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use assert_fs::TempDir;

    use super::*;

    fn temp_file(dir: &TempDir) -> File {
        File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(dir.path().join("archive.json"))
            .unwrap()
    }

    fn checked_hybrid(contents: &str, key: &str, ml_dsa_key: Option<&str>) -> Result<()> {
        let dir = TempDir::new().unwrap();
        let mut file = temp_file(&dir);
        file.write_all(contents.as_bytes()).unwrap();
        let pinned = Pinned { key, ml_dsa_key };
        check(&mut file, &pinned, "https://pasejo.example")
    }

    fn checked(contents: &str, key: &str) -> Result<()> {
        checked_hybrid(contents, key, None)
    }

    #[test]
    fn an_archive_naming_the_pinned_key_passes() {
        i18n::init_for_tests();
        let archive = r#"{"format":"pasejo-org-export/v1","key":"KEY","signature":"S","archive":{"org":"o"}}"#;
        assert!(checked(archive, "KEY").is_ok());
    }

    #[test]
    fn an_archive_naming_another_key_is_refused() {
        i18n::init_for_tests();
        let archive =
            r#"{"format":"pasejo-org-export/v1","key":"OTHER","signature":"S","archive":{}}"#;
        let error = checked(archive, "KEY").unwrap_err();
        assert!(
            format!("{error}").contains("https://pasejo.example"),
            "{error}"
        );
    }

    #[test]
    fn a_hybrid_archive_must_name_the_pinned_ml_dsa_key() {
        i18n::init_for_tests();
        let hybrid = r#"{"format":"pasejo-org-export/v1","key":"KEY","signature":"S","archive":{"server_ml_dsa_key":"MLDSA"}}"#;
        let classic =
            r#"{"format":"pasejo-org-export/v1","key":"KEY","signature":"S","archive":{}}"#;
        assert!(checked_hybrid(hybrid, "KEY", Some("MLDSA")).is_ok());
        // Nothing pinned yet: the Ed25519 half decides.
        assert!(checked_hybrid(hybrid, "KEY", None).is_ok());
        assert!(checked_hybrid(hybrid, "KEY", Some("OTHER")).is_err());
        assert!(checked_hybrid(classic, "KEY", Some("MLDSA")).is_err());
    }

    #[test]
    fn other_answers_are_refused() {
        i18n::init_for_tests();
        for contents in [
            r#"{"format":"pasejo-org-export/v2","key":"KEY","signature":"S","archive":{}}"#,
            r#"{"error":"nope"}"#,
            "<html>",
            "",
        ] {
            assert!(checked(contents, "KEY").is_err(), "{contents}");
        }
    }

    #[test]
    fn a_broken_download_is_told_apart_from_a_failed_write() {
        i18n::init_for_tests();
        struct Broken;
        impl Read for Broken {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("connection reset"))
            }
        }
        let dir = TempDir::new().unwrap();
        let mut file = temp_file(&dir);
        let error = copy(&mut Broken, &mut file, "tmp").unwrap_err();
        assert_eq!(format!("{error}"), i18n::error_org_export_download_failed());
        assert!(format!("{error:#}").contains("connection reset"));

        let dir = TempDir::new().unwrap();
        let mut file = temp_file(&dir);
        copy(&mut Cursor::new(b"archive".to_vec()), &mut file, "tmp").unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        let mut copied = String::new();
        file.read_to_string(&mut copied).unwrap();
        assert_eq!(copied, "archive");
    }
}
