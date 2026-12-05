// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo org export`: the organization's archive, signed by its server,
//! written to a file for `pasejo-server import` on another server.

use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::PublicKey;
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
    /// The server's checkpoint key, which signs the archive.
    key: PublicKey,
}

pub fn export(configuration: &Configuration, args: &OrgExportArgs) -> Result<()> {
    let output = args.output.display().to_string();
    if !args.force && fs::symlink_metadata(&args.output).is_ok() {
        anyhow::bail!(i18n::error_org_export_output_exists(&output));
    }
    let context = OrgContext::open(configuration, args.org_selection.org.as_deref())?;
    let server = &context.remote.server;
    let pinned = context.server_key()?;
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
    // `pasejo-server import --source-key` takes the key's bytes in
    // unpadded base64url; the algorithm is the only one servers accept.
    println!("{}", b64(pinned.bytes()));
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
/// the pinned one, so an archive naming another key would not import.
fn check(file: &mut File, pinned: &PublicKey, url: &str) -> Result<()> {
    file.seek(SeekFrom::Start(0))
        .context(i18n::error_org_export_not_an_archive())?;
    let header: Header = serde_json::from_reader(BufReader::new(&mut *file))
        .context(i18n::error_org_export_not_an_archive())?;
    if header.format != FORMAT {
        anyhow::bail!(i18n::error_org_export_not_an_archive());
    }
    if header.key != *pinned {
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

    fn key(byte: u8) -> PublicKey {
        PublicKey::MlDsa87P384(pasejo_protocol::encoding::Bytes(vec![byte; 2689]))
    }

    fn archive(format: &str, key: &PublicKey) -> String {
        format!(
            r#"{{"format":"{format}","key":{},"signature":"S","archive":{{"org":"o"}}}}"#,
            serde_json::to_string(key).unwrap()
        )
    }

    fn checked(contents: &str, key: &PublicKey) -> Result<()> {
        let dir = TempDir::new().unwrap();
        let mut file = temp_file(&dir);
        file.write_all(contents.as_bytes()).unwrap();
        check(&mut file, key, "https://pasejo.example")
    }

    #[test]
    fn an_archive_naming_the_pinned_key_passes() {
        i18n::init_for_tests();
        assert!(checked(&archive(FORMAT, &key(1)), &key(1)).is_ok());
    }

    #[test]
    fn an_archive_naming_another_key_is_refused() {
        i18n::init_for_tests();
        let error = checked(&archive(FORMAT, &key(2)), &key(1)).unwrap_err();
        assert!(
            format!("{error}").contains("https://pasejo.example"),
            "{error}"
        );
    }

    #[test]
    fn other_answers_are_refused() {
        i18n::init_for_tests();
        for contents in [
            archive("pasejo-org-export/v2", &key(1)),
            // An Ed25519 key as base64 text.
            r#"{"format":"pasejo-org-export/v1","key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","signature":"S","archive":{}}"#.into(),
            r#"{"error":"nope"}"#.into(),
            "<html>".into(),
            String::new(),
        ] {
            assert!(checked(&contents, &key(1)).is_err(), "{contents}");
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
