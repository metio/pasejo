// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Paper key files on this computer. A file holds the paper device's keys
//! in clear, which is why it is readable by its owner only, never replaces
//! another file, and is printed and kept offline. `pasejo_client::paper`
//! defines its text.

use std::fs;
use std::io::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use pasejo_client::paper::{PaperError, PaperKey};
use zeroize::Zeroizing;

use crate::cli::i18n;

/// Writes `key` to `path`, which must not exist, readable by its owner
/// only.
///
/// # Errors
///
/// Fails when `path` exists or cannot be written.
pub fn write(key: &PaperKey, path: &Path) -> Result<()> {
    let display = path.display().to_string();
    let text = key
        .to_text()
        .with_context(|| i18n::error_remote_paper_key_unwritable(&display))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            anyhow::anyhow!(i18n::error_remote_paper_key_exists(&display))
        } else {
            anyhow::Error::new(error).context(i18n::error_remote_paper_key_unwritable(&display))
        }
    })?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .with_context(|| i18n::error_remote_paper_key_unwritable(&display))
}

/// Reads the paper key in the file at `path`.
///
/// # Errors
///
/// Fails when the file cannot be read or holds no paper key.
pub fn read(path: &Path) -> Result<PaperKey> {
    let display = path.display().to_string();
    let text = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| i18n::error_remote_paper_key_unreadable(&display))?,
    );
    PaperKey::parse(&text).map_err(|error| worded(error, path))
}

/// The localized error for `error`, which using the paper key file at
/// `path` ended with.
pub fn worded(error: PaperError, path: &Path) -> anyhow::Error {
    let message = match error {
        PaperError::Client(error) => {
            let message = crate::remote::errors::message(&error);
            return anyhow::Error::new(error).context(message);
        }
        PaperError::Malformed => i18n::error_remote_paper_key_invalid(&path.display().to_string()),
        PaperError::Inactive { device, org_name } => {
            i18n::error_remote_paper_device_inactive(&device.to_string(), &org_name)
        }
        PaperError::UnknownDevice(device) => i18n::error_remote_unknown_device(&device.to_string()),
        PaperError::OtherUser(device) => i18n::error_remote_paper_other_user(&device.to_string()),
        PaperError::Unconfirmed { fingerprint, .. } => {
            i18n::error_remote_fingerprint_mismatch(&fingerprint)
        }
    };
    anyhow::anyhow!(message)
}

#[cfg(test)]
mod tests {
    use pasejo_client::Error;
    use pasejo_protocol::Id;

    use super::*;

    const KEY: &str = include_str!("../../crates/pasejo-client/tests/fixtures/paper-v2.toml");

    #[test]
    fn a_written_key_reads_back_and_is_private() {
        i18n::init_for_tests();
        let dir = assert_fs::TempDir::new().unwrap();
        let path = dir.path().join("paper.toml");
        let key = PaperKey::parse(KEY).ok().unwrap();
        write(&key, &path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), KEY);
        assert_eq!(read(&path).ok().unwrap().device, key.device);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::write(&path, "taken").unwrap();
        let error = write(&key, &path).unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");
        assert_eq!(fs::read_to_string(&path).unwrap(), "taken");
    }

    #[test]
    fn files_without_a_paper_key_are_refused() {
        i18n::init_for_tests();
        let dir = assert_fs::TempDir::new().unwrap();
        let path = dir.path().join("paper.toml");
        fs::write(&path, KEY.replace("version = 2", "version = 1")).unwrap();
        let error = format!("{:#}", read(&path).err().unwrap());
        assert_eq!(
            error,
            format!("{} is not a paper key file.", path.display())
        );
        let missing = format!("{:#}", read(&dir.path().join("missing")).err().unwrap());
        assert!(missing.contains("Could not read"), "{missing}");
    }

    #[test]
    fn every_paper_error_has_a_localized_message() {
        i18n::init_for_tests();
        let device = Id::random();
        for (error, expected) in [
            (PaperError::Malformed, "is not a paper key file"),
            (
                PaperError::Inactive {
                    device,
                    org_name: "Acme".into(),
                },
                "is not active in",
            ),
            (PaperError::UnknownDevice(device), &device.to_string()),
            (PaperError::OtherUser(device), "belongs to another person"),
            (
                PaperError::Unconfirmed {
                    device,
                    fingerprint: "0123 4567".into(),
                },
                "0123 4567",
            ),
            (PaperError::Client(Error::NoSession), "not signed in"),
        ] {
            let text = format!("{:#}", worded(error, Path::new("paper.toml")));
            assert!(text.contains(expected), "{text}");
            assert!(!text.contains("No localization"), "{text}");
        }
    }
}
