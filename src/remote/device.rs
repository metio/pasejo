// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A device's files in the local data directory: its composite ML-DSA-87 +
//! ECDSA P-384 signing key, its session, the organization logs it verified
//! and when it last looked for pending devices, all mode `0600`.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use pasejo_client::Session;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::envelope::{Envelope, Signer};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::cli::atomic_write;
use crate::cli::data_dir::local_data_dir;
use crate::cli::i18n;

/// The directory of one device: `servers/<device>` in the data directory.
#[derive(Debug, Clone)]
pub struct DeviceFiles {
    dir: PathBuf,
}

/// Which stored session of a device is meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionFile {
    /// The session that reaches every organization of the user. A machine
    /// that signs in by a binding has one only from an emergency window.
    Account,
    /// The session confined to this organization.
    Org(Id),
}

#[derive(Serialize, Deserialize)]
struct StoredSession {
    token: String,
    expires: Millis,
    user: Option<Id>,
}

impl DeviceFiles {
    /// # Errors
    ///
    /// Fails when no data directory exists.
    #[cfg(test)]
    pub const fn at(dir: PathBuf) -> Self {
        Self { dir }
    }

    pub fn new(device: Id) -> Result<Self> {
        let base =
            local_data_dir().ok_or_else(|| anyhow::anyhow!(i18n::error_remote_no_data_dir()))?;
        Ok(Self {
            dir: base.join("servers").join(device.to_string()),
        })
    }

    fn signing_key_path(&self) -> PathBuf {
        self.dir.join("signing.key")
    }

    fn session_path(&self, file: SessionFile) -> PathBuf {
        match file {
            SessionFile::Account => self.dir.join("session.json"),
            SessionFile::Org(org) => self.org_sessions().join(format!("{org}.json")),
        }
    }

    fn org_sessions(&self) -> PathBuf {
        self.dir.join("sessions")
    }

    /// The sessions this device holds, expired ones included.
    ///
    /// # Errors
    ///
    /// Fails when the directory of the sessions exists but cannot be read.
    pub fn sessions(&self) -> Result<Vec<SessionFile>> {
        let mut found = Vec::new();
        if self.session_path(SessionFile::Account).exists() {
            found.push(SessionFile::Account);
        }
        match fs::read_dir(self.org_sessions()) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            entries => {
                for entry in entries? {
                    let path = entry?.path();
                    let org = path
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .and_then(|name| name.parse().ok());
                    found.extend(org.map(SessionFile::Org));
                }
            }
        }
        Ok(found)
    }

    fn log_path(&self, org: Id) -> PathBuf {
        self.dir.join("orgs").join(format!("{org}.json"))
    }

    /// Generates and stores a new signing key.
    ///
    /// # Errors
    ///
    /// Fails when the key cannot be written.
    pub fn create_signing_key(&self) -> Result<CompositeKey> {
        let key = CompositeKey::generate();
        atomic_write::write(&self.signing_key_path(), key.to_text().as_bytes())?;
        Ok(key)
    }

    /// The device's signer.
    ///
    /// # Errors
    ///
    /// Fails when the key is missing or malformed.
    pub fn signer(&self) -> Result<Arc<dyn Signer>> {
        Ok(Arc::new(self.signing_key()?))
    }

    /// # Errors
    ///
    /// Fails when the key is missing or unreadable, and when it is not a
    /// composite key in the current text form: such a device has to be
    /// registered again.
    pub fn signing_key(&self) -> Result<CompositeKey> {
        let path = self.signing_key_path();
        let display = path.display().to_string();
        let text = Zeroizing::new(
            fs::read_to_string(&path)
                .with_context(|| i18n::error_remote_signing_key_unreadable(&display))?,
        );
        CompositeKey::from_text(&text)
            .ok_or_else(|| anyhow::anyhow!(i18n::error_remote_signing_key_outdated(&display)))
    }

    /// The stored session, if one exists.
    ///
    /// # Errors
    ///
    /// Fails when the session file exists but cannot be read.
    pub fn session(&self, file: SessionFile) -> Result<Option<Session>> {
        let path = self.session_path(file);
        if !path.exists() {
            return Ok(None);
        }
        let text = Zeroizing::new(fs::read_to_string(&path)?);
        let stored: StoredSession = serde_json::from_str(&text)?;
        Ok(Some(Session {
            token: Zeroizing::new(stored.token),
            expires: stored.expires,
            user: stored.user,
        }))
    }

    /// # Errors
    ///
    /// Fails when the session cannot be written.
    pub fn save_session(&self, file: SessionFile, session: &Session) -> Result<()> {
        let stored = StoredSession {
            token: session.token.to_string(),
            expires: session.expires,
            user: session.user,
        };
        let text = Zeroizing::new(serde_json::to_string(&stored)?);
        atomic_write::write(&self.session_path(file), text.as_bytes())
    }

    /// # Errors
    ///
    /// Fails when an existing session file cannot be removed.
    pub fn clear_session(&self, file: SessionFile) -> Result<()> {
        match fs::remove_file(self.session_path(file)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// The log entries cached for `org`, unverified.
    ///
    /// # Errors
    ///
    /// Fails when the cache exists but cannot be read.
    pub fn cached_log(&self, org: Id) -> Result<Option<Vec<Envelope>>> {
        let path = self.log_path(org);
        if !path.exists() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_str(&fs::read_to_string(path)?)?))
    }

    /// # Errors
    ///
    /// Fails when the cache cannot be written.
    pub fn save_log(&self, org: Id, log: &OrgLog) -> Result<()> {
        let text = serde_json::to_string(log.entries())?;
        atomic_write::write(&self.log_path(org), text.as_bytes())
    }

    fn notices_path(&self) -> PathBuf {
        self.dir.join("notices.json")
    }

    /// When this device last looked for pending devices of its user, by
    /// organization. A missing or unreadable file counts as never.
    pub fn notice_checks(&self) -> BTreeMap<Id, Millis> {
        fs::read_to_string(self.notices_path())
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default()
    }

    /// # Errors
    ///
    /// Fails when the file cannot be written.
    pub fn save_notice_checks(&self, checks: &BTreeMap<Id, Millis>) -> Result<()> {
        let text = serde_json::to_string(checks)?;
        atomic_write::write(&self.notices_path(), text.as_bytes())
    }

    /// Removes every file of this device.
    ///
    /// # Errors
    ///
    /// Fails when the directory exists but cannot be removed.
    pub fn remove(&self) -> Result<()> {
        match fs::remove_dir_all(&self.dir) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// The default cache directory of a remote store.
    #[must_use]
    pub fn store_cache(&self, store: Id) -> PathBuf {
        self.dir.join("stores").join(store.to_string())
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::encoding::b64;

    use super::*;

    fn files() -> (assert_fs::TempDir, DeviceFiles) {
        let temp = assert_fs::TempDir::new().unwrap();
        let files = DeviceFiles::at(temp.path().join("servers").join("device"));
        (temp, files)
    }

    #[test]
    fn the_signing_key_is_written_privately_and_read_back() {
        i18n::init_for_tests();
        let (_temp, files) = files();
        assert!(files.signing_key().is_err());
        let key = files.create_signing_key().unwrap();
        assert_eq!(
            files.signing_key().unwrap().encoded_public_key(),
            key.encoded_public_key()
        );
        assert_eq!(files.signer().unwrap().public_key(), key.public_key());
        let text = fs::read_to_string(files.signing_key_path()).unwrap();
        assert!(text.starts_with("v1:mldsa87-p384:"), "{text}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(files.signing_key_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn a_malformed_signing_key_names_its_file() {
        i18n::init_for_tests();
        let (_temp, files) = files();
        fs::create_dir_all(&files.dir).unwrap();
        let body = b64(&[1; 80]);
        for text in [
            String::new(),
            "not base64!".into(),
            // An Ed25519 seed as earlier key files hold it.
            b64(&[1; 32]),
            format!("v2:mldsa87-p384:{body}"),
            format!("v1:mldsa65-ed25519:{body}"),
            format!("v1:mldsa87-p384:{}", b64(&[1; 79])),
            format!("v1:mldsa87-p384:{}", b64(&[0; 80])),
        ] {
            fs::write(files.signing_key_path(), &text).unwrap();
            let error = files.signing_key().unwrap_err().to_string();
            assert!(error.contains("signing.key"), "{text}: {error}");
            assert!(error.contains("logout --forget"), "{text}: {error}");
        }
    }

    #[test]
    fn an_unreadable_signing_key_names_its_file() {
        i18n::init_for_tests();
        let (_temp, files) = files();
        let error = files.signing_key().unwrap_err().to_string();
        assert!(error.contains("signing.key"), "{error}");
    }

    #[test]
    fn sessions_round_trip_and_clear() {
        let (_temp, files) = files();
        assert!(files.sessions().unwrap().is_empty());
        let user = Some(Id([4; 16]));
        let all = [
            (SessionFile::Account, "account"),
            (SessionFile::Org(Id([1; 16])), "first"),
            (SessionFile::Org(Id([2; 16])), "second"),
        ];
        for (file, token) in all {
            assert!(files.session(file).unwrap().is_none());
            files.clear_session(file).unwrap();
            files
                .save_session(
                    file,
                    &Session {
                        token: Zeroizing::new(token.into()),
                        expires: 99,
                        user,
                    },
                )
                .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let path = files.session_path(file);
                let mode = fs::metadata(path).unwrap().permissions().mode();
                assert_eq!(mode & 0o777, 0o600);
            }
        }
        for (file, token) in all {
            let session = files.session(file).unwrap().unwrap();
            assert_eq!(
                (session.token.as_str(), session.expires, session.user),
                (token, 99, user)
            );
        }
        let stored = files.sessions().unwrap();
        assert_eq!(stored.len(), all.len());
        files.clear_session(all[1].0).unwrap();
        assert!(files.session(all[1].0).unwrap().is_none());
        assert!(files.session(all[2].0).unwrap().is_some());
        for file in stored {
            files.clear_session(file).unwrap();
        }
        assert!(files.sessions().unwrap().is_empty());
    }

    #[test]
    fn missing_caches_read_as_nothing_and_removal_is_idempotent() {
        let (_temp, files) = files();
        assert!(files.cached_log(Id([1; 16])).unwrap().is_none());
        files.remove().unwrap();
        files.create_signing_key().unwrap();
        files.remove().unwrap();
        assert!(!files.dir.exists());
        assert_eq!(
            files.store_cache(Id([2; 16])),
            files.dir.join("stores").join(Id([2; 16]).to_string())
        );
    }
}
