// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Paper key files: everything a paper device needs to sign in and act
//! without any other pasejo installation. The file names its server and
//! organization, pins the organization's genesis so a server cannot show
//! it another log, and holds the device's signing keys and age identity in
//! clear, which is why it is printed and kept offline. A paper device
//! signs with a composite ML-DSA-87 + ECDSA P-384 key and holds a
//! post-quantum age identity, so it can hold store keys where post-quantum
//! wrappings are required.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result};
use pasejo_client::transport::{DEFAULT_TIMEOUT, system_clock};
use pasejo_client::{Client, DeviceIdentity};
use pasejo_protocol::Id;
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Hash, b64};
use pasejo_protocol::envelope::Signer;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::policy::Protection;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::cli::i18n;

/// The format version this release writes and reads. Version 1 files hold
/// Ed25519 keys, which this release does not read.
const VERSION: u32 = 2;

/// A paper key file's contents.
#[derive(Serialize, Deserialize)]
pub struct PaperKey {
    pub version: u32,
    pub server: String,
    pub org: Id,
    pub org_name: String,
    /// The base64url hash of the organization's genesis entry.
    pub genesis: String,
    pub device: Id,
    pub user: Id,
    /// The composite signing key, in the text form of a device's
    /// `signing.key` (see [`CompositeKey::to_text`]).
    signing_key: String,
    /// The age identity that store keys are wrapped to: post-quantum
    /// (`AGE-SECRET-KEY-PQ-1…`), or X25519 for a classic paper device.
    identity: String,
}

impl Drop for PaperKey {
    fn drop(&mut self) {
        self.signing_key.zeroize();
        self.identity.zeroize();
    }
}

impl PaperKey {
    /// Generates the keys of a new paper device of `user` in `log`'s
    /// organization on `server`, and the record the log adds for it.
    #[must_use]
    pub fn generate(server: &str, log: &OrgLog, user: Id, label: &str) -> (Self, DeviceRecord) {
        let signing = CompositeKey::generate();
        let identity = age::pq::Identity::generate();
        let device = Id::random();
        let record = DeviceRecord {
            id: device,
            user,
            kind: DeviceKind::Age,
            recipient: identity.to_public().to_string(),
            signing_key: signing.public_key(),
            label: label.to_owned(),
            protection: Some(Protection::Paper),
            attestation: None,
        };
        let key = Self {
            version: VERSION,
            server: server.to_owned(),
            org: log.state().org,
            org_name: log.state().name.clone(),
            genesis: b64(&log.genesis_hash().0),
            device,
            user,
            signing_key: signing.to_text().to_string(),
            identity: identity.to_string().expose_secret().to_owned(),
        };
        (key, record)
    }

    /// Writes the key file to `path`, which must not exist, readable by its
    /// owner only.
    ///
    /// # Errors
    ///
    /// Fails when `path` exists or cannot be written.
    pub fn write(&self, path: &Path) -> Result<()> {
        let display = path.display().to_string();
        let text = Zeroizing::new(
            toml::to_string(self)
                .with_context(|| i18n::error_remote_paper_key_unwritable(&display))?,
        );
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

    /// Reads the key file at `path`.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or holds no paper key.
    pub fn read(path: &Path) -> Result<Self> {
        let display = path.display().to_string();
        let text = Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| i18n::error_remote_paper_key_unreadable(&display))?,
        );
        let key: Self = toml::from_str(&text)
            .map_err(|_| anyhow::anyhow!(i18n::error_remote_paper_key_invalid(&display)))?;
        if key.version != VERSION || key.signing().is_err() || key.recipient().is_err() {
            anyhow::bail!(i18n::error_remote_paper_key_invalid(&display));
        }
        Ok(key)
    }

    fn signing(&self) -> Result<CompositeKey> {
        CompositeKey::from_text(&self.signing_key).ok_or_else(|| anyhow::anyhow!("signing key"))
    }

    fn signer(&self) -> Result<Arc<dyn Signer>> {
        Ok(Arc::new(self.signing()?))
    }

    /// The age identity and its recipient string.
    fn age_identity(&self) -> Result<(Box<dyn age::Identity>, String)> {
        if let Ok(identity) = age::pq::Identity::from_str(&self.identity) {
            let recipient = identity.to_public().to_string();
            return Ok((Box::new(identity), recipient));
        }
        let identity = age::x25519::Identity::from_str(&self.identity)
            .map_err(|_| anyhow::anyhow!("identity"))?;
        let recipient = identity.to_public().to_string();
        Ok((Box::new(identity), recipient))
    }

    fn recipient(&self) -> Result<String> {
        Ok(self.age_identity()?.1)
    }

    /// The identities the paper device's store keys open with.
    ///
    /// # Errors
    ///
    /// Fails for a malformed identity, which [`Self::read`] already refuses.
    pub fn identities(&self) -> Result<Vec<Box<dyn age::Identity>>> {
        Ok(vec![self.age_identity()?.0])
    }

    /// The pinned genesis hash.
    ///
    /// # Errors
    ///
    /// Fails for a malformed hash.
    pub fn genesis(&self) -> Result<Hash> {
        crate::remote::connect::parse_hash(&self.genesis)
    }

    /// A client for the paper device, without a session.
    ///
    /// # Errors
    ///
    /// Fails for a malformed key, which [`Self::read`] already refuses.
    pub fn client(&self) -> Result<Client> {
        let device = DeviceIdentity {
            id: self.device,
            signer: self.signer()?,
            kind: DeviceKind::Age,
            recipient: self.recipient()?,
            label: "paper".into(),
            protection: Some(Protection::Paper),
            attestation: None,
        };
        Ok(
            Client::new(&self.server, device, system_clock(), DEFAULT_TIMEOUT)
                .identify_as(ClientKind::Cli)
                .key_exchange(&crate::remote::connect::key_exchange(&self.server)),
        )
    }

    /// Checks that `log` holds this paper device, active, as a paper device
    /// of the user and with the keys this file holds.
    ///
    /// # Errors
    ///
    /// Fails otherwise.
    pub fn check(&self, log: &OrgLog) -> Result<()> {
        let recipient = self.recipient()?;
        let signing_key = self.signing()?.public_key();
        let matches = log
            .state()
            .active_device(self.device)
            .is_some_and(|device| {
                device.is_paper()
                    && device.user == self.user
                    && device.recipient == recipient
                    && device.signing_key == signing_key
            });
        if matches {
            Ok(())
        } else {
            anyhow::bail!(i18n::error_remote_paper_device_inactive(
                &self.device.to_string(),
                &self.org_name
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::log::{Settings, genesis};

    use super::*;

    fn log() -> OrgLog {
        let key = CompositeKey::generate();
        let founder = DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Age,
            recipient: age::x25519::Identity::generate().to_public().to_string(),
            signing_key: key.public_key(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        };
        let envelope = genesis(
            Id::random(),
            "Acme",
            founder,
            Settings::default(),
            1_000,
            &key,
        )
        .unwrap();
        OrgLog::genesis(envelope).unwrap()
    }

    #[test]
    fn a_written_key_reads_back_and_is_private() {
        crate::cli::i18n::init_for_tests();
        let dir = assert_fs::TempDir::new().unwrap();
        let path = dir.path().join("paper.toml");
        let log = log();
        let user = Id::random();
        let (key, record) = PaperKey::generate("https://pasejo.example", &log, user, "paper");
        assert!(record.is_paper());
        assert!(record.post_quantum());
        assert_eq!(record.user, user);
        key.write(&path).unwrap();
        let read = PaperKey::read(&path).unwrap();
        assert_eq!(read.device, record.id);
        assert_eq!(read.org, log.state().org);
        assert_eq!(read.genesis().unwrap(), log.genesis_hash());
        assert_eq!(
            read.client().unwrap().device.fingerprint(),
            record.fingerprint()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let error = key.write(&path).unwrap_err().to_string();
        assert!(error.contains("already exists"), "{error}");
    }

    #[test]
    fn files_without_a_paper_key_are_refused() {
        crate::cli::i18n::init_for_tests();
        let dir = assert_fs::TempDir::new().unwrap();
        let path = dir.path().join("paper.toml");
        let (key, _) = PaperKey::generate("https://pasejo.example", &log(), Id::random(), "paper");
        let text = toml::to_string(&key).unwrap();
        for broken in [
            "not toml at all".to_owned(),
            text.replace("version = 2", "version = 1"),
            text.replace("version = 2", "version = 3"),
            text.replace(
                "identity = \"AGE-SECRET-KEY-",
                "identity = \"AGE-SECRET-KEY-X",
            ),
            text.replace("signing_key = \"v1:", "signing_key = \"v2:"),
            text.replace(":mldsa87-p384:", ":mldsa65-ed25519:"),
        ] {
            fs::write(&path, broken).unwrap();
            let error = PaperKey::read(&path).err().unwrap().to_string();
            assert!(error.contains("is not a paper key file"), "{error}");
        }
        let missing = PaperKey::read(&dir.path().join("missing")).err().unwrap();
        assert!(
            format!("{missing:#}").contains("Could not read"),
            "{missing:#}"
        );
    }

    #[test]
    fn a_log_without_the_device_fails_the_check() {
        crate::cli::i18n::init_for_tests();
        let log = log();
        let (key, _) = PaperKey::generate("https://pasejo.example", &log, Id::random(), "paper");
        let error = key.check(&log).unwrap_err().to_string();
        assert!(error.contains("not active"), "{error}");
    }
}
