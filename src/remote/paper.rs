// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Paper key files: everything a paper device needs to sign in and act
//! without any other pasejo installation. The file names its server and
//! organization, pins the organization's genesis so a server cannot show
//! it another log, and holds the device's signing key and age identity in
//! clear, which is why it is printed and kept offline.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use pasejo_client::transport::{DEFAULT_TIMEOUT, system_clock};
use pasejo_client::{Client, DeviceIdentity};
use pasejo_protocol::Id;
use pasejo_protocol::api::ClientKind;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Fixed, Hash, b64, unb64};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::policy::Protection;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::cli::i18n;

/// The format version this release writes and reads.
const VERSION: u32 = 1;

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
    /// The base64url Ed25519 signing key.
    signing_key: String,
    /// The age X25519 identity that store keys are wrapped to.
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
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let identity = age::x25519::Identity::generate();
        let device = Id::random();
        let record = DeviceRecord {
            id: device,
            user,
            kind: DeviceKind::Age,
            recipient: identity.to_public().to_string(),
            signing_key: Fixed(signing.verifying_key().to_bytes()),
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
            signing_key: b64(signing.as_bytes()),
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
        if key.version != VERSION || key.signing().is_err() || key.age_identity().is_err() {
            anyhow::bail!(i18n::error_remote_paper_key_invalid(&display));
        }
        Ok(key)
    }

    fn signing(&self) -> Result<SigningKey> {
        let bytes = Zeroizing::new(unb64(&self.signing_key).unwrap_or_default());
        let bytes: &[u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("signing key"))?;
        Ok(SigningKey::from_bytes(bytes))
    }

    fn age_identity(&self) -> Result<age::x25519::Identity> {
        age::x25519::Identity::from_str(&self.identity).map_err(|_| anyhow::anyhow!("identity"))
    }

    /// The identities the paper device's store keys open with.
    ///
    /// # Errors
    ///
    /// Fails for a malformed identity, which [`Self::read`] already refuses.
    pub fn identities(&self) -> Result<Vec<Box<dyn age::Identity>>> {
        Ok(vec![Box::new(self.age_identity()?)])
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
            signer: Arc::new(self.signing()?),
            kind: DeviceKind::Age,
            recipient: self.age_identity()?.to_public().to_string(),
            label: "paper".into(),
            protection: Some(Protection::Paper),
            attestation: None,
        };
        Ok(
            Client::new(&self.server, device, system_clock(), DEFAULT_TIMEOUT)
                .identify_as(ClientKind::Cli),
        )
    }

    /// Checks that `log` holds this paper device, active, as a paper device
    /// of the user and with the keys this file holds.
    ///
    /// # Errors
    ///
    /// Fails otherwise.
    pub fn check(&self, log: &OrgLog) -> Result<()> {
        let recipient = self.age_identity()?.to_public().to_string();
        let signing_key = Fixed(self.signing()?.verifying_key().to_bytes());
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
        let key = SigningKey::from_bytes(&[3; 32]);
        let founder = DeviceRecord {
            id: Id::random(),
            user: Id::random(),
            kind: DeviceKind::Age,
            recipient: age::x25519::Identity::generate().to_public().to_string(),
            signing_key: Fixed(key.verifying_key().to_bytes()),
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
            text.replace("version = 1", "version = 2"),
            text.replace("AGE-SECRET-KEY-1", "AGE-SECRET-KEY-2"),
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
