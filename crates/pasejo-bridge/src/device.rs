// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The bridge's device keys.
//!
//! An identifier, the signing key of its requests, claims and log entries,
//! and the age identity store keys are wrapped to. `pasejo-bridge keygen`
//! writes them as one JSON file, which the operator stores in a Kubernetes
//! Secret and mounts read-only. New keys carry a hybrid post-quantum age
//! identity and a hybrid signing key: Ed25519 plus the 32-byte seed of an
//! ML-DSA-65 key. Device files with an X25519 identity or without an
//! ML-DSA seed keep working; `pasejo-bridge upgrade-key` writes a copy of
//! such a file with an ML-DSA seed added, which the bridge records in the
//! organization's log (`device.signing`) on its next start.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result};
use ed25519_dalek::SigningKey;
use pasejo_client::transport::DeviceIdentity;
use pasejo_protocol::Id;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::{b64, unb64};
use pasejo_protocol::envelope::{HybridKey, Signer};
use pasejo_protocol::hybrid::{ML_DSA_SEED_LEN, MlDsaKey};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
pub struct DeviceFile {
    pub id: String,
    pub signing_key: String,
    /// The seed of the ML-DSA-65 half of the signing key; absent in files
    /// written before signing keys were hybrid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_seed: Option<String>,
    pub identity: String,
}

impl Drop for DeviceFile {
    fn drop(&mut self) {
        self.signing_key.zeroize();
        if let Some(seed) = &mut self.ml_dsa_seed {
            seed.zeroize();
        }
        self.identity.zeroize();
    }
}

/// The age identity of a device.
#[derive(Clone)]
pub enum AgeIdentity {
    /// A hybrid post-quantum identity (`AGE-SECRET-KEY-PQ-1…`).
    PostQuantum(age::pq::Identity),
    /// An X25519 identity (`AGE-SECRET-KEY-1…`), from device files written
    /// before keys were post-quantum.
    Classic(age::x25519::Identity),
}

impl AgeIdentity {
    fn recipient(&self) -> String {
        match self {
            Self::PostQuantum(identity) => identity.to_public().to_string(),
            Self::Classic(identity) => identity.to_public().to_string(),
        }
    }

    fn secret(&self) -> age::secrecy::SecretString {
        match self {
            Self::PostQuantum(identity) => identity.to_string(),
            Self::Classic(identity) => identity.to_string(),
        }
    }

    fn boxed(&self) -> Box<dyn age::Identity> {
        match self {
            Self::PostQuantum(identity) => Box::new(identity.clone()),
            Self::Classic(identity) => Box::new(identity.clone()),
        }
    }
}

impl FromStr for AgeIdentity {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        age::pq::Identity::from_str(text)
            .map(Self::PostQuantum)
            .or_else(|_| age::x25519::Identity::from_str(text).map(Self::Classic))
    }
}

/// Loaded device keys.
pub struct Device {
    pub id: Id,
    pub signing_key: SigningKey,
    /// The ML-DSA-65 half of the signing key, `None` for a classic device.
    pub ml_dsa: Option<MlDsaKey>,
    pub identity: AgeIdentity,
}

impl Device {
    /// New random keys, with a hybrid signing key.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            id: Id::random(),
            signing_key: SigningKey::generate(&mut OsRng),
            ml_dsa: Some(MlDsaKey::generate()),
            identity: AgeIdentity::PostQuantum(age::pq::Identity::generate()),
        }
    }

    /// The same device with an ML-DSA-65 half from a fresh seed.
    ///
    /// # Errors
    ///
    /// Fails when the signing key has one already.
    pub fn upgraded(self) -> Result<Self> {
        if self.ml_dsa.is_some() {
            anyhow::bail!("device {} has a hybrid signing key already", self.id);
        }
        Ok(Self {
            ml_dsa: Some(MlDsaKey::generate()),
            ..self
        })
    }

    /// The signer of the device's requests, claims and log entries.
    #[must_use]
    pub fn signer(&self) -> Arc<dyn Signer> {
        match &self.ml_dsa {
            Some(ml_dsa) => Arc::new(HybridKey {
                ed25519: self.signing_key.clone(),
                ml_dsa: MlDsaKey::from_seed(&ml_dsa.seed()),
            }),
            None => Arc::new(self.signing_key.clone()),
        }
    }

    /// The recipient store keys are wrapped to.
    #[must_use]
    pub fn recipient(&self) -> String {
        self.identity.recipient()
    }

    /// The device as the client presents it, labelled `label`.
    #[must_use]
    pub fn identity(&self, label: &str) -> DeviceIdentity {
        DeviceIdentity {
            id: self.id,
            signer: self.signer(),
            kind: DeviceKind::Age,
            recipient: self.recipient(),
            label: label.to_owned(),
            protection: None,
            attestation: None,
        }
    }

    /// The identities that open this device's wrappings.
    #[must_use]
    pub fn identities(&self) -> Vec<Box<dyn age::Identity>> {
        vec![self.identity.boxed()]
    }

    /// The JSON form of the keys.
    ///
    /// # Errors
    ///
    /// Fails when serialization does.
    pub fn to_json(&self) -> Result<Zeroizing<String>> {
        let file = DeviceFile {
            id: self.id.to_string(),
            signing_key: b64(self.signing_key.as_bytes()),
            ml_dsa_seed: self.ml_dsa.as_ref().map(|key| b64(&*key.seed())),
            identity: self.identity.secret().expose_secret().to_owned(),
        };
        Ok(Zeroizing::new(serde_json::to_string_pretty(&file)?))
    }

    /// Parses keys written by [`Self::to_json`].
    ///
    /// # Errors
    ///
    /// Fails for malformed JSON, identifiers or keys.
    pub fn from_json(text: &str) -> Result<Self> {
        let file: DeviceFile = serde_json::from_str(text).context("malformed device file")?;
        let id = Id::from_str(&file.id).context("malformed device identifier")?;
        let key = Zeroizing::new(unb64(&file.signing_key).context("malformed signing key")?);
        let key: [u8; 32] = key
            .as_slice()
            .try_into()
            .context("the signing key is not 32 bytes long")?;
        let identity = AgeIdentity::from_str(file.identity.trim())
            .map_err(|error| anyhow::anyhow!("malformed age identity: {error}"))?;
        let ml_dsa = file
            .ml_dsa_seed
            .as_deref()
            .map(|text| -> Result<MlDsaKey> {
                let seed = Zeroizing::new(unb64(text).context("malformed ML-DSA seed")?);
                let seed: [u8; ML_DSA_SEED_LEN] = seed
                    .as_slice()
                    .try_into()
                    .context("the ML-DSA seed is not 32 bytes long")?;
                Ok(MlDsaKey::from_seed(&Zeroizing::new(seed)))
            })
            .transpose()?;
        Ok(Self {
            id,
            signing_key: SigningKey::from_bytes(&key),
            ml_dsa,
            identity,
        })
    }

    /// Reads keys from `path`.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read or parsed.
    pub fn load(path: &Path) -> Result<Self> {
        let text = Zeroizing::new(
            fs::read_to_string(path)
                .with_context(|| format!("cannot read device file {}", path.display()))?,
        );
        Self::from_json(&text)
    }

    /// Writes the keys to a new file at `path`, readable by its owner only.
    ///
    /// # Errors
    ///
    /// Fails when the file exists or cannot be written.
    pub fn create(&self, path: &Path) -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("cannot create device file {}", path.display()))?;
        file.write_all(self.to_json()?.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn keys_round_trip_through_their_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.json");
        let device = Device::generate();
        device.create(&path).unwrap();
        let loaded = Device::load(&path).unwrap();
        assert_eq!(loaded.id, device.id);
        assert_eq!(loaded.signing_key.as_bytes(), device.signing_key.as_bytes());
        assert_eq!(loaded.recipient(), device.recipient());
        assert!(loaded.recipient().starts_with("age1pq1"));
        assert_eq!(
            loaded.signer().ml_dsa_key(),
            device.signer().ml_dsa_key(),
            "keygen writes a hybrid signing key"
        );
        assert!(loaded.signer().ml_dsa_key().is_some());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(device.create(&path).is_err(), "an existing file stays");
    }

    #[test]
    #[allow(deprecated)] // Device files written with X25519 keys stay readable.
    fn device_files_with_an_x25519_identity_still_load() {
        let classic = age::x25519::Identity::generate();
        let device = Device::generate();
        let mut file: serde_json::Value = serde_json::from_str(&device.to_json().unwrap()).unwrap();
        file["identity"] = classic.to_string().expose_secret().into();
        let loaded = Device::from_json(&file.to_string()).unwrap();
        assert_eq!(loaded.recipient(), classic.to_public().to_string());
        assert_eq!(
            Device::from_json(&loaded.to_json().unwrap())
                .unwrap()
                .recipient(),
            classic.to_public().to_string()
        );
    }

    #[test]
    fn a_classic_device_file_loads_and_upgrades_to_a_hybrid_signing_key() {
        let device = Device::generate();
        let mut file: serde_json::Value = serde_json::from_str(&device.to_json().unwrap()).unwrap();
        file.as_object_mut().unwrap().remove("ml_dsa_seed");
        let classic = Device::from_json(&file.to_string()).unwrap();
        assert!(classic.signer().ml_dsa_key().is_none());
        assert!(!classic.to_json().unwrap().contains("ml_dsa_seed"));
        let upgraded = classic.upgraded().unwrap();
        assert_eq!(upgraded.id, device.id);
        assert_eq!(
            upgraded.signer().verifying_key(),
            device.signer().verifying_key()
        );
        assert_eq!(upgraded.recipient(), device.recipient());
        assert!(upgraded.signer().ml_dsa_key().is_some());
        assert_ne!(upgraded.signer().ml_dsa_key(), device.signer().ml_dsa_key());
        assert!(upgraded.upgraded().is_err());
    }

    #[test]
    fn malformed_files_are_refused() {
        let device = Device::generate();
        let good: serde_json::Value = serde_json::from_str(&device.to_json().unwrap()).unwrap();
        for (field, value) in [
            ("id", "not-an-id"),
            ("signing_key", "AAAA"),
            ("signing_key", "!"),
            ("identity", "AGE-SECRET-KEY-1NOPE"),
            ("ml_dsa_seed", "AAAA"),
            ("ml_dsa_seed", "!"),
        ] {
            let mut bad = good.clone();
            bad[field] = value.into();
            assert!(Device::from_json(&bad.to_string()).is_err(), "{field}");
        }
        assert!(Device::from_json("{}").is_err());
        assert!(Device::load(Path::new("/nonexistent/device.json")).is_err());
    }

    #[test]
    fn the_client_identity_carries_the_age_recipient() {
        let device = Device::generate();
        let identity = device.identity("bridge");
        assert_eq!(identity.kind, DeviceKind::Age);
        assert_eq!(identity.recipient, device.recipient());
        assert_eq!(identity.label, "bridge");
        assert_eq!(device.identities().len(), 1);
    }
}
