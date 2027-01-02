// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The bridge's device keys.
//!
//! An identifier, the signing key of its requests, claims and log entries,
//! and the age identity store keys are wrapped to. `pasejo-bridge keygen`
//! writes them as one JSON file, which the operator stores in a Kubernetes
//! Secret and mounts read-only. New keys carry a hybrid post-quantum age
//! identity; device files with an X25519 identity keep working. The signing
//! key is the composite ML-DSA-87 + ECDSA P-384 key, written in the same
//! text form as the CLI's `signing.key` (see [`CompositeKey::to_text`]). A
//! file with a signing key in any other form is refused: the device has
//! to be enrolled again with new keys.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;
use std::sync::Arc;

use age::secrecy::ExposeSecret;
use anyhow::{Context, Result};
use pasejo_client::transport::DeviceIdentity;
use pasejo_protocol::Id;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, digest_text};
use pasejo_protocol::envelope::Signer;
use pasejo_protocol::spiffe::audience::{Origin, audience};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

#[derive(Serialize, Deserialize)]
pub struct DeviceFile {
    pub id: String,
    pub signing_key: String,
    pub identity: String,
}

impl Drop for DeviceFile {
    fn drop(&mut self) {
        self.signing_key.zeroize();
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
    pub signing_key: CompositeKey,
    pub identity: AgeIdentity,
}

impl Device {
    /// New random keys.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            id: Id::random(),
            signing_key: CompositeKey::generate(),
            identity: AgeIdentity::PostQuantum(age::pq::Identity::generate()),
        }
    }

    /// The signer of the device's requests, claims and log entries.
    #[must_use]
    pub fn signer(&self) -> Arc<dyn Signer> {
        Arc::new(self.signing_key.clone())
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

    /// The digest a `member.workload` entry lists the device by, as 64
    /// hexadecimal digits. An admin can list it before the device enrolls.
    #[must_use]
    pub fn digest(&self) -> String {
        // The digest covers keys only, so the record's user does not count.
        digest_text(&self.identity("").record(self.id).digest())
    }

    /// The audience a JWT-SVID needs to sign this device in at the server
    /// with the public URL `server`.
    ///
    /// # Errors
    ///
    /// Fails for a URL whose origin is not plain.
    pub fn audience(&self, server: &str) -> Result<String> {
        let origin = Origin::of_url(server)
            .with_context(|| format!("'{server}' is not a plain http or https URL"))?;
        Ok(audience(&origin, &self.signing_key.public_key()))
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
            signing_key: self.signing_key.to_text().to_string(),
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
        let signing_key = CompositeKey::from_text(&file.signing_key).context(
            "the signing key is not a v1 mldsa87-p384 key; run `pasejo-bridge keygen` and enroll the new device",
        )?;
        let identity = AgeIdentity::from_str(file.identity.trim())
            .map_err(|error| anyhow::anyhow!("malformed age identity: {error}"))?;
        Ok(Self {
            id,
            signing_key,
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

    use pasejo_protocol::encoding::b64;

    use super::*;

    #[test]
    fn keys_round_trip_through_their_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("device.json");
        let device = Device::generate();
        device.create(&path).unwrap();
        let loaded = Device::load(&path).unwrap();
        assert_eq!(loaded.id, device.id);
        assert_eq!(loaded.signer().public_key(), device.signer().public_key());
        assert_eq!(loaded.recipient(), device.recipient());
        assert!(loaded.recipient().starts_with("age1pq1"));
        assert!(
            device
                .to_json()
                .unwrap()
                .contains("\"signing_key\": \"v1:mldsa87-p384:")
        );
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
    fn signing_keys_in_other_forms_are_refused() {
        let device = Device::generate();
        let mut file: serde_json::Value = serde_json::from_str(&device.to_json().unwrap()).unwrap();
        let encoded = device.signing_key.to_text();
        let body = encoded.rsplit(':').next().unwrap().to_owned();
        for value in [
            // An Ed25519 seed as earlier device files hold it.
            b64(&[7; 32]),
            format!("v2:mldsa87-p384:{body}"),
            format!("v1:mldsa65-ed25519:{body}"),
            format!("v1:mldsa87-p384:{}", b64(&[7; 79])),
            format!("v1:mldsa87-p384:{}", b64(&[0; 80])),
        ] {
            file["signing_key"] = value.clone().into();
            let error = Device::from_json(&file.to_string()).err().unwrap();
            assert!(error.to_string().contains("keygen"), "{value}: {error}");
        }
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
