// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Paper devices: the key an admin keeps on paper, and the session that
//! approves or revokes a device with nothing but that key.
//!
//! A paper key names its server and organization, pins the organization's
//! genesis so a server cannot show it another log, and holds the device's
//! signing key and age identity in clear. The signing key is a composite
//! ML-DSA-87 + ECDSA P-384 key and a generated identity is post-quantum, so
//! a paper device can hold store keys where post-quantum wrappings are
//! required. Callers read and write the text of a key themselves.

// Paper keys with an X25519 identity stay readable.
#![allow(deprecated)]

use std::str::FromStr as _;
use std::sync::Arc;
use std::time::Duration;

use age::secrecy::ExposeSecret as _;
use pasejo_protocol::Id;
use pasejo_protocol::api::{ClientKind, Enrollment};
use pasejo_protocol::attestation::requirement::{Level, Requirement};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::log::{Body, OrgLog};
use pasejo_protocol::policy::Protection;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize as _, Zeroizing};

use crate::error::{Error, Result};
use crate::tls::KeyExchange;
use crate::transport::{Client, Clock, DeviceIdentity};

/// The format version of a paper key. Version 1 files hold Ed25519 keys,
/// which this release does not read.
const VERSION: u32 = 2;

/// Why a paper key or a paper session cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum PaperError {
    /// The text is no paper key of the version this release reads. The
    /// parser's own error is left out, because it quotes the text.
    #[error("not a paper key")]
    Malformed,
    /// The log holds no active paper device with the key's identifier, user
    /// and keys.
    #[error("the paper device {device} is not active in {org_name}")]
    Inactive { device: Id, org_name: String },
    /// The device to approve is not pending, or the one to revoke is not
    /// active.
    #[error("no device {0}")]
    UnknownDevice(Id),
    /// The device belongs to another person than the paper device.
    #[error("device {0} belongs to another person")]
    OtherUser(Id),
    /// The confirmation names other keys than the pending device's.
    #[error("the confirmation does not match device {device} with fingerprint {fingerprint}")]
    Unconfirmed { device: Id, fingerprint: String },
    #[error(transparent)]
    Client(#[from] Error),
}

/// The text form of a paper key. The order of the fields is the order of
/// the lines in the file.
#[derive(Serialize, Deserialize)]
struct PaperFile {
    version: u32,
    server: String,
    org: Id,
    org_name: String,
    genesis: Hash,
    device: Id,
    user: Id,
    /// See [`CompositeKey::to_text`].
    signing_key: String,
    /// `AGE-SECRET-KEY-PQ-1…`, or `AGE-SECRET-KEY-1…` for a classic paper
    /// device.
    identity: String,
}

impl Drop for PaperFile {
    fn drop(&mut self) {
        self.signing_key.zeroize();
        self.identity.zeroize();
    }
}

/// Everything a paper device needs to act without any other installation.
pub struct PaperKey {
    pub server: String,
    pub org: Id,
    pub org_name: String,
    /// The hash of the organization's genesis entry.
    pub genesis: Hash,
    pub device: Id,
    pub user: Id,
    signing: Arc<CompositeKey>,
    identity: Zeroizing<String>,
    recipient: String,
}

impl PaperKey {
    /// Generates the keys of a new paper device of `user` in `log`'s
    /// organization on `server`, and the record the log adds for it.
    #[must_use]
    pub fn generate(server: &str, log: &OrgLog, user: Id, label: &str) -> (Self, DeviceRecord) {
        let identity = age::pq::Identity::generate();
        let key = Self {
            server: server.to_owned(),
            org: log.state().org,
            org_name: log.state().name.clone(),
            genesis: log.genesis_hash(),
            device: Id::random(),
            user,
            signing: Arc::new(CompositeKey::generate()),
            recipient: identity.to_public().to_string(),
            identity: Zeroizing::new(identity.to_string().expose_secret().to_owned()),
        };
        let record = key.device_identity(label).record(user);
        (key, record)
    }

    /// Reads the text of a paper key.
    ///
    /// # Errors
    ///
    /// Fails with [`PaperError::Malformed`] for anything else.
    pub fn parse(text: &str) -> Result<Self, PaperError> {
        let file: PaperFile = toml::from_str(text).map_err(|_| PaperError::Malformed)?;
        if file.version != VERSION {
            return Err(PaperError::Malformed);
        }
        let signing = CompositeKey::from_text(&file.signing_key).ok_or(PaperError::Malformed)?;
        let (_, recipient) = age_identity(&file.identity)?;
        Ok(Self {
            server: file.server.clone(),
            org: file.org,
            org_name: file.org_name.clone(),
            genesis: file.genesis,
            device: file.device,
            user: file.user,
            signing: Arc::new(signing),
            identity: Zeroizing::new(file.identity.clone()),
            recipient,
        })
    }

    /// The text [`Self::parse`] reads, with every secret in clear.
    ///
    /// # Errors
    ///
    /// Fails when the key does not render as TOML.
    pub fn to_text(&self) -> Result<Zeroizing<String>, PaperError> {
        let file = PaperFile {
            version: VERSION,
            server: self.server.clone(),
            org: self.org,
            org_name: self.org_name.clone(),
            genesis: self.genesis,
            device: self.device,
            user: self.user,
            signing_key: self.signing.to_text().to_string(),
            identity: self.identity.to_string(),
        };
        toml::to_string(&file)
            .map(Zeroizing::new)
            .map_err(|_| PaperError::Malformed)
    }

    /// Checks that `log` holds this paper device, active, as a paper device
    /// of the user and with these keys.
    ///
    /// # Errors
    ///
    /// Fails with [`PaperError::Inactive`] otherwise.
    pub fn check(&self, log: &OrgLog) -> Result<(), PaperError> {
        let signing_key = self.signing.public_key();
        let matches = log
            .state()
            .active_device(self.device)
            .is_some_and(|device| {
                device.is_paper()
                    && device.user == self.user
                    && device.recipient == self.recipient
                    && device.signing_key == signing_key
            });
        if matches {
            Ok(())
        } else {
            Err(PaperError::Inactive {
                device: self.device,
                org_name: self.org_name.clone(),
            })
        }
    }

    /// The identities the paper device's store keys open with.
    ///
    /// # Errors
    ///
    /// Fails for a malformed identity, which [`Self::parse`] refuses.
    pub fn identities(&self) -> Result<Vec<Box<dyn age::Identity>>, PaperError> {
        Ok(vec![age_identity(&self.identity)?.0])
    }

    /// A client for the paper device, without a session. It trusts `roots`,
    /// or the bundled certificate authorities when there are none.
    #[must_use]
    pub fn client(
        &self,
        clock: Clock,
        timeout: Duration,
        roots: &[Vec<u8>],
        key_exchange: &KeyExchange,
        kind: ClientKind,
    ) -> Client {
        Client::with_roots(
            &self.server,
            self.device_identity("paper"),
            clock,
            timeout,
            roots,
        )
        .identify_as(kind)
        .key_exchange(key_exchange)
    }

    fn device_identity(&self, label: &str) -> DeviceIdentity {
        DeviceIdentity {
            id: self.device,
            signer: self.signing.clone(),
            kind: DeviceKind::Age,
            recipient: self.recipient.clone(),
            label: label.to_owned(),
            protection: Some(Protection::Paper),
            attestation: None,
        }
    }
}

/// The age identity `text` spells and its recipient.
fn age_identity(text: &str) -> Result<(Box<dyn age::Identity>, String), PaperError> {
    if let Ok(identity) = age::pq::Identity::from_str(text) {
        let recipient = identity.to_public().to_string();
        return Ok((Box::new(identity), recipient));
    }
    let identity = age::x25519::Identity::from_str(text).map_err(|_| PaperError::Malformed)?;
    let recipient = identity.to_public().to_string();
    Ok((Box::new(identity), recipient))
}

/// A paper device signed in from its key, with its verified log.
///
/// The server alone judges whether a device meets the organization's and
/// the operator's policies: it also knows the boot keys the operator accepts
/// and newer attestation roots, and a refusal here could block the last way
/// back into an organization.
pub struct PaperSession {
    key: PaperKey,
    client: Client,
    log: OrgLog,
}

impl PaperSession {
    /// Signs `client`, made by [`PaperKey::client`], in and verifies the
    /// organization's log against the pinned genesis and the key.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses the key, the log does not verify, or
    /// it does not hold the paper device. No session is left behind.
    pub fn open(key: PaperKey, mut client: Client) -> Result<Self, PaperError> {
        client.paper_login()?;
        let verified = client
            .fetch_log(key.org, None, Some(key.genesis))
            .map_err(PaperError::from)
            .and_then(|log| key.check(&log).map(|()| log));
        match verified {
            Ok(log) => Ok(Self { key, client, log }),
            Err(error) => {
                let _ = client.logout();
                Err(error)
            }
        }
    }

    #[must_use]
    pub const fn key(&self) -> &PaperKey {
        &self.key
    }

    #[must_use]
    pub const fn log(&self) -> &OrgLog {
        &self.log
    }

    /// The devices of the paper device's user that wait for approval.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn pending(&self) -> Result<Vec<Enrollment>, PaperError> {
        let mut enrollments = self.client.enrollments(self.key.org)?;
        enrollments.retain(|enrollment| enrollment.device.user == self.key.user);
        Ok(enrollments)
    }

    /// Approves the pending `device`, whose fingerprint or approval code
    /// the person gives as `confirmation`, and hands it the keys of the
    /// user's stores.
    ///
    /// # Errors
    ///
    /// Fails when the device is not pending, belongs to another person or
    /// is not the confirmed one, and when the log or the server refuses it.
    /// Once the approval is recorded, stores whose keys were not handed
    /// over are in [`Handover::missed`].
    pub fn approve(&mut self, device: Id, confirmation: &str) -> Result<Handover, PaperError> {
        let record = self
            .client
            .enrollments(self.key.org)?
            .into_iter()
            .map(|enrollment| enrollment.device)
            .find(|record| record.id == device)
            .ok_or(PaperError::UnknownDevice(device))?;
        if record.user != self.key.user {
            return Err(PaperError::OtherUser(device));
        }
        if !record.confirmed_by(confirmation) {
            return Err(PaperError::Unconfirmed {
                device,
                fingerprint: record.fingerprint(),
            });
        }
        let identities = self.key.identities()?;
        self.client
            .append_fresh(&mut self.log, Body::DeviceAdd { device: record })?;
        Ok(self
            .client
            .hand_over(&self.log, self.key.user, device, &identities))
    }

    /// Revokes `device`.
    ///
    /// # Errors
    ///
    /// Fails when the device is not active or belongs to another person,
    /// and when the log or the server refuses.
    pub fn revoke(&mut self, device: Id) -> Result<(), PaperError> {
        let user = self
            .log
            .state()
            .active_device(device)
            .ok_or(PaperError::UnknownDevice(device))?
            .user;
        if user != self.key.user {
            return Err(PaperError::OtherUser(device));
        }
        self.client
            .append_fresh(&mut self.log, Body::DeviceRevoke { device })?;
        Ok(())
    }

    /// Ends the session on the server; one the server does not end expires
    /// by itself.
    pub fn close(mut self) {
        let _ = self.client.logout();
    }
}

/// Which stores' keys a device received.
#[derive(Debug, Default)]
pub struct Handover {
    pub wrapped: Vec<Id>,
    pub missed: Vec<(Id, Error)>,
    /// `key_protection` in force excludes the device that hands the keys
    /// over, so it receives no keys of later epochs. `false` when the policy
    /// cannot be fetched.
    pub excluded: bool,
}

impl Client {
    /// The policy key that keeps `record`, a paper device, out of the
    /// organization, as the server decides it when the device is added.
    ///
    /// # Errors
    ///
    /// Fails when the operator's policy cannot be fetched.
    pub fn paper_exclusion(
        &self,
        log: &OrgLog,
        record: &DeviceRecord,
    ) -> Result<Option<&'static str>> {
        if !self.policy(log)?.admits(record) {
            return Ok(Some("key_protection"));
        }
        // Merging policies orders server keys by their text, so the levels
        // of both layers are compared here.
        let operator = Requirement::from_layers(
            self.operator_policy()?
                .server_only
                .get("attestation_required"),
            None,
        );
        let required = Requirement::of_organization(log.state())
            .level
            .max(operator.level);
        Ok((required > Level::None).then_some("attestation_required"))
    }

    /// Wraps the current keys of every store `user` has a role on for
    /// `device`, as far as `identities` open them. A store that fails does
    /// not stop the others.
    #[must_use]
    pub fn hand_over(
        &self,
        log: &OrgLog,
        user: Id,
        device: Id,
        identities: &[Box<dyn age::Identity>],
    ) -> Handover {
        let state = log.state();
        let now = self.now();
        let mut handover = Handover {
            excluded: self.policy(log).is_ok_and(|policy| {
                state
                    .active_device(self.device.id)
                    .is_some_and(|record| !policy.admits(record))
            }),
            ..Handover::default()
        };
        for (store, held) in &state.stores {
            if held.deleted || state.store_role(*store, user, now).is_none() {
                continue;
            }
            match self
                .keys(log, *store, identities)
                .and_then(|ring| self.wrap(log, &ring, &[device]))
            {
                Ok(left_out) => match left_out.into_iter().next() {
                    None => handover.wrapped.push(*store),
                    Some(left_out) => handover.missed.push((*store, left_out.error)),
                },
                Err(error) => handover.missed.push((*store, error)),
            }
        }
        handover
    }
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::log::{next_entry, seal_entry};

    use super::*;
    use crate::fixtures::{Fixture, TIME};

    const POST_QUANTUM: &str = include_str!("../tests/fixtures/paper-v2.toml");
    const CLASSIC: &str = include_str!("../tests/fixtures/paper-v2-x25519.toml");

    /// A fixture whose log holds the generated paper device of its founder.
    fn with_paper() -> (Fixture, PaperKey) {
        let mut fixture = Fixture::new(1);
        let user = fixture.log.state().devices[&fixture.device.id].record.user;
        let (key, record) =
            PaperKey::generate("https://pasejo.example", &fixture.log, user, "paper");
        fixture.append(Body::DeviceAdd { device: record });
        (fixture, key)
    }

    #[test]
    fn a_key_renders_the_bytes_of_the_files_on_paper() {
        for text in [POST_QUANTUM, CLASSIC] {
            let key = PaperKey::parse(text).ok().unwrap();
            assert_eq!(*key.to_text().unwrap(), text);
            assert_eq!(key.identities().ok().unwrap().len(), 1);
        }
        let recipient = |text| PaperKey::parse(text).ok().unwrap().recipient;
        assert!(recipient(POST_QUANTUM).starts_with("age1pq1"));
        assert_eq!(recipient(CLASSIC).len(), 62);
    }

    #[test]
    fn a_generated_key_reads_back() {
        let log = Fixture::new(1).log;
        let user = Id::random();
        let (key, record) = PaperKey::generate("https://pasejo.example", &log, user, "safe");
        assert!(record.is_paper());
        assert!(record.post_quantum());
        assert_eq!((record.user, record.label.as_str()), (user, "safe"));
        let read = PaperKey::parse(&key.to_text().unwrap()).ok().unwrap();
        assert_eq!(read.server, "https://pasejo.example");
        assert_eq!(read.org, log.state().org);
        assert_eq!(read.org_name, log.state().name);
        assert_eq!(read.genesis, log.genesis_hash());
        assert_eq!((read.device, read.user), (record.id, user));
        let client = read.client(
            Arc::new(|| TIME),
            Duration::from_secs(1),
            &[],
            &KeyExchange::PostQuantum,
            ClientKind::Cli,
        );
        assert_eq!(client.base_url(), "https://pasejo.example");
        assert_eq!(client.device.fingerprint(), record.fingerprint());
    }

    #[test]
    fn other_text_is_malformed_and_never_quoted() {
        let genesis = PaperKey::parse(POST_QUANTUM).ok().unwrap().genesis;
        for (from, to) in [
            (POST_QUANTUM, "not toml at all"),
            ("version = 2", "version = 1"),
            ("version = 2", "version = 3"),
            (
                "identity = \"AGE-SECRET-KEY-",
                "identity = \"AGE-SECRET-KEY-X",
            ),
            ("signing_key = \"v1:", "signing_key = \"v2:"),
            (":mldsa87-p384:", ":mldsa65-ed25519:"),
            (genesis.to_string().as_str(), "AAAA"),
            ("identity = \"", "identity = "),
        ] {
            let broken = POST_QUANTUM.replace(from, to);
            assert_ne!(broken, POST_QUANTUM);
            let error = PaperKey::parse(&broken).err().unwrap();
            assert!(matches!(error, PaperError::Malformed), "{to}");
            assert_eq!(error.to_string(), "not a paper key");
            assert_eq!(format!("{error:?}"), "Malformed");
        }
    }

    #[test]
    fn only_a_log_holding_the_active_device_passes_the_check() {
        let inactive = |key: &PaperKey, log: &OrgLog| {
            matches!(
                key.check(log),
                Err(PaperError::Inactive { device, .. }) if device == key.device
            )
        };
        let (mut fixture, key) = with_paper();
        key.check(&fixture.log).unwrap();
        assert!(inactive(&key, &Fixture::new(1).log));

        let altered = |change: &dyn Fn(&mut PaperKey)| {
            let mut key = PaperKey::parse(&key.to_text().unwrap()).ok().unwrap();
            change(&mut key);
            key
        };
        let user = altered(&|key| key.user = Id::random());
        assert!(inactive(&user, &fixture.log));
        let signing = altered(&|key| key.signing = Arc::new(CompositeKey::generate()));
        assert!(inactive(&signing, &fixture.log));
        let recipient = altered(&|key| {
            key.recipient = age::pq::Identity::generate().to_public().to_string();
        });
        assert!(inactive(&recipient, &fixture.log));
        let laptop = altered(&|key| key.device = fixture.device.id);
        assert!(inactive(&laptop, &fixture.log));

        let entry = next_entry(
            &fixture.log,
            fixture.device.id,
            TIME,
            Body::DeviceRevoke { device: key.device },
        );
        fixture
            .log
            .append(seal_entry(&entry, &*fixture.device.signer).unwrap())
            .unwrap();
        assert!(inactive(&key, &fixture.log));
    }
}
