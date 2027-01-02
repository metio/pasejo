// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading one secret for one tenant. Every read verifies the membership
//! log, the store's keys and index, and the object, as the CLI does, and
//! keeps the plaintext only for the duration of the request.

use std::collections::HashMap;
use std::fs;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use pasejo_client::keys::KeyRing;
use pasejo_client::session::session_valid;
use pasejo_client::store::{Kind, Snapshot};
use pasejo_client::transport::{Client, Clock, system_clock};
use pasejo_client::workload::{DEFAULT_TOKEN_COMMAND_TIMEOUT, run_token_command};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::store::{ObjectPlain, Pin};
use pasejo_protocol::{Hash, Id};
use zeroize::Zeroizing;

use crate::access::Authorized;
use crate::config::{Settings, TokenSource};
use crate::device::Device;

/// Which part of a secret a caller asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    All,
    /// A line counted from 1, or from the end when negative.
    Line(isize),
    /// The value of a `key: value` field.
    Field(String),
}

impl Part {
    fn extract(&self, secret: &str) -> Option<Zeroizing<String>> {
        let text = match self {
            Self::All => Some(secret),
            Self::Line(n) => pasejo_protocol::secret::line(secret, *n),
            Self::Field(key) => pasejo_protocol::secret::field(secret, key),
        };
        text.map(|text| Zeroizing::new(text.to_owned()))
    }
}

/// Why a read produced no value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The secret is absent from its store's verified index.
    /// external-secrets-operator treats this as a deletion.
    NotFound,
    /// The secret exists but has no such line or field.
    NoSuchPart,
    /// The server, the device's approval, the store, its keys or its index
    /// are not available. external-secrets-operator retries and keeps its
    /// Secrets, so a revoked grant or a mistyped store never deletes them.
    Unavailable(String),
}

impl Failure {
    fn unavailable(error: impl std::fmt::Display) -> Self {
        Self::Unavailable(error.to_string())
    }
}

type Outcome<T> = std::result::Result<T, Failure>;

/// The bridge's connection to its organization.
pub struct Bridge {
    client: Client,
    device: Device,
    org: Id,
    genesis: Hash,
    token: TokenSource,
    /// The newest log verified.
    log: Option<Arc<OrgLog>>,
    /// Store labels resolved before, checked again on every use.
    labels: HashMap<String, Id>,
    /// The newest index each store showed, so the server cannot roll one
    /// back.
    pins: HashMap<Id, Pin>,
}

impl Bridge {
    #[must_use]
    pub fn new(settings: &Settings, device: Device) -> Self {
        Self::with_clock(settings, device, system_clock())
    }

    /// A bridge that takes the time from `clock`.
    #[must_use]
    pub fn with_clock(settings: &Settings, device: Device, clock: Clock) -> Self {
        let client = Client::new(
            &settings.config.server,
            device.identity(&settings.config.label),
            clock,
            Duration::from_secs(settings.config.timeout_seconds),
        )
        .identify_as(pasejo_protocol::api::ClientKind::Bridge);
        Self {
            client,
            device,
            org: settings.org,
            genesis: settings.genesis,
            token: settings.token.clone(),
            log: None,
            labels: HashMap::new(),
            pins: HashMap::new(),
        }
    }

    /// The device's fingerprint, which an approver compares.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.client.device.fingerprint()
    }

    /// Signs in with the workload token unless the session is still valid.
    fn session(&mut self) -> Outcome<()> {
        let now = self.client.now();
        if self
            .client
            .session()
            .is_some_and(|session| session_valid(session, now))
        {
            return Ok(());
        }
        let token = match &self.token {
            TokenSource::File(path) => {
                Zeroizing::new(fs::read_to_string(path).map_err(|error| {
                    Failure::Unavailable(format!(
                        "cannot read the workload token {}: {error}",
                        path.display()
                    ))
                })?)
            }
            TokenSource::Command(command) => {
                run_token_command(command, DEFAULT_TOKEN_COMMAND_TIMEOUT)
                    .map_err(Failure::unavailable)?
            }
        };
        self.client
            .workload_login(token.trim(), None)
            .map_err(Failure::unavailable)?;
        Ok(())
    }

    /// Asks to join the organization; an existing enrollment counts.
    fn enroll(&self) -> Outcome<()> {
        match self.client.enroll(self.org) {
            Ok(()) => Ok(()),
            Err(error) if error.is(ErrorCode::Conflict) => Ok(()),
            Err(error) => Err(Failure::unavailable(error)),
        }
    }

    /// Fetches what the membership log gained. The verified log is replaced
    /// only by one that extends it, so no failed request makes the bridge
    /// accept a log the server cut short.
    fn fetch_log(&self) -> pasejo_client::Result<OrgLog> {
        self.client
            .fetch_log(self.org, self.log.as_deref().cloned(), Some(self.genesis))
    }

    /// Signs in, verifies the membership log against the pinned genesis
    /// and checks that the device is active, enrolling it when it is not.
    ///
    /// # Errors
    ///
    /// `Unavailable` while the device waits for approval or the server
    /// cannot be reached.
    pub fn ready(&mut self) -> Outcome<Arc<OrgLog>> {
        self.session()?;
        let fetched = match self.fetch_log() {
            Err(error) if error.is(ErrorCode::Forbidden) => {
                // Only members and enrolling devices read the log.
                self.enroll()?;
                self.fetch_log()
            }
            other => other,
        };
        let log = Arc::new(fetched.map_err(Failure::unavailable)?);
        self.log = Some(Arc::clone(&log));
        if log.state().active_device(self.device.id).is_none() {
            let pending = self
                .client
                .enrollment_status(self.org)
                .is_ok_and(|status| status.pending);
            if !pending {
                self.enroll()?;
            }
            return Err(Failure::Unavailable(format!(
                "device {} waits for approval (fingerprint {})",
                self.device.id,
                self.fingerprint()
            )));
        }
        Ok(log)
    }

    /// Opens `store`'s keys and verified index.
    fn open(&mut self, log: &OrgLog, store: Id) -> Outcome<(KeyRing, Snapshot)> {
        let ring = self
            .client
            .keys(log, store, &self.device.identities())
            .map_err(Failure::unavailable)?;
        let snapshot = self
            .client
            .index(log, &ring, self.pins.get(&store).copied())
            .map_err(Failure::unavailable)?;
        if let Some(pin) = snapshot.pin() {
            self.pins.insert(store, pin);
        }
        Ok((ring, snapshot))
    }

    /// The store named by identifier or label. A label resolved before is
    /// checked against its store's current index; otherwise every store the
    /// device sees is opened.
    fn resolve(&mut self, log: &OrgLog, store: &str) -> Outcome<(KeyRing, Snapshot)> {
        let visible = self.client.stores(self.org).map_err(Failure::unavailable)?;
        if let Ok(id) = Id::from_str(store)
            && visible.iter().any(|summary| summary.id == id)
        {
            return self.open(log, id);
        }
        if let Some(id) = self.labels.get(store).copied()
            && visible.iter().any(|summary| summary.id == id)
        {
            let opened = self.open(log, id)?;
            if opened.1.plain.label == store {
                return Ok(opened);
            }
        }
        self.labels.remove(store);
        let mut found = None;
        let mut failure = None;
        for summary in visible {
            match self.open(log, summary.id) {
                Ok(opened) => {
                    self.labels.insert(opened.1.plain.label.clone(), summary.id);
                    if opened.1.plain.label == store && found.is_none() {
                        found = Some(opened);
                    }
                }
                Err(error) => failure = Some(error),
            }
        }
        match (found, failure) {
            (Some(opened), _) => Ok(opened),
            (None, Some(failure)) => Err(failure),
            (None, None) => Err(Failure::Unavailable(format!(
                "no store this device holds keys for is called '{store}'"
            ))),
        }
    }

    /// Reads `part` of secret `name` in the store `authorized` names, on
    /// behalf of its tenant. Only [`crate::access::Credentials::authorize`]
    /// grants an [`Authorized`], so every read passed a credential's allow
    /// list.
    ///
    /// # Errors
    ///
    /// See [`Failure`].
    pub fn read(
        &mut self,
        authorized: &Authorized,
        name: &str,
        part: &Part,
    ) -> Outcome<Zeroizing<String>> {
        let tenant = authorized.tenant();
        let log = self.ready()?;
        let (ring, snapshot) = self.resolve(&log, authorized.store())?;
        if !snapshot.plain.secrets.contains_key(name) {
            return Err(Failure::NotFound);
        }
        let mut objects = self
            .client
            .objects_for(
                &log,
                &ring,
                &snapshot,
                &[(Kind::Secret, name.to_owned())],
                Some(tenant),
            )
            .map_err(Failure::unavailable)?;
        let object = objects.remove(&(Kind::Secret, name.to_owned()));
        let Some(ObjectPlain::Secret { secret }) = object.as_ref() else {
            return Err(Failure::Unavailable(
                "the server returned no secret".to_owned(),
            ));
        };
        part.extract(secret).ok_or(Failure::NoSuchPart)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parts_select_the_whole_secret_a_line_or_a_field() {
        let secret = "hunter2\nuser: alice\nurl: https://example.com";
        let extract = |part: Part| part.extract(secret).map(|text| text.to_string());
        assert_eq!(extract(Part::All).as_deref(), Some(secret));
        assert_eq!(extract(Part::Line(1)).as_deref(), Some("hunter2"));
        assert_eq!(
            extract(Part::Line(-1)).as_deref(),
            Some("url: https://example.com")
        );
        assert_eq!(extract(Part::Line(4)), None);
        assert_eq!(
            extract(Part::Field("user".into())).as_deref(),
            Some("alice")
        );
        assert_eq!(extract(Part::Field("password".into())), None);
    }
}
