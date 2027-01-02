// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Reading one secret for one tenant. Every read verifies the membership
//! log, the store's keys and index, and the object, as the CLI does, and
//! keeps the plaintext only for the duration of the request.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, mem};

use pasejo_client::keys::KeyRing;
use pasejo_client::store::{Kind, Snapshot};
use pasejo_client::transport::{Client, Clock, system_clock};
use pasejo_client::workload::{DEFAULT_TOKEN_COMMAND_TIMEOUT, run_token_command};
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::store::{ObjectPlain, Pin};
use pasejo_protocol::{Hash, Id};
use zeroize::Zeroizing;

use crate::access::Authorized;
use crate::config::{Settings, SignIn, TokenSource};
use crate::device::Device;
use crate::session::{Event, Need, State};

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

/// Why an attempt with a session failed.
enum Fault {
    /// The server does not accept the session, for the reason given.
    SessionEnded(String),
    Failed(Failure),
}

impl From<pasejo_client::Error> for Fault {
    fn from(error: pasejo_client::Error) -> Self {
        if error.is(ErrorCode::Unauthorized) {
            Self::SessionEnded(error.to_string())
        } else {
            Self::Failed(Failure::unavailable(error))
        }
    }
}

impl From<Failure> for Fault {
    fn from(failure: Failure) -> Self {
        Self::Failed(failure)
    }
}

/// What callers read about a refused sign-in. `unauthorized` has several
/// causes, so the text names what to compare and claims none of them.
fn refusal(error: &pasejo_client::Error, sign_in: SignIn) -> String {
    let hint = if sign_in == SignIn::Binding && error.is(ErrorCode::Unauthorized) {
        "; the token's audience has to be the one `pasejo-bridge audience` prints for the server's public URL"
    } else {
        ""
    };
    format!("the server refused the sign-in: {error}{hint}")
}

/// The bridge's connection to its organization.
pub struct Bridge {
    client: Client,
    device: Device,
    org: Id,
    genesis: Hash,
    token: TokenSource,
    sign_in: SignIn,
    state: State,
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
            sign_in: settings.config.workload_sign_in,
            state: State::default(),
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

    /// Takes `event` into the state. The client holds a session exactly
    /// while the state is `SignedIn`.
    fn apply(&mut self, event: Event) {
        let now = self.client.now();
        self.state = mem::take(&mut self.state).after(event, now);
        if !matches!(self.state, State::SignedIn { .. }) {
            self.client.set_session(None);
        }
    }

    fn token(&self) -> Outcome<Zeroizing<String>> {
        match &self.token {
            TokenSource::File(path) => {
                fs::read_to_string(path)
                    .map(Zeroizing::new)
                    .map_err(|error| {
                        Failure::Unavailable(format!(
                            "cannot read the workload token {}: {error}",
                            path.display()
                        ))
                    })
            }
            TokenSource::Command(command) => {
                run_token_command(command, DEFAULT_TOKEN_COMMAND_TIMEOUT)
                    .map_err(Failure::unavailable)
            }
        }
    }

    /// Obtains a session unless one is held, and answers whether it is a new
    /// one.
    fn session(&mut self) -> Outcome<bool> {
        match self.state.need(self.client.now()) {
            Need::Nothing => return Ok(false),
            Need::Wait(message) => return Err(Failure::Unavailable(message)),
            Need::SignIn => {}
        }
        let token = match self.token() {
            Ok(token) => token,
            Err(failure) => {
                self.apply(Event::SignInFailed);
                return Err(failure);
            }
        };
        let org = match self.sign_in {
            SignIn::Rules => None,
            SignIn::Binding => Some(self.org),
        };
        match self.client.workload_login(token.trim(), org) {
            Ok(session) => {
                self.apply(Event::SignedIn {
                    expires: session.expires,
                });
                Ok(true)
            }
            Err(error @ pasejo_client::Error::Transport(_)) => {
                self.apply(Event::SignInFailed);
                Err(Failure::unavailable(error))
            }
            Err(error) => {
                let message = refusal(&error, self.sign_in);
                self.apply(Event::SignInRefused {
                    message: message.clone(),
                });
                Err(Failure::Unavailable(message))
            }
        }
    }

    /// Runs `attempt` with a session. When the server refuses a session held
    /// from an earlier request, signs in once and repeats the attempt, so an
    /// attempt only reads or does what may be done twice.
    fn with_session<T>(&mut self, attempt: impl Fn(&mut Self) -> Result<T, Fault>) -> Outcome<T> {
        let mut fresh = self.session()?;
        loop {
            let message = match attempt(self) {
                Ok(value) => return Ok(value),
                Err(Fault::Failed(failure)) => return Err(failure),
                Err(Fault::SessionEnded(message)) => message,
            };
            self.apply(Event::SessionRefused {
                fresh,
                message: message.clone(),
            });
            if fresh {
                return Err(Failure::Unavailable(message));
            }
            fresh = self.session()?;
        }
    }

    /// Asks to join the organization; an existing enrollment counts.
    fn enroll(&self) -> Result<(), Fault> {
        match self.client.enroll(self.org) {
            Err(error) if !error.is(ErrorCode::Conflict) => Err(error.into()),
            _ => Ok(()),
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
    pub fn ready(&mut self) -> Outcome<()> {
        self.with_session(|bridge| bridge.active_log().map(drop))
    }

    /// The current membership log, in which the device is active.
    fn active_log(&mut self) -> Result<Arc<OrgLog>, Fault> {
        let fetched = match self.fetch_log() {
            Err(error) if error.is(ErrorCode::Forbidden) => {
                // Only members and enrolling devices read the log.
                self.enroll()?;
                self.fetch_log()
            }
            other => other,
        };
        let log = Arc::new(fetched?);
        self.log = Some(Arc::clone(&log));
        if log.state().active_device(self.device.id).is_some() {
            return Ok(log);
        }
        let pending = match self.client.enrollment_status(self.org).map_err(Fault::from) {
            Ok(status) => status.pending,
            Err(ended @ Fault::SessionEnded(_)) => return Err(ended),
            Err(Fault::Failed(_)) => false,
        };
        if !pending {
            self.enroll()?;
        }
        Err(Failure::Unavailable(format!(
            "device {} waits for approval (fingerprint {})",
            self.device.id,
            self.fingerprint()
        ))
        .into())
    }

    /// Opens `store`'s keys and verified index.
    fn open(&mut self, log: &OrgLog, store: Id) -> Result<(KeyRing, Snapshot), Fault> {
        let ring = self.client.keys(log, store, &self.device.identities())?;
        let snapshot = self
            .client
            .index(log, &ring, self.pins.get(&store).copied())?;
        if let Some(pin) = snapshot.pin() {
            self.pins.insert(store, pin);
        }
        Ok((ring, snapshot))
    }

    /// The store named by identifier or label. A label resolved before is
    /// checked against its store's current index; otherwise every store the
    /// device sees is opened.
    fn resolve(&mut self, log: &OrgLog, store: &str) -> Result<(KeyRing, Snapshot), Fault> {
        let visible = self.client.stores(self.org)?;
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
                Err(ended @ Fault::SessionEnded(_)) => return Err(ended),
                Err(error) => failure = Some(error),
            }
        }
        match (found, failure) {
            (Some(opened), _) => Ok(opened),
            (None, Some(failure)) => Err(failure),
            (None, None) => Err(Failure::Unavailable(format!(
                "no store this device holds keys for is called '{store}'"
            ))
            .into()),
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
        self.with_session(|bridge| bridge.value(authorized, name, part))
    }

    fn value(
        &mut self,
        authorized: &Authorized,
        name: &str,
        part: &Part,
    ) -> Result<Zeroizing<String>, Fault> {
        let log = self.active_log()?;
        let (ring, snapshot) = self.resolve(&log, authorized.store())?;
        if !snapshot.plain.secrets.contains_key(name) {
            return Err(Failure::NotFound.into());
        }
        let mut objects = self.client.objects_for(
            &log,
            &ring,
            &snapshot,
            &[(Kind::Secret, name.to_owned())],
            Some(authorized.tenant()),
        )?;
        let object = objects.remove(&(Kind::Secret, name.to_owned()));
        let Some(ObjectPlain::Secret { secret }) = object.as_ref() else {
            return Err(Failure::Unavailable("the server returned no secret".to_owned()).into());
        };
        part.extract(secret)
            .ok_or_else(|| Failure::NoSuchPart.into())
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
