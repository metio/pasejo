// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The HTTP transport: one agent that limits the time of a whole request,
//! or of each phase and each read of a streamed one, request proofs bound
//! to the device key, and JSON in both directions.

use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pasejo_protocol::api::{ClientKind, ErrorBody, ErrorCode, user_agent};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::envelope::Signer;
use pasejo_protocol::request::{NONCE_HEADER, PROOF_HEADER, TIMESTAMP_HEADER, prove};
use pasejo_protocol::{Id, Millis};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::{Error, RenewalError, Result};

/// The time in milliseconds since the Unix epoch. Replaceable so tests can
/// share a server's clock.
pub type Clock = Arc<dyn Fn() -> Millis + Send + Sync>;

/// The system clock.
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            })
    })
}

/// The keys and description of this installation.
#[derive(Clone)]
pub struct DeviceIdentity {
    pub id: Id,
    /// Signs with the device key, which may live outside this process,
    /// for example in a phone's secure hardware.
    pub signer: Arc<dyn Signer>,
    pub kind: DeviceKind,
    /// The age recipient (or HPKE public key) wrappings go to.
    pub recipient: String,
    pub label: String,
    /// How the device protects its identity, declared when it enrolls.
    pub protection: Option<pasejo_protocol::policy::Protection>,
    /// The hardware attestation of the device's keys, if it has one.
    pub attestation: Option<pasejo_protocol::attestation::DeviceAttestation>,
}

impl DeviceIdentity {
    /// The device as the membership log records it for `user`.
    #[must_use]
    pub fn record(&self, user: Id) -> DeviceRecord {
        DeviceRecord {
            id: self.id,
            user,
            kind: self.kind,
            recipient: self.recipient.clone(),
            signing_key: self.signer.public_key(),
            label: self.label.clone(),
            protection: self.protection,
            attestation: self.attestation.clone(),
        }
    }

    /// The fingerprint approvers compare.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        pasejo_protocol::device::fingerprint(self.kind, &self.recipient, &self.signer.public_key())
    }

    /// The digest an admin lists a machine's device by.
    #[must_use]
    pub fn digest(&self) -> pasejo_protocol::Hash {
        pasejo_protocol::device::digest(self.kind, &self.recipient, &self.signer.public_key())
    }

    /// The fingerprint a device grant's approval page shows for this
    /// device's signing key.
    #[must_use]
    pub fn key_fingerprint(&self) -> String {
        pasejo_protocol::device::key_fingerprint(&self.signer.public_key())
    }

    /// The approval code a person types instead of the fingerprint.
    #[must_use]
    pub fn approval_code(&self) -> String {
        pasejo_protocol::device::approval_code(
            self.kind,
            &self.recipient,
            &self.signer.public_key(),
        )
    }
}

/// A session token and what the server said about it.
#[derive(Clone)]
pub struct Session {
    pub token: Zeroizing<String>,
    pub expires: Millis,
    pub user: Option<Id>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("expires", &self.expires)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// Signs in again after the server refused the client's session. The sign-in
/// goes through the client it receives, which still holds the refused
/// session.
pub type Renewal = Arc<dyn Fn(&Client) -> Result<Session, RenewalError> + Send + Sync>;

/// The session of a client, which a renewal replaces while other threads
/// send requests. A clone is a session of its own.
#[derive(Default)]
struct HeldSession(Mutex<Option<Session>>);

impl HeldSession {
    fn get(&self) -> Option<Session> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, session: Option<Session>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = session;
    }
}

impl Clone for HeldSession {
    fn clone(&self) -> Self {
        Self(Mutex::new(self.get()))
    }
}

/// What follows a request the server refused with `unauthorized`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Next {
    /// The client holds another session by now; send the request with it.
    Repeat,
    /// Sign in again, then send the request with the new session.
    Renew,
    /// The refusal stands.
    Fail,
}

/// Decides what follows the refusal of a request sent with `used`, by a
/// client that holds `held` now and can sign in again when `renewable`.
fn after_unauthorized(used: &Session, held: Option<&Session>, renewable: bool) -> Next {
    match held {
        _ if !renewable => Next::Fail,
        None => Next::Fail,
        Some(held) if held.token == used.token => Next::Renew,
        Some(_) => Next::Repeat,
    }
}

/// A connection to one server as one device. A clone shares the
/// connection pool and the signer, and keeps the session it was cloned
/// with.
#[derive(Clone)]
pub struct Client {
    base: String,
    agent: ureq::Agent,
    clock: Clock,
    pub device: DeviceIdentity,
    session: HeldSession,
    renewal: Option<Renewal>,
    user_agent: String,
    operator: std::sync::OnceLock<pasejo_protocol::policy::Policy>,
    timeout: Duration,
    roots: Vec<Vec<u8>>,
}

/// The default time limit: of a whole request, its answer's body included,
/// and of each phase and each read of a streamed one
/// ([`Client::get_reader`]).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

fn agent(
    timeout: Duration,
    roots: &[Vec<u8>],
    key_exchange: &crate::tls::KeyExchange,
) -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .tls_config(crate::tls::config_with(roots, key_exchange))
        .build()
        .into()
}

impl Client {
    /// A client for the server at `base_url` that trusts the certificate
    /// authorities bundled with this library.
    #[must_use]
    pub fn new(base_url: &str, device: DeviceIdentity, clock: Clock, timeout: Duration) -> Self {
        Self::with_roots(base_url, device, clock, timeout, &[])
    }

    /// A client that trusts exactly the DER-encoded certificate
    /// authorities `roots`, such as the ones a phone trusts, or the bundled
    /// ones when `roots` is empty.
    #[must_use]
    pub fn with_roots(
        base_url: &str,
        device: DeviceIdentity,
        clock: Clock,
        timeout: Duration,
        roots: &[Vec<u8>],
    ) -> Self {
        Self {
            base: base_url.trim_end_matches('/').to_owned(),
            agent: agent(timeout, roots, &crate::tls::KeyExchange::Classic),
            timeout,
            roots: roots.to_vec(),
            clock,
            device,
            session: HeldSession::default(),
            renewal: None,
            user_agent: user_agent(ClientKind::Cli),
            operator: std::sync::OnceLock::new(),
        }
    }

    /// The server operator's policy layer, fetched once per client.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached.
    pub fn operator_policy(&self) -> Result<&pasejo_protocol::policy::Policy> {
        if let Some(policy) = self.operator.get() {
            return Ok(policy);
        }
        let info = self.server_info()?;
        Ok(self
            .operator
            .get_or_init(|| pasejo_protocol::policy::Policy::operator(&info.policy)))
    }

    /// The policy in force in the organization `log` describes: its own
    /// merged with the server operator's.
    ///
    /// # Errors
    ///
    /// Fails when the server cannot be reached.
    pub fn policy(
        &self,
        log: &pasejo_protocol::log::OrgLog,
    ) -> Result<pasejo_protocol::policy::Policy> {
        Ok(pasejo_protocol::policy::Policy::merge(&[
            pasejo_protocol::policy::Policy::from_log(log),
            self.operator_policy()?.clone(),
        ]))
    }

    /// Accepts the key exchanges `key_exchange` names in every later
    /// connection; a client otherwise accepts classic ones silently.
    #[must_use]
    pub fn key_exchange(mut self, key_exchange: &crate::tls::KeyExchange) -> Self {
        self.set_key_exchange(key_exchange);
        self
    }

    /// [`Self::key_exchange`] in place.
    pub fn set_key_exchange(&mut self, key_exchange: &crate::tls::KeyExchange) {
        self.agent = agent(self.timeout, &self.roots, key_exchange);
    }

    /// Names the program in every request's `User-Agent`; a client
    /// otherwise identifies as the CLI.
    #[must_use]
    pub fn identify_as(mut self, kind: ClientKind) -> Self {
        self.user_agent = user_agent(kind);
        self
    }

    #[must_use]
    pub fn now(&self) -> Millis {
        (self.clock)()
    }

    /// Checks `device` against the attestation the organization in `state`
    /// requires, with the bundled roots and this client's clock, as an
    /// approver does before signing its `device.add`.
    ///
    /// # Errors
    ///
    /// Fails with the device's shortfall.
    pub fn attestation_shortfall(
        &self,
        state: &pasejo_protocol::log::OrgState,
        device: &DeviceRecord,
    ) -> std::result::Result<(), pasejo_protocol::attestation::requirement::Shortfall> {
        use pasejo_protocol::attestation::{Anchors, requirement};
        requirement::check(
            &requirement::Requirement::of_organization(state),
            &Anchors::bundled(),
            device,
            self.now() / 1000,
        )
    }

    #[must_use]
    pub fn base_url(&self) -> &str {
        &self.base
    }

    pub fn set_session(&mut self, session: Option<Session>) {
        self.session.set(session);
    }

    /// The session requests are sent with.
    #[must_use]
    pub fn session(&self) -> Option<Session> {
        self.session.get()
    }

    /// Signs in through `renewal` when the server answers `unauthorized` to
    /// a request, and sends that request once more. Without this a refused
    /// session stays refused.
    #[must_use]
    pub fn renew_with(mut self, renewal: Renewal) -> Self {
        self.renewal = Some(renewal);
        self
    }

    /// The signed-in user.
    ///
    /// # Errors
    ///
    /// Fails without a session naming a user.
    pub fn user(&self) -> Result<Id> {
        self.session()
            .and_then(|session| session.user)
            .ok_or(Error::NoSession)
    }

    /// Runs `send` with the client's session, and once more with another
    /// session when the server answers `unauthorized`.
    ///
    /// Repeating is safe for changes too: a server checks session and proof
    /// before it acts on a request, so a refused one did nothing. Every
    /// other refusal is final, and so is the answer to the second request.
    /// No lock is held meanwhile, so threads whose requests are refused at
    /// the same time may each sign in; all their sessions are valid.
    fn authenticated<T>(&self, send: impl Fn(&Session) -> Result<T>) -> Result<T> {
        let used = self.session().ok_or(Error::NoSession)?;
        let refused = match send(&used) {
            Err(error) if error.is(ErrorCode::Unauthorized) => error,
            answer => return answer,
        };
        let held = self.session();
        let next = match after_unauthorized(&used, held.as_ref(), self.renewal.is_some()) {
            Next::Fail => return Err(refused),
            Next::Repeat => held.ok_or(Error::NoSession)?,
            Next::Renew => self.renewed(&used)?,
        };
        send(&next)
    }

    /// A session in place of `refused`, which the client keeps.
    fn renewed(&self, refused: &Session) -> Result<Session> {
        let renewal = self.renewal.as_ref().ok_or(Error::NoSession)?;
        let session = renewal(self).map_err(Error::Renewal)?;
        // The token may name somebody else by now, and what the caller
        // started as one user must not go on as another.
        if session.user != refused.user {
            return Err(Error::verification(
                "the renewed session belongs to another user",
            ));
        }
        self.session.set(Some(session.clone()));
        Ok(session)
    }

    /// Sends a request with a proof when `authenticated`, and returns the
    /// body of a successful answer.
    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        authenticated: bool,
    ) -> Result<Vec<u8>> {
        if authenticated {
            self.send_limited(method, path, body, ANSWER_LIMIT)
        } else {
            self.send_with(method, path, body, None, ANSWER_LIMIT)
        }
    }

    /// Sends an authenticated request whose answer has up to `limit` bytes.
    fn send_limited(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        self.authenticated(|session| self.send_with(method, path, body, Some(session), limit))
    }

    /// Sends one request with a proof over `session`, if any, and accepts
    /// answers up to `limit` bytes.
    fn send_with(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        session: Option<&Session>,
        limit: u64,
    ) -> Result<Vec<u8>> {
        let mut response = self.request(method, path, body, session)?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|error| Error::Transport(error.to_string()))?;
        if (200..300).contains(&status) {
            Ok(bytes)
        } else {
            Err(api_error(status, &bytes))
        }
    }

    /// Sends a request with a proof over `session`, if any, and returns the
    /// response with its body unread.
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
        session: Option<&Session>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let url = format!("{}{path}", self.base);
        let headers = self.headers(method, path, body.unwrap_or_default(), session)?;
        let response = match (method, body) {
            ("GET", _) => {
                let mut request = self.agent.get(&url);
                for (name, value) in &headers {
                    request = request.header(*name, value);
                }
                request.call()
            }
            ("DELETE", _) => {
                let mut request = self.agent.delete(&url);
                for (name, value) in &headers {
                    request = request.header(*name, value);
                }
                request.call()
            }
            (method, body) => {
                let mut request = match method {
                    "PUT" => self.agent.put(&url),
                    _ => self.agent.post(&url),
                };
                for (name, value) in &headers {
                    request = request.header(*name, value);
                }
                request = request.header("content-type", "application/json");
                request.send(body.unwrap_or_default())
            }
        };
        response.map_err(|error| Error::Transport(error.to_string()))
    }

    /// The headers of a request: the program's name and, with a `session`,
    /// its token and a fresh proof over method, path and `body`.
    fn headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        session: Option<&Session>,
    ) -> Result<Vec<(&'static str, String)>> {
        let mut headers = vec![("user-agent", self.user_agent.clone())];
        if let Some(session) = session {
            let signer = &*self.device.signer;
            let proof = prove(method, path, self.now(), body, &session.token, signer)?;
            headers.push(("authorization", proof.authorization));
            headers.push((TIMESTAMP_HEADER, proof.timestamp));
            headers.push((NONCE_HEADER, proof.nonce));
            headers.push((PROOF_HEADER, proof.proof));
        }
        Ok(headers)
    }

    fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
        serde_json::from_slice(bytes)
            .map_err(|error| Error::verification(format!("malformed answer: {error}")))
    }

    fn encode<B: Serialize>(body: &B) -> Result<Vec<u8>> {
        serde_json::to_vec(body).map_err(|error| Error::Protocol(error.into()))
    }

    /// An authenticated `GET`.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses or answers something malformed.
    pub fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T> {
        Self::decode(&self.send("GET", path, None, true)?)
    }

    /// An authenticated `GET` whose answer, up to `limit` bytes, is
    /// returned as it came.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn get_bytes(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        self.send_limited("GET", path, None, limit)
    }

    /// An authenticated `POST` without a body whose answer is returned as it
    /// came, for answers whose content must stay out of errors.
    pub(crate) fn post_bytes(&self, path: &str) -> Result<Vec<u8>> {
        self.send("POST", path, None, true)
    }

    /// An authenticated `GET` whose answer is read as it arrives, up to
    /// `limit` bytes. Reading past `limit`, or a connection that breaks,
    /// fails the reader with an I/O error.
    ///
    /// The client's time limit applies to each phase on its own: resolving
    /// the name, connecting, sending the request and waiting for the whole
    /// response head. The body has no total, so a long download completes;
    /// the limit bounds each of its reads, and a connection that stays
    /// silent for longer fails the reader. That is an idle limit: a server
    /// that keeps sending single bytes in time keeps the download open until
    /// `limit` bytes arrived.
    ///
    /// Of a refusal's body at most [`REFUSAL_LIMIT`] bytes are read, and no
    /// further read starts once the time limit has passed since the response
    /// head arrived.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses, or when a phase before the body or a
    /// refusal's body takes too long.
    pub fn get_reader(&self, path: &str, limit: u64) -> Result<impl Read + use<>> {
        self.authenticated(|session| self.open_reader(path, limit, session))
    }

    /// Sends the request of [`Self::get_reader`] with `session` and returns
    /// the unread body of a successful answer.
    fn open_reader(&self, path: &str, limit: u64, session: &Session) -> Result<impl Read + use<>> {
        let mut request = self.agent.get(format!("{}{path}", self.base));
        for (name, value) in self.headers("GET", path, &[], Some(session))? {
            request = request.header(name, value);
        }
        let response = request
            .config()
            .timeout_global(None)
            .timeout_resolve(Some(self.timeout))
            .timeout_connect(Some(self.timeout))
            .timeout_send_request(Some(self.timeout))
            .timeout_recv_response(Some(self.timeout))
            .timeout_per_read(Some(self.timeout))
            .build()
            .call()
            .map_err(|error| Error::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let body = response.into_body();
        if (200..300).contains(&status) {
            Ok(body.into_with_config().limit(limit).reader())
        } else {
            let refusal = body.into_reader().take(REFUSAL_LIMIT);
            let bytes = read_until(refusal, Instant::now() + self.timeout)?;
            Err(api_error(status, &bytes))
        }
    }

    /// An authenticated request with a JSON body and a JSON answer.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses or answers something malformed.
    pub fn call<B: Serialize, T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: &B,
    ) -> Result<T> {
        let body = Self::encode(body)?;
        Self::decode(&self.send(method, path, Some(&body), true)?)
    }

    /// An authenticated request whose answer carries no body.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn call_empty<B: Serialize>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<()> {
        let body = body.map(Self::encode).transpose()?;
        self.send(method, path, body.as_deref(), true).map(drop)
    }

    /// An unauthenticated request.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses or answers something malformed.
    pub fn anonymous<B: Serialize, T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<&B>,
    ) -> Result<T> {
        let body = body.map(Self::encode).transpose()?;
        Self::decode(&self.send(method, path, body.as_deref(), false)?)
    }
}

/// The largest answer a request reads, except where a caller names another
/// limit.
const ANSWER_LIMIT: u64 = 64 * 1024 * 1024;

/// How much of a refusal's body a streamed request reads; the rest is
/// dropped.
const REFUSAL_LIMIT: u64 = 64 * 1024;

/// Reads `source` to its end and starts no read after `deadline`. A read
/// that started before it may return later.
fn read_until(mut source: impl Read, deadline: Instant) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut part = [0; 8 * 1024];
    loop {
        if Instant::now() >= deadline {
            return Err(Error::Transport("timeout: refusal".into()));
        }
        match source.read(&mut part) {
            Ok(0) => return Ok(bytes),
            Ok(read) => bytes.extend_from_slice(&part[..read]),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(Error::Transport(error.to_string())),
        }
    }
}

fn api_error(status: u16, bytes: &[u8]) -> Error {
    match serde_json::from_slice::<ErrorBody>(bytes) {
        Ok(body) => Error::Api {
            status,
            code: Some(body.code),
            message: body.message,
            current_version: body.current_version,
            policy: body.policy,
        },
        Err(_) => Error::Api {
            status,
            code: None,
            message: String::from_utf8_lossy(bytes).chars().take(200).collect(),
            current_version: None,
            policy: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{TcpListener, TcpStream};
    use std::thread::JoinHandle;

    use super::*;

    /// The request headers one call sends, read by a loopback server that
    /// answers `204` without a body.
    fn headers_of(call: impl FnOnce(&str)) -> Vec<String> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line.trim().is_empty() {
                    break;
                }
                lines.push(line.trim().to_lowercase());
            }
            (&stream)
                .write_all(b"HTTP/1.1 204 No Content\r\ncontent-length: 0\r\n\r\n")
                .unwrap();
            lines
        });
        call(&base);
        server.join().unwrap()
    }

    fn client(base: &str) -> Client {
        let device = DeviceIdentity {
            id: Id::random(),
            signer: Arc::new(pasejo_protocol::composite::CompositeKey::generate()),
            kind: DeviceKind::Age,
            recipient: String::new(),
            label: "test".into(),
            protection: None,
            attestation: None,
        };
        Client::new(base, device, Arc::new(|| 0), DEFAULT_TIMEOUT)
    }

    /// The bodies of the requests `call` sends, read by a loopback server
    /// that refuses each with `conflict` and serves `count` of them.
    fn bodies_of(count: usize, call: impl FnOnce(&str)) -> Vec<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut bodies = Vec::new();
            for _ in 0..count {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    let line = line.trim().to_lowercase();
                    if let Some(value) = line.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap();
                    }
                    if line.is_empty() {
                        break;
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                bodies.push(body);
                let answer = r#"{"code":"conflict","message":"exists"}"#;
                write!(
                    &stream,
                    "HTTP/1.1 409 Conflict\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
            }
            bodies
        });
        call(&base);
        server.join().unwrap()
    }

    /// The time limit of the clients the streaming tests use.
    const LIMIT: Duration = Duration::from_secs(1);

    const CHUNKED: &str = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";

    /// A signed-in client with the time limit [`LIMIT`], and the loopback
    /// server it talks to, which runs `serve` on the one connection it
    /// accepts.
    fn streaming<T: Send + 'static>(
        serve: impl FnOnce(TcpStream) -> T + Send + 'static,
    ) -> (Client, JoinHandle<T>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || serve(listener.accept().unwrap().0));
        let device = client(&base).device;
        let mut client = Client::new(&base, device, Arc::new(|| 0), LIMIT);
        client.set_session(Some(Session {
            token: "token".to_owned().into(),
            user: None,
            expires: 0,
        }));
        (client, server)
    }

    /// Reads one request without a body; `false` when the client closed
    /// the connection instead.
    fn read_request(stream: &TcpStream) -> bool {
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = String::new();
            match reader.read_line(&mut line) {
                Ok(0) | Err(_) => return false,
                Ok(_) if line.trim().is_empty() => return true,
                Ok(_) => {}
            }
        }
    }

    /// Sends `part` again and again with short pauses until one and a half
    /// times [`LIMIT`] passed or the client is gone, and answers how often.
    /// The clock decides, because a loaded machine stretches the pauses.
    fn drip(mut stream: &TcpStream, part: &str) -> usize {
        let start = Instant::now();
        let mut sent = 0;
        while start.elapsed() < LIMIT * 3 / 2 {
            if stream.write_all(part.as_bytes()).is_err() {
                break;
            }
            sent += 1;
            std::thread::sleep(LIMIT / 20);
        }
        sent
    }

    /// The message of the transport error a streamed request fails with.
    fn refused_by_transport(client: &Client) -> String {
        match client.get_reader("/slow", 1024).err() {
            Some(Error::Transport(message)) => message,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_streamed_body_may_outlast_the_limit_of_ordinary_requests() {
        let (client, server) = streaming(|stream| {
            assert!(read_request(&stream));
            (&stream).write_all(CHUNKED.as_bytes()).unwrap();
            let sent = drip(&stream, "4\r\npart\r\n");
            (&stream).write_all(b"0\r\n\r\n").unwrap();
            // The ordinary request arrives on the same connection.
            assert!(read_request(&stream));
            // The client may be gone before the answer ends.
            let _ = (&stream).write_all(CHUNKED.as_bytes());
            drip(&stream, "4\r\npart\r\n");
            sent
        });
        let mut body = String::new();
        client
            .get_reader("/slow", 1024)
            .unwrap()
            .read_to_string(&mut body)
            .unwrap();
        let error = client.get_bytes("/slow", 1024).unwrap_err();
        assert!(
            matches!(&error, Error::Transport(message) if message == "timeout: global"),
            "{error:?}"
        );
        assert_eq!(body, "part".repeat(server.join().unwrap()));
    }

    #[test]
    fn a_streamed_body_that_stalls_fails_after_what_arrived() {
        let (client, server) = streaming(|stream| {
            assert!(read_request(&stream));
            (&stream).write_all(CHUNKED.as_bytes()).unwrap();
            (&stream).write_all(b"4\r\npart\r\n").unwrap();
            // Silent until the client closes the connection.
            read_request(&stream)
        });
        let mut body = Vec::new();
        let error = client
            .get_reader("/slow", 1024)
            .unwrap()
            .read_to_end(&mut body)
            .unwrap_err();
        assert_eq!(error.to_string(), "timeout: per read");
        assert_eq!(body, b"part");
        drop(client);
        assert!(!server.join().unwrap());
    }

    #[test]
    fn a_streamed_request_limits_the_wait_for_the_whole_response_head() {
        let (client, server) = streaming(|stream| {
            assert!(read_request(&stream));
            (&stream).write_all(b"HTTP/1.1 200 OK\r\n").unwrap();
            drip(&stream, "x-part: 1\r\n");
        });
        assert_eq!(refused_by_transport(&client), "timeout: receive response");
        server.join().unwrap();
    }

    #[test]
    fn a_streamed_request_limits_the_time_of_a_refusal() {
        let (client, server) = streaming(|stream| {
            assert!(read_request(&stream));
            (&stream)
                .write_all(b"HTTP/1.1 403 Forbidden\r\ntransfer-encoding: chunked\r\n\r\n")
                .unwrap();
            drip(&stream, "4\r\npart\r\n");
        });
        assert_eq!(refused_by_transport(&client), "timeout: refusal");
        server.join().unwrap();
    }

    /// What a streamed request fails with when the server refuses it with
    /// `body`.
    fn refusal(body: String) -> Error {
        let (client, server) = streaming(move |stream| {
            assert!(read_request(&stream));
            // The client closes the connection before it read a large body.
            let _ = write!(
                &stream,
                "HTTP/1.1 403 Forbidden\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
        });
        let error = client.get_reader("/refused", 1024).err().unwrap();
        server.join().unwrap();
        error
    }

    #[test]
    fn a_streamed_request_reports_a_refusal_of_any_size() {
        let coded = refusal(r#"{"code":"forbidden","message":"admins only"}"#.into());
        assert!(
            coded.is(pasejo_protocol::api::ErrorCode::Forbidden),
            "{coded:?}"
        );

        let large = refusal("x".repeat(4 * usize::try_from(REFUSAL_LIMIT).unwrap()));
        assert!(
            matches!(
                &large,
                Error::Api { status: 403, code: None, message, .. } if message.len() == 200
            ),
            "{large:?}"
        );
    }

    /// A loopback server that answers one request with the JSON `answer`.
    fn answering(answer: String) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut length = 0;
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim().to_lowercase();
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap();
                }
                if line.is_empty() {
                    break;
                }
            }
            reader.read_exact(&mut vec![0; length]).unwrap();
            write!(
                &stream,
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
        });
        base
    }

    #[test]
    fn a_workload_session_is_kept_only_when_confined_as_asked() {
        let org = Id::random();
        for (asked, answered, kept) in [
            (Some(org), Some(org), true),
            (Some(org), None, false),
            (Some(org), Some(Id::random()), false),
            (None, None, true),
        ] {
            let answer = pasejo_protocol::api::TokenResponse {
                token: "token".into(),
                expires: 1,
                user: Some(Id::random()),
                org: answered,
            };
            let mut client = client(&answering(serde_json::to_string(&answer).unwrap()));
            let result = client.workload_login("a.b.c", asked);
            assert_eq!(result.is_ok(), kept);
            assert!(kept || matches!(result, Err(Error::Verification(_))));
            assert_eq!(client.session().is_some(), kept);
        }
    }

    fn session(token: &str, user: Id) -> Session {
        Session {
            token: token.to_owned().into(),
            expires: 0,
            user: Some(user),
        }
    }

    #[test]
    fn a_refused_session_is_renewed_unless_another_one_took_its_place() {
        let user = Id::random();
        let (used, other) = (session("used", user), session("other", user));
        for (held, renewable, next) in [
            (Some(&used), true, Next::Renew),
            (Some(&other), true, Next::Repeat),
            (None, true, Next::Fail),
            (Some(&used), false, Next::Fail),
            (Some(&other), false, Next::Fail),
            (None, false, Next::Fail),
        ] {
            assert_eq!(after_unauthorized(&used, held, renewable), next);
        }
    }

    const OK: (u16, &str) = (200, "{}");
    const UNAUTHORIZED: (u16, &str) = (401, r#"{"code":"unauthorized","message":"ended"}"#);

    /// A request as the loopback server of [`scripted`] read it.
    #[derive(Debug)]
    struct Seen {
        line: String,
        token: String,
        nonce: String,
        body: Vec<u8>,
    }

    /// A loopback server that gives `answers` in order, one connection
    /// each, and returns what it was asked. It ends when the client asks
    /// for `/end`, so a request too many or too few shows.
    fn scripted(answers: Vec<(u16, &'static str)>) -> (String, JoinHandle<Vec<Seen>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let mut answers = answers.into_iter();
            let mut seen = Vec::new();
            loop {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut lines = Vec::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                    lines.push(line.trim().to_owned());
                }
                let header = |name: &str| {
                    lines
                        .iter()
                        .filter_map(|line| line.split_once(": "))
                        .find(|(found, _)| found.eq_ignore_ascii_case(name))
                        .map(|(_, value)| value.to_owned())
                        .unwrap_or_default()
                };
                let mut body = vec![0; header("content-length").parse().unwrap_or(0)];
                reader.read_exact(&mut body).unwrap();
                let end = lines[0].starts_with("GET /end ");
                let (status, answer) = if end {
                    OK
                } else {
                    answers.next().unwrap_or((500, "one request too many"))
                };
                write!(
                    &stream,
                    "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{answer}",
                    answer.len()
                )
                .unwrap();
                if end {
                    return seen;
                }
                seen.push(Seen {
                    line: lines[0].clone(),
                    token: header("authorization"),
                    nonce: header(NONCE_HEADER),
                    body,
                });
            }
        });
        (base, server)
    }

    /// What `request` came to against a server giving `answers`, the
    /// requests that server saw and how often `renewal` ran.
    fn renewing<T>(
        answers: Vec<(u16, &'static str)>,
        renewal: Option<Result<Session, &'static str>>,
        user: Id,
        request: impl FnOnce(&Client) -> Result<T>,
    ) -> (Result<T>, Vec<Seen>, usize) {
        let (base, server) = scripted(answers);
        let runs = Arc::new(Mutex::new(0));
        let mut client = client(&base);
        client.set_session(Some(session("first", user)));
        if let Some(outcome) = renewal {
            let runs = Arc::clone(&runs);
            client = client.renew_with(Arc::new(move |_| {
                *runs.lock().unwrap() += 1;
                outcome.clone().map_err(RenewalError::from)
            }));
        }
        let result = request(&client);
        let _ = client.anonymous::<(), serde_json::Value>("GET", "/end", None);
        let runs = *runs.lock().unwrap();
        (result, server.join().unwrap(), runs)
    }

    #[test]
    fn an_unauthorized_change_is_repeated_once_with_the_renewed_session() {
        let user = Id::random();
        let (result, seen, runs) = renewing(
            vec![UNAUTHORIZED, OK],
            Some(Ok(session("second", user))),
            user,
            |client| {
                let answer = client.call::<_, serde_json::Value>("POST", "/change", &[1, 2]);
                assert_eq!(client.session().unwrap().token.as_str(), "second");
                answer
            },
        );
        result.unwrap();
        assert_eq!(runs, 1);
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert!(
            seen.iter()
                .all(|seen| seen.line.starts_with("POST /change "))
        );
        assert!(seen[0].token.ends_with("first") && seen[1].token.ends_with("second"));
        assert_ne!(seen[0].nonce, seen[1].nonce);
        assert_eq!(seen[0].body, b"[1,2]");
        assert_eq!(seen[0].body, seen[1].body);
    }

    #[test]
    fn the_second_refusal_is_final() {
        let user = Id::random();
        let (result, seen, runs) = renewing(
            vec![UNAUTHORIZED, UNAUTHORIZED],
            Some(Ok(session("second", user))),
            user,
            |client| client.get::<serde_json::Value>("/read"),
        );
        assert!(result.unwrap_err().is(ErrorCode::Unauthorized));
        assert_eq!((seen.len(), runs), (2, 1));
    }

    #[test]
    fn other_refusals_and_clients_without_a_renewal_send_one_request() {
        let user = Id::random();
        let renewal = || Some(Ok(session("second", user)));
        for (answer, renewal, code) in [
            (
                (401, r#"{"code":"invalid_proof","message":"stale"}"#),
                renewal(),
                ErrorCode::InvalidProof,
            ),
            (
                (403, r#"{"code":"forbidden","message":"no"}"#),
                renewal(),
                ErrorCode::Forbidden,
            ),
            (UNAUTHORIZED, None, ErrorCode::Unauthorized),
        ] {
            let (result, seen, runs) = renewing(vec![answer], renewal, user, |client| {
                client.get::<serde_json::Value>("/read")
            });
            assert!(result.unwrap_err().is(code));
            assert_eq!((seen.len(), runs), (1, 0));
        }
    }

    #[test]
    fn a_failed_renewal_ends_the_request_with_its_own_error() {
        let user = Id::random();
        let (result, seen, runs) = renewing(
            vec![UNAUTHORIZED],
            Some(Err("no machine is bound")),
            user,
            |client| client.get::<serde_json::Value>("/read"),
        );
        let error = result.unwrap_err();
        assert!(
            matches!(&error, Error::Renewal(source) if source.to_string() == "no machine is bound"),
            "{error:?}"
        );
        assert_eq!(error.code(), None);
        assert_eq!((seen.len(), runs), (1, 1));
    }

    #[test]
    fn a_renewed_session_of_another_user_is_refused() {
        let user = Id::random();
        let (result, seen, _) = renewing(
            vec![UNAUTHORIZED],
            Some(Ok(session("second", Id::random()))),
            user,
            |client| {
                let answer = client.get::<serde_json::Value>("/read");
                assert_eq!(client.session().unwrap().token.as_str(), "first");
                answer
            },
        );
        assert!(matches!(result, Err(Error::Verification(_))));
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn a_streamed_request_renews_before_its_body_starts() {
        let user = Id::random();
        let (result, seen, runs) = renewing(
            vec![UNAUTHORIZED, (200, "archive")],
            Some(Ok(session("second", user))),
            user,
            |client| {
                let mut body = String::new();
                client
                    .get_reader("/export", 1024)?
                    .read_to_string(&mut body)
                    .unwrap();
                Ok(body)
            },
        );
        assert_eq!(result.unwrap(), "archive");
        assert_eq!((seen.len(), runs), (2, 1));
    }

    #[test]
    fn a_clone_keeps_the_session_it_was_cloned_with() {
        let user = Id::random();
        let mut client = client("http://127.0.0.1:9");
        client.set_session(Some(session("first", user)));
        let clone = client.clone();
        client.set_session(Some(session("second", user)));
        assert_eq!(clone.session().unwrap().token.as_str(), "first");
    }

    #[test]
    fn a_repeated_founding_sends_the_same_genesis() {
        let org = Id::random();
        let mut kept = None;
        let bodies = bodies_of(2, |base| {
            let mut client = client(base);
            client.device.recipient = age::pq::Identity::generate().to_public().to_string();
            client.set_session(Some(Session {
                token: "token".to_owned().into(),
                user: Some(Id::random()),
                expires: 0,
            }));
            let genesis = client
                .org_genesis(org, "Acme", pasejo_protocol::log::Settings::default())
                .unwrap();
            for _ in 0..2 {
                assert!(
                    client
                        .found_org(&genesis)
                        .unwrap_err()
                        .is(pasejo_protocol::api::ErrorCode::Conflict)
                );
            }
            kept = Some(genesis);
        });
        assert_eq!(bodies[0], bodies[1]);
        let sent: pasejo_protocol::api::CreateOrg = serde_json::from_slice(&bodies[0]).unwrap();
        assert_eq!(Some(&sent.genesis), kept.as_ref());
        let log = pasejo_protocol::log::OrgLog::genesis(sent.genesis).unwrap();
        assert_eq!((log.state().org, log.state().name.as_str()), (org, "Acme"));
    }

    #[test]
    fn requests_name_the_program_and_the_protocol_version() {
        let cli = headers_of(|base| drop(client(base).server_info()));
        let expected = format!("user-agent: pasejo/{} (cli)", pasejo_protocol::api::VERSION);
        assert!(cli.contains(&expected), "{cli:?}");

        let mobile = headers_of(|base| {
            drop(client(base).identify_as(ClientKind::Mobile).server_info());
        });
        assert!(
            mobile
                .iter()
                .any(|line| line.ends_with(" (mobile)") && line.starts_with("user-agent: pasejo/")),
            "{mobile:?}"
        );
    }
}
