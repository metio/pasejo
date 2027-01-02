// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The HTTP transport: one agent that limits the time of a whole request,
//! or of each phase and each read of a streamed one, request proofs bound
//! to the device key, and JSON in both directions.

use std::io::Read;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use pasejo_protocol::api::{ClientKind, ErrorBody, user_agent};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::envelope::Signer;
use pasejo_protocol::request::{NONCE_HEADER, PROOF_HEADER, TIMESTAMP_HEADER, prove};
use pasejo_protocol::{Id, Millis};
use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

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

/// A connection to one server as one device. A clone shares the
/// connection pool and the signer, and keeps the session it was cloned
/// with.
#[derive(Clone)]
pub struct Client {
    base: String,
    agent: ureq::Agent,
    clock: Clock,
    pub device: DeviceIdentity,
    session: Option<Session>,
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
            session: None,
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
        self.session = session;
    }

    #[must_use]
    pub const fn session(&self) -> Option<&Session> {
        self.session.as_ref()
    }

    /// The signed-in user.
    ///
    /// # Errors
    ///
    /// Fails without a session naming a user.
    pub fn user(&self) -> Result<Id> {
        self.session
            .as_ref()
            .and_then(|session| session.user)
            .ok_or(Error::NoSession)
    }

    /// Sends a request with a proof when `authenticated`, and returns the
    /// status and body.
    fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        authenticated: bool,
    ) -> Result<(u16, Vec<u8>)> {
        self.send_limited(method, path, body, authenticated, ANSWER_LIMIT)
    }

    /// [`Client::send`] for answers up to `limit` bytes.
    fn send_limited(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        authenticated: bool,
        limit: u64,
    ) -> Result<(u16, Vec<u8>)> {
        let signer = authenticated.then_some(&*self.device.signer);
        self.send_signed(method, path, body, signer, limit)
    }

    /// Sends a request with a proof by `signer`, if any, and accepts answers
    /// up to `limit` bytes.
    fn send_signed(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        signer: Option<&dyn Signer>,
        limit: u64,
    ) -> Result<(u16, Vec<u8>)> {
        let mut response = self.request(method, path, body, signer)?;
        let status = response.status().as_u16();
        let bytes = response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|error| Error::Transport(error.to_string()))?;
        Ok((status, bytes))
    }

    /// Sends a request with a proof by `signer`, if any, and returns the
    /// response with its body unread.
    fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        signer: Option<&dyn Signer>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let url = format!("{}{path}", self.base);
        let headers = self.headers(method, path, body.as_deref().unwrap_or_default(), signer)?;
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

    /// The headers of a request: the program's name and, with a `signer`,
    /// the session and the proof over method, path and `body`.
    fn headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        signer: Option<&dyn Signer>,
    ) -> Result<Vec<(&'static str, String)>> {
        let mut headers = vec![("user-agent", self.user_agent.clone())];
        if let Some(signer) = signer {
            let session = self.session.as_ref().ok_or(Error::NoSession)?;
            let proof = prove(method, path, self.now(), body, &session.token, signer)?;
            headers.push(("authorization", proof.authorization));
            headers.push((TIMESTAMP_HEADER, proof.timestamp));
            headers.push((NONCE_HEADER, proof.nonce));
            headers.push((PROOF_HEADER, proof.proof));
        }
        Ok(headers)
    }

    fn decode<T: DeserializeOwned>(status: u16, bytes: &[u8]) -> Result<T> {
        if (200..300).contains(&status) {
            serde_json::from_slice(bytes)
                .map_err(|error| Error::verification(format!("malformed answer: {error}")))
        } else {
            Err(api_error(status, bytes))
        }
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
        let (status, bytes) = self.send("GET", path, None, true)?;
        Self::decode(status, &bytes)
    }

    /// An authenticated `GET` whose answer, up to `limit` bytes, is
    /// returned as it came.
    ///
    /// # Errors
    ///
    /// Fails when the server refuses.
    pub fn get_bytes(&self, path: &str, limit: u64) -> Result<Vec<u8>> {
        let (status, bytes) = self.send_limited("GET", path, None, true, limit)?;
        if (200..300).contains(&status) {
            Ok(bytes)
        } else {
            Err(api_error(status, &bytes))
        }
    }

    /// An authenticated `POST` without a body whose answer is returned as it
    /// came, for answers whose content must stay out of errors.
    pub(crate) fn post_bytes(&self, path: &str) -> Result<Vec<u8>> {
        let (status, bytes) = self.send("POST", path, None, true)?;
        if (200..300).contains(&status) {
            Ok(bytes)
        } else {
            Err(api_error(status, &bytes))
        }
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
        let mut request = self.agent.get(format!("{}{path}", self.base));
        for (name, value) in self.headers("GET", path, &[], Some(&*self.device.signer))? {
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
        let (status, bytes) = self.send(method, path, Some(Self::encode(body)?), true)?;
        Self::decode(status, &bytes)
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
        let (status, bytes) = self.send(method, path, body, true)?;
        if (200..300).contains(&status) {
            Ok(())
        } else {
            Err(api_error(status, &bytes))
        }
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
        let (status, bytes) = self.send(method, path, body, false)?;
        Self::decode(status, &bytes)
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
        client.session = Some(Session {
            token: "token".to_owned().into(),
            user: None,
            expires: 0,
        });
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
            assert_eq!(client.session.is_some(), kept);
        }
    }

    #[test]
    fn a_repeated_founding_sends_the_same_genesis() {
        let org = Id::random();
        let mut kept = None;
        let bodies = bodies_of(2, |base| {
            let mut client = client(base);
            client.device.recipient = age::pq::Identity::generate().to_public().to_string();
            client.session = Some(Session {
                token: "token".to_owned().into(),
                user: Some(Id::random()),
                expires: 0,
            });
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
