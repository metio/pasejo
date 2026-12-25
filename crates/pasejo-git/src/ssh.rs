// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! libgit2's `ssh` transport, implemented with russh.
//!
//! libgit2 is built without libssh2, so it has no SSH transport of its own;
//! this module registers one. libgit2 creates a transport per fetch or push
//! through a process-global factory that receives only the remote, so the
//! credentials and the location of the operation reach it through a
//! thread-local [`Context`] that [`scoped`] installs around the operation.
//! libgit2 runs a fetch or a push entirely on the calling thread, including
//! the factory and every read and write of the stream.
//!
//! Every connection runs russh on its own current-thread tokio runtime,
//! driven by the blocking reads and writes libgit2 makes. Calling into it
//! from inside another tokio runtime panics.

use std::cell::RefCell;
use std::io::{self, Read, Write};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use russh::client::{self, Handle, Msg};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate, ssh_key};
use russh::{Channel, ChannelMsg, Disconnect, kex};
use tokio::runtime::Runtime;

use super::location::Location;
use crate::error::GitError;

/// How long connecting, the key exchange and authentication may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a connection may stay silent before it counts as lost.
const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(60);

/// The device's SSH key and the host key it trusts.
#[derive(Clone)]
pub struct Credentials {
    key: Arc<PrivateKey>,
    host_key: PublicKey,
    post_quantum_only: bool,
}

impl Credentials {
    /// `seed` is a 32-byte Ed25519 seed; `host_key` an OpenSSH public key
    /// line such as `ssh-ed25519 AAAA…`, whose comment is ignored.
    /// With `post_quantum_only` a connection offers the hybrid key exchange
    /// `mlkem768x25519-sha256` alone.
    pub fn new(seed: &[u8], host_key: &str, post_quantum_only: bool) -> Result<Self, GitError> {
        Ok(Self {
            post_quantum_only,
            key: Arc::new(private_key(seed)?),
            host_key: PublicKey::from_openssh(host_key.trim()).map_err(|_| GitError::KeyInvalid)?,
        })
    }
}

fn private_key(seed: &[u8]) -> Result<PrivateKey, GitError> {
    let seed: &[u8; 32] = seed.try_into().map_err(|_| GitError::KeyInvalid)?;
    Ok(PrivateKey::from(
        ssh_key::private::Ed25519Keypair::from_seed(seed),
    ))
}

/// The OpenSSH public key of `seed`, with `comment`, for the person to add
/// as a deploy key.
pub fn public_key(seed: &[u8], comment: &str) -> Result<String, GitError> {
    let mut public = private_key(seed)?.public_key().clone();
    public.set_comment(comment);
    public.to_openssh().map_err(|_| GitError::KeyInvalid)
}

/// Why a connection failed, recorded so the operation that libgit2 reports
/// as a generic error can be named.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Network(String),
    Authentication,
    HostKey {
        presented: String,
    },
    Refused(String),
    /// The host offers no key exchange the connection accepts.
    KeyExchange,
}

impl From<Failure> for GitError {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Network(_) => Self::Unreachable,
            Failure::Authentication => Self::AuthenticationFailed,
            Failure::HostKey { presented } => Self::HostKeyMismatch { presented },
            Failure::Refused(_) => Self::RepositoryFailed,
            Failure::KeyExchange => Self::KeyExchangeRefused,
        }
    }
}

/// What one fetch or push connects to and with.
pub struct Context {
    location: Location,
    credentials: Credentials,
    failure: Mutex<Option<Failure>>,
}

impl Context {
    pub fn new(location: Location, credentials: Credentials) -> Arc<Self> {
        Arc::new(Self {
            location,
            credentials,
            failure: Mutex::new(None),
        })
    }

    /// The first failure a connection of this context recorded.
    pub fn take_failure(&self) -> Option<Failure> {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn fail(&self, failure: Failure) -> Failure {
        let mut slot = self.failure.lock().unwrap_or_else(PoisonError::into_inner);
        if slot.is_none() {
            *slot = Some(failure.clone());
        }
        failure
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<Context>>> = const { RefCell::new(None) };
}

struct Restore(Option<Arc<Context>>);

impl Drop for Restore {
    fn drop(&mut self) {
        let previous = self.0.take();
        CURRENT.with(|current| *current.borrow_mut() = previous);
    }
}

/// Runs `operation` with `context` as the SSH context of this thread.
pub fn scoped<T>(context: &Arc<Context>, operation: impl FnOnce() -> T) -> Result<T, GitError> {
    register()?;
    let previous = CURRENT.with(|current| current.borrow_mut().replace(Arc::clone(context)));
    let _restore = Restore(previous);
    Ok(operation())
}

/// Registers the transport for `ssh://` URLs, once per process.
///
/// `git2::transport::register` is unsafe because libgit2 keeps registered
/// transports in a global list without a lock, so registering must not race
/// with libgit2 creating a transport. This crate is the only libgit2 user in
/// the process, and every fetch and push of the crate runs inside
/// [`scoped`], which registers first. `OnceLock` runs the registration
/// exactly once and blocks every other caller until it has finished, so no
/// transport is created while the list changes, and nothing is registered
/// afterwards.
fn register() -> Result<(), GitError> {
    static REGISTERED: OnceLock<Result<(), String>> = OnceLock::new();
    REGISTERED
        .get_or_init(|| {
            // SAFETY: see above; this is the only registration and no
            // transport exists before it returns.
            unsafe {
                git2::transport::register("ssh", |remote| {
                    git2::transport::Transport::smart(remote, false, Subtransport)
                })
            }
            .map_err(|error| error.message().to_owned())
        })
        .clone()
        .map_err(|_| GitError::RepositoryFailed)
}

struct Subtransport;

impl git2::transport::SmartSubtransport for Subtransport {
    fn action(
        &self,
        _url: &str,
        action: git2::transport::Service,
    ) -> Result<Box<dyn git2::transport::SmartSubtransportStream>, git2::Error> {
        let context = CURRENT
            .with(|current| current.borrow().clone())
            .ok_or_else(|| git2::Error::from_str("no SSH context on this thread"))?;
        let service = match action {
            git2::transport::Service::UploadPackLs | git2::transport::Service::UploadPack => {
                "git-upload-pack"
            }
            git2::transport::Service::ReceivePackLs | git2::transport::Service::ReceivePack => {
                "git-receive-pack"
            }
        };
        Stream::open(&context, service)
            .map(|stream| Box::new(stream) as Box<dyn git2::transport::SmartSubtransportStream>)
            .map_err(|failure| git2::Error::from_str(&format!("{failure:?}")))
    }

    fn close(&self) -> Result<(), git2::Error> {
        Ok(())
    }
}

/// Accepts the server only when it presents the pinned key; otherwise it
/// records the presented key. Without a pinned key it records the key and
/// refuses, which is how [`host_key`] learns it.
struct Verifier {
    pinned: Option<PublicKey>,
    presented: Arc<Mutex<Option<String>>>,
}

impl Verifier {
    fn verify(&self, server_public_key: &PublicKeyOrCertificate) -> bool {
        let presented = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(certificate) => {
                PublicKey::new(certificate.public_key().clone(), "")
            }
        };
        if self
            .pinned
            .as_ref()
            .is_some_and(|pinned| pinned.key_data() == presented.key_data())
        {
            return true;
        }
        let mut presented_key = presented;
        presented_key.set_comment("");
        *self
            .presented
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = presented_key.to_openssh().ok();
        false
    }
}

impl client::Handler for Verifier {
    type Error = russh::Error;

    fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> impl Future<Output = Result<bool, Self::Error>> + Send {
        let accepted = self.verify(server_public_key);
        std::future::ready(Ok(accepted))
    }
}

fn runtime() -> Result<Runtime, Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| Failure::Network(error.to_string()))
}

/// The key exchange of a connection that admits no classic one, which a
/// recording attacker could break once a quantum computer exists, plus the
/// extension markers russh offers by default.
const POST_QUANTUM_KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

fn config(post_quantum_only: bool) -> Arc<client::Config> {
    let mut config = client::Config {
        inactivity_timeout: Some(INACTIVITY_TIMEOUT),
        ..client::Config::default()
    };
    if post_quantum_only {
        config.preferred.kex = std::borrow::Cow::Borrowed(POST_QUANTUM_KEX);
    }
    Arc::new(config)
}

async fn connect(
    location: &Location,
    pinned: Option<PublicKey>,
    post_quantum_only: bool,
) -> Result<Handle<Verifier>, Failure> {
    let presented = Arc::new(Mutex::new(None));
    let verifier = Verifier {
        pinned,
        presented: Arc::clone(&presented),
    };
    let connected = tokio::time::timeout(
        CONNECT_TIMEOUT,
        client::connect(config(post_quantum_only), location.address(), verifier),
    )
    .await;
    match connected {
        Ok(Ok(handle)) => Ok(handle),
        Ok(Err(russh::Error::NoCommonAlgo {
            kind: russh::AlgorithmKind::Kex,
            ..
        })) if post_quantum_only => Err(Failure::KeyExchange),
        Ok(Err(error)) => {
            let presented = presented
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            Err(presented.map_or_else(
                || Failure::Network(error.to_string()),
                |presented| Failure::HostKey { presented },
            ))
        }
        Err(_) => Err(Failure::Network(String::from("connecting timed out"))),
    }
}

/// The host key `url`'s host presents, in OpenSSH form, for the person to
/// compare and the app to pin. Nothing is authenticated or sent.
pub fn host_key(location: &Location) -> Result<String, GitError> {
    let runtime = runtime()?;
    match runtime.block_on(connect(location, None, false)) {
        Err(Failure::HostKey { presented }) => Ok(presented),
        Err(failure) => Err(failure.into()),
        Ok(_) => Err(GitError::RepositoryFailed),
    }
}

/// One `git-upload-pack` or `git-receive-pack` run on the host, as the
/// byte stream libgit2 speaks the git protocol over.
struct Stream {
    runtime: Runtime,
    handle: Handle<Verifier>,
    channel: Channel<Msg>,
    context: Arc<Context>,
    buffer: Vec<u8>,
    position: usize,
    finished: bool,
}

impl Stream {
    fn open(context: &Arc<Context>, service: &str) -> Result<Self, Failure> {
        let runtime = runtime()?;
        let location = &context.location;
        let credentials = &context.credentials;
        let opened = runtime.block_on(async {
            let mut handle = connect(
                location,
                Some(credentials.host_key.clone()),
                credentials.post_quantum_only,
            )
            .await?;
            let authenticated = tokio::time::timeout(
                CONNECT_TIMEOUT,
                handle.authenticate_publickey(
                    location.user.clone(),
                    PrivateKeyWithHashAlg::new(Arc::clone(&credentials.key), None),
                ),
            )
            .await
            .map_err(|_| Failure::Network(String::from("authentication timed out")))?
            .map_err(|error| Failure::Network(error.to_string()))?;
            if !authenticated.success() {
                return Err(Failure::Authentication);
            }
            let channel = handle
                .channel_open_session()
                .await
                .map_err(|error| Failure::Network(error.to_string()))?;
            channel
                .exec(true, location.command(service))
                .await
                .map_err(|error| Failure::Network(error.to_string()))?;
            Ok((handle, channel))
        });
        let (handle, channel) = opened.map_err(|failure| context.fail(failure))?;
        Ok(Self {
            runtime,
            handle,
            channel,
            context: Arc::clone(context),
            buffer: Vec::new(),
            position: 0,
            finished: false,
        })
    }
}

impl Read for Stream {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        while self.position == self.buffer.len() {
            if self.finished {
                return Ok(0);
            }
            match self.runtime.block_on(self.channel.wait()) {
                Some(ChannelMsg::Data { data }) => {
                    self.buffer = data.to_vec();
                    self.position = 0;
                }
                Some(ChannelMsg::Failure) => {
                    let failure = Failure::Refused(String::from("the host refused the command"));
                    self.context.fail(failure);
                    return Err(io::Error::other("the host refused the command"));
                }
                Some(ChannelMsg::ExitStatus { exit_status }) if exit_status != 0 => {
                    self.context
                        .fail(Failure::Refused(format!("exit status {exit_status}")));
                }
                Some(ChannelMsg::Eof | ChannelMsg::Close) | None => self.finished = true,
                Some(_) => {}
            }
        }
        let count = out.len().min(self.buffer.len() - self.position);
        out[..count].copy_from_slice(&self.buffer[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

impl Write for Stream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.runtime
            .block_on(self.channel.data(data))
            .map_err(|error| {
                self.context.fail(Failure::Network(error.to_string()));
                io::Error::other(error)
            })?;
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let channel = &self.channel;
        let handle = &self.handle;
        self.runtime.block_on(async {
            let _ = channel.eof().await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn a_seed_gives_its_ed25519_public_key() {
        let key = public_key(&[7; 32], "Pixel").unwrap();
        assert!(key.starts_with("ssh-ed25519 AAAA"), "{key}");
        assert!(key.ends_with(" Pixel"), "{key}");
        assert_eq!(key, public_key(&[7; 32], "Pixel").unwrap());
    }

    #[test]
    fn keys_of_the_wrong_shape_are_refused() {
        let host = public_key(&[1; 32], "").unwrap();
        assert!(Credentials::new(&[7; 32], &host, false).is_ok());
        assert!(matches!(
            Credentials::new(&[7; 31], &host, false),
            Err(GitError::KeyInvalid)
        ));
        assert!(matches!(
            Credentials::new(&[7; 32], "ssh-ed25519 nonsense", false),
            Err(GitError::KeyInvalid)
        ));
    }
}
