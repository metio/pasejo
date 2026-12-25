// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An in-process SSH git host: a russh server on 127.0.0.1 that accepts one
//! client key and runs the host's `git upload-pack` and `git receive-pack`
//! against one bare repository.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used)]

pub mod merge;

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub use pasejo_git::{GitError, MergeOutcome, StoreMerge};
use russh::keys::{PrivateKey, PublicKey, ssh_key};
use russh::server::{Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg};
use tokio::io::{AsyncWriteExt, copy};

/// The host's git, which serves the repository.
const GIT: &str = "/usr/bin/git";
/// The store file's path inside the repository.
pub const STORE_PATH: &str = "stores/team.age";

pub fn private_key(seed: u8) -> PrivateKey {
    PrivateKey::from(ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]))
}

pub fn openssh(key: &PublicKey) -> String {
    key.to_openssh().unwrap()
}

/// A git host serving one bare repository to one client key.
pub struct GitHost {
    pub port: u16,
    /// The host key in OpenSSH form, as a device pins it.
    pub host_key: String,
    pub repository: PathBuf,
    down: Arc<AtomicBool>,
    _directory: tempfile::TempDir,
}

impl GitHost {
    /// Starts a host whose repository's `main` holds `store` at
    /// [`STORE_PATH`], accepting the client key of `client_seed`.
    pub fn start(client_seed: u8, store: &[u8]) -> Self {
        Self::start_with(client_seed, store, false)
    }

    /// [`Self::start`] for a host offering only the classic key exchange
    /// `curve25519-sha256`.
    pub fn start_classic(client_seed: u8, store: &[u8]) -> Self {
        Self::start_with(client_seed, store, true)
    }

    fn start_with(client_seed: u8, store: &[u8], classic: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let repository = directory.path().join("team.git");
        let bare = git2::Repository::init_bare(&repository).unwrap();
        commit(&bare, store);
        let host = private_key(200);
        let host_key = openssh(host.public_key());
        let allowed = private_key(client_seed).public_key().clone();
        let down = Arc::new(AtomicBool::new(false));
        let (ports, port) = std::sync::mpsc::channel();
        let served = repository.clone();
        let refusing = Arc::clone(&down);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(serve(host, allowed, served, refusing, ports, classic));
        });
        Self {
            port: port.recv().unwrap(),
            host_key,
            repository,
            down,
            _directory: directory,
        }
    }

    /// The repository's URL in the `ssh://` form.
    pub fn url(&self) -> String {
        format!(
            "ssh://git@127.0.0.1:{}{}",
            self.port,
            self.repository.display()
        )
    }

    /// Drops every new connection while `down`, as an unreachable host.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// The store file at `main`.
    pub fn store(&self) -> Vec<u8> {
        let bare = git2::Repository::open_bare(&self.repository).unwrap();
        let head = bare.find_reference("refs/heads/main").unwrap();
        let tree = head.peel_to_commit().unwrap().tree().unwrap();
        let entry = tree.get_path(Path::new(STORE_PATH)).unwrap();
        bare.find_blob(entry.id()).unwrap().content().to_vec()
    }

    /// The number of commits on `main`.
    pub fn commits(&self) -> usize {
        let bare = git2::Repository::open_bare(&self.repository).unwrap();
        let mut walk = bare.revwalk().unwrap();
        walk.push_ref("refs/heads/main").unwrap();
        walk.count()
    }
}

/// Commits `store` at [`STORE_PATH`] as the first commit of `main`.
fn commit(bare: &git2::Repository, store: &[u8]) {
    let blob = bare.blob(store).unwrap();
    let mut stores = bare.treebuilder(None).unwrap();
    stores.insert("team.age", blob, 0o100_644).unwrap();
    let stores = stores.write().unwrap();
    let mut root = bare.treebuilder(None).unwrap();
    root.insert("stores", stores, 0o040_000).unwrap();
    root.insert("README", bare.blob(b"team store\n").unwrap(), 0o100_644)
        .unwrap();
    let tree = bare.find_tree(root.write().unwrap()).unwrap();
    let signature = git2::Signature::now("laptop", "laptop@example.com").unwrap();
    bare.commit(
        Some("refs/heads/main"),
        &signature,
        &signature,
        "Add the store",
        &tree,
        &[],
    )
    .unwrap();
}

async fn serve(
    host: PrivateKey,
    allowed: PublicKey,
    repository: PathBuf,
    down: Arc<AtomicBool>,
    ports: std::sync::mpsc::Sender<u16>,
    classic: bool,
) {
    let mut config = russh::server::Config {
        keys: vec![host],
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: Some(Duration::from_secs(60)),
        ..russh::server::Config::default()
    };
    if classic {
        config.preferred.kex = std::borrow::Cow::Borrowed(&[
            russh::kex::CURVE25519,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]);
    }
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    ports.send(listener.local_addr().unwrap().port()).unwrap();
    loop {
        let Ok((stream, _)) = listener.accept().await else {
            continue;
        };
        if down.load(Ordering::SeqCst) {
            drop(stream);
            continue;
        }
        let handler = Handler {
            allowed: allowed.clone(),
            repository: repository.clone(),
            channels: HashMap::new(),
        };
        let config = Arc::clone(&config);
        tokio::spawn(async move {
            if let Ok(session) = russh::server::run_stream(config, stream, handler).await {
                let _ = session.await;
            }
        });
    }
}

struct Handler {
    allowed: PublicKey,
    repository: PathBuf,
    channels: HashMap<ChannelId, Channel<Msg>>,
}

impl Handler {
    fn exec(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), russh::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        let parsed = parse(&command).filter(|(_, path)| Path::new(path) == self.repository);
        let (Some((service, _)), Some(channel)) = (parsed, self.channels.remove(&id)) else {
            session.channel_failure(id)?;
            return Ok(());
        };
        session.channel_success(id)?;
        tokio::spawn(run(channel, service, self.repository.clone()));
        Ok(())
    }

    fn accepts(&self, key: &PublicKey) -> Auth {
        if key.key_data() == self.allowed.key_data() {
            Auth::Accept
        } else {
            Auth::reject()
        }
    }
}

/// The git service and repository path of an SSH command as git sends it:
/// `git-upload-pack '/path'`.
fn parse(command: &str) -> Option<(&'static str, String)> {
    let (service, path) = command.split_once(' ')?;
    let service = match service {
        "git-upload-pack" => "upload-pack",
        "git-receive-pack" => "receive-pack",
        _ => return None,
    };
    let path = path.strip_prefix('\'')?.strip_suffix('\'')?;
    Some((service, path.replace(r"'\''", "'")))
}

impl russh::server::Handler for Handler {
    type Error = russh::Error;

    fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        std::future::ready(Ok(self.accepts(offer.public_key)))
    }

    fn auth_publickey(
        &mut self,
        _user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> impl Future<Output = Result<Auth, Self::Error>> + Send {
        std::future::ready(Ok(self.accepts(key.public_key)))
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.channels.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    fn exec_request(
        &mut self,
        id: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(self.exec(id, data, session))
    }
}

/// Runs `git <service>` with the channel as its standard input and output.
async fn run(channel: Channel<Msg>, service: &'static str, repository: PathBuf) {
    let mut child = tokio::process::Command::new(GIT)
        .arg(service)
        .arg(&repository)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the host's git runs");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let (mut read, write) = channel.split();
    let mut writer = write.make_writer();
    let output = tokio::spawn(async move {
        let _ = copy(&mut stdout, &mut writer).await;
        let _ = writer.flush().await;
    });
    let input = tokio::spawn(async move {
        while let Some(message) = read.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    if stdin.write_all(&data).await.is_err() {
                        break;
                    }
                }
                ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
    });
    let status = child.wait().await.unwrap();
    let _ = output.await;
    input.abort();
    let code = status
        .code()
        .and_then(|code| u32::try_from(code).ok())
        .unwrap_or(1);
    let _ = write.exit_status(code).await;
    let _ = write.eof().await;
    let _ = write.close().await;
}
