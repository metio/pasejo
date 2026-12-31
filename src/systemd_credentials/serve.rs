// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Answers one connection systemd opens to load a credential.
//!
//! The order of the checks is the order of trust: the address says which
//! unit and credential are asked for, the kernel says which unit the peer
//! really runs in, and only a match of the two reaches the allowlist and
//! the store. Every refusal sends more than systemd accepts as a
//! credential ([`reply`](crate::systemd_credentials::reply)), so the unit
//! fails to start, and returns an error the service manager logs.

use std::net::Shutdown;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::UnixStream;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::cli::i18n;
use crate::commands::store_op::try_acquire_store_lock;
use crate::identities;
use crate::integrity;
use crate::models::configuration::{Configuration, SystemdCredential, decrypt_store_bytes};
use crate::secrets;
use crate::systemd_credentials::address::{self, AddressError, Request};
use crate::systemd_credentials::allowlist::{self, Refusal};
use crate::systemd_credentials::cgroup;
use crate::systemd_credentials::peer::{Peer, PeerReader};
use crate::systemd_credentials::reply::{self, Reply};

/// How long a request waits for a store another pasejo process holds. A
/// unit start waits on the answer, so the wait is short.
const STORE_LOCK_WAIT: Duration = Duration::from_secs(5);

/// Why a request whose address parsed is refused before any store is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    /// The peer runs as another user than this server.
    OtherUser,
    /// The peer's cgroup is no unit of this user's service manager.
    NotAUnit,
    /// The peer runs in another unit than its address names.
    UnitMismatch,
    /// The allowlist does not answer the unit and credential.
    Allowlist(Refusal),
}

/// The allowlist entry answering `request` from `peer`, judged from what
/// the address and the kernel said. `uid` is the user this server runs as.
pub fn decide<'a>(
    request: &Request,
    peer: &Peer,
    uid: u32,
    entries: &'a [SystemdCredential],
) -> Result<&'a SystemdCredential, Denial> {
    if peer.uid != uid {
        return Err(Denial::OtherUser);
    }
    let unit = cgroup::unit_of(&peer.cgroup, uid).map_err(|_| Denial::NotAUnit)?;
    if unit != request.unit {
        return Err(Denial::UnitMismatch);
    }
    allowlist::find(entries, request).map_err(Denial::Allowlist)
}

/// Verifies the peer of `stream`, then writes the allowlisted secret to it
/// and closes the stream for writing. Any refusal writes the refusal
/// instead and shuts the stream down. `uid` is the user this server runs
/// as.
pub fn answer(
    stream: &UnixStream,
    configuration: &Configuration,
    peers: &impl PeerReader,
    uid: u32,
) -> Result<()> {
    let (request, secret) = match release(stream, configuration, peers, uid) {
        Ok(released) => released,
        Err(error) => {
            let _ = refuse(stream);
            return Err(error);
        }
    };
    let Reply::Secret(bytes) = reply::reply(Some(secret.as_bytes())) else {
        let _ = refuse(stream);
        bail!(i18n::error_systemd_credential_empty_secret(
            &request.unit,
            &request.credential
        ))
    };
    let mut writer = stream;
    reply::send(&mut writer, Reply::Secret(bytes))
        .and_then(|()| writer.shutdown(Shutdown::Write))
        .with_context(|| {
            i18n::error_systemd_credential_write_failed(&request.unit, &request.credential)
        })?;
    i18n::systemd_credential_released(&request.credential, &request.unit);
    Ok(())
}

/// Sends the refusal and shuts the stream down. The result says whether
/// the refusal could be written; a peer that closed its end after reading
/// part of it counts as refused.
pub fn refuse(stream: &UnixStream) -> std::io::Result<()> {
    let mut writer = stream;
    let sent = reply::send(&mut writer, Reply::Refusal);
    let _ = stream.shutdown(Shutdown::Both);
    sent
}

/// The verified request and its secret.
fn release(
    stream: &UnixStream,
    configuration: &Configuration,
    peers: &impl PeerReader,
    uid: u32,
) -> Result<(Request, Zeroizing<String>)> {
    let (request, peer) = read_request(stream, peers)?;
    let entry = decide(&request, &peer, uid, &configuration.systemd_credentials)
        .map_err(|denial| anyhow::anyhow!(denial_message(denial, &request, &peer, uid)))?;
    let secret = read_secret(configuration, entry)?;
    Ok((request, secret))
}

/// The request the peer's address names, and what the kernel says about
/// the peer.
fn read_request(stream: &UnixStream, peers: &impl PeerReader) -> Result<(Request, Peer)> {
    let address = stream
        .peer_addr()
        .context(i18n::error_systemd_credential_not_a_socket())?;
    let request = match address::parse(address.as_abstract_name()) {
        Ok(request) => request,
        Err(AddressError::Absent) => bail!(i18n::error_systemd_credential_address_absent()),
        Err(AddressError::Malformed) => {
            let name = address
                .as_abstract_name()
                .map_or_else(String::new, |name| name.escape_ascii().to_string());
            bail!(i18n::error_systemd_credential_address_malformed(&name))
        }
    };
    let peer = peers
        .read(stream)
        .context(i18n::error_systemd_credential_peer_unverifiable())?;
    Ok((request, peer))
}

fn denial_message(denial: Denial, request: &Request, peer: &Peer, uid: u32) -> String {
    let cgroup = || peer.cgroup.trim_end().escape_debug().to_string();
    match denial {
        Denial::OtherUser => {
            i18n::error_systemd_credential_peer_user(&peer.uid.to_string(), &uid.to_string())
        }
        Denial::NotAUnit => i18n::error_systemd_credential_cgroup_not_a_unit(&cgroup()),
        Denial::UnitMismatch => {
            i18n::error_systemd_credential_cgroup_mismatch(&request.unit, &cgroup())
        }
        Denial::Allowlist(Refusal::NotAllowed) => {
            i18n::error_systemd_credential_not_allowed(&request.unit, &request.credential)
        }
        Denial::Allowlist(Refusal::Ambiguous) => {
            i18n::error_systemd_credential_ambiguous(&request.unit, &request.credential)
        }
    }
}

/// Decrypts the entry's store and returns the whole secret. Only file
/// stores are served, without pull hooks, since a unit start must not wait
/// on the network. Passphrase-protected identities are left out, because
/// nobody is there to type a passphrase; plugin identities answer their
/// prompts through pinentry only.
fn read_secret(
    configuration: &Configuration,
    entry: &SystemdCredential,
) -> Result<Zeroizing<String>> {
    let Some(registration) = configuration.find_store(&entry.store) else {
        bail!(i18n::error_unknown_store(&entry.store))
    };
    if registration.remote.is_some() {
        bail!(i18n::error_systemd_credential_remote_store(
            &registration.name
        ));
    }
    let lock = try_acquire_store_lock(registration.path(), STORE_LOCK_WAIT)?;
    let pin = integrity::load(registration.path())?;
    let encrypted = secrets::read_encrypted(registration.path())?;
    drop(lock);

    let (protected, usable): (Vec<_>, Vec<_>) = configuration
        .all_identity_files(registration)
        .into_iter()
        .partition(|file| identities::is_passphrase_protected(file));
    if usable.is_empty() && !protected.is_empty() {
        bail!(i18n::error_systemd_credential_identity_passphrase_protected());
    }
    let identities = configuration.read_identity_files_without_terminal(usable)?;
    let store = decrypt_store_bytes(&encrypted, &identities)?;
    integrity::verify_seen(
        &registration.name,
        registration.path(),
        pin.as_ref(),
        &store,
    )?;
    let Some(secret) = store.secrets.get(&entry.secret) else {
        bail!(i18n::error_no_secret_found(&entry.secret))
    };
    Ok(Zeroizing::new(secret.clone()))
}

#[cfg(test)]
mod tests {
    use std::io::{self, Read};
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;

    use age::x25519;
    use assert_fs::TempDir;

    use super::*;
    use crate::models::configuration::{Identity, StoreRegistration, encrypt_store_to_path};
    use crate::models::password_store::{PasswordStore, Recipient};
    use crate::systemd_credentials::peer::Peer;

    const UID: u32 = 1000;
    const SECRET: &str = "-----BEGIN OPENSSH PRIVATE KEY-----\ntest-only\n";

    fn cgroup_of(unit: &str) -> String {
        format!("0::/user.slice/user-{UID}.slice/user@{UID}.service/app.slice/{unit}\n")
    }

    /// A peer the test names, as the kernel would for a process in `unit`.
    struct Fixed(io::Result<Peer>);

    impl Fixed {
        fn in_unit(unit: &str) -> Self {
            Self(Ok(Peer {
                uid: UID,
                cgroup: cgroup_of(unit),
            }))
        }
    }

    impl PeerReader for Fixed {
        fn read(&self, _stream: &UnixStream) -> io::Result<Peer> {
            match &self.0 {
                Ok(peer) => Ok(peer.clone()),
                Err(error) => Err(io::Error::new(error.kind(), error.to_string())),
            }
        }
    }

    /// A store `personal` holding `tik/metio/claude`, readable with the
    /// identity in the temporary directory, allowlisted for
    /// `tik-backend.service` as `tik-metio-key`.
    struct Fixture {
        temp: TempDir,
        configuration: Configuration,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = TempDir::new().unwrap();
            let identity = x25519::Identity::generate();
            let identity_file = temp.path().join("identity.txt");
            std::fs::write(
                &identity_file,
                format!(
                    "{}\n",
                    age::secrecy::ExposeSecret::expose_secret(&identity.to_string())
                ),
            )
            .unwrap();
            let store_path = temp.path().join("store");
            let mut store = PasswordStore::default();
            store.recipients.push(Recipient {
                name: String::from("test"),
                public_key: identity.to_public().to_string(),
            });
            store
                .secrets
                .insert(String::from("tik/metio/claude"), String::from(SECRET));
            encrypt_store_to_path(&store, &store_path).unwrap();
            let configuration = Configuration {
                stores: vec![StoreRegistration {
                    path: store_path,
                    name: String::from("personal"),
                    identities: vec![Identity {
                        file: identity_file,
                    }],
                    ..StoreRegistration::default()
                }],
                systemd_credentials: vec![SystemdCredential {
                    unit: String::from("tik-backend.service"),
                    credential: String::from("tik-metio-key"),
                    store: String::from("personal"),
                    secret: String::from("tik/metio/claude"),
                }],
                ..Configuration::default()
            };
            Self {
                temp,
                configuration,
            }
        }

        /// Connects a client bound to the abstract `address` (or to none),
        /// answers on the server side and returns the result together with
        /// everything the client read. The client reads while the server
        /// answers, as systemd does, since a refusal is larger than the
        /// socket's buffer.
        fn request(
            &self,
            address: Option<&[u8]>,
            peers: &impl PeerReader,
        ) -> (Result<()>, Vec<u8>) {
            self.request_reading(address, peers, None)
        }

        /// Like `request`, with a client that reads at most `limit` bytes
        /// and then closes its end, as systemd does once a credential
        /// exceeds its size limit.
        fn request_reading(
            &self,
            address: Option<&[u8]>,
            peers: &impl PeerReader,
            limit: Option<u64>,
        ) -> (Result<()>, Vec<u8>) {
            let path = self.temp.path().join("listener");
            let _ = std::fs::remove_file(&path);
            let listener = UnixListener::bind(&path).unwrap();
            let client = connect(address, &path);
            let reader = std::thread::spawn(move || {
                let mut received = Vec::new();
                match limit {
                    Some(limit) => {
                        (&client).take(limit).read_to_end(&mut received).unwrap();
                    }
                    None => {
                        (&client).read_to_end(&mut received).unwrap();
                    }
                }
                received
            });
            let (server, _) = listener.accept().unwrap();
            let result = answer(&server, &self.configuration, peers, UID);
            drop(server);
            (result, reader.join().unwrap())
        }
    }

    /// A stream connected to `path` from the abstract address `name`, the
    /// way systemd connects. std connects streams only from unbound
    /// sockets, so the bound client is built through libc.
    fn connect(name: Option<&[u8]>, path: &Path) -> UnixStream {
        fn address(bytes: &[u8]) -> (libc::sockaddr_un, libc::socklen_t) {
            // SAFETY: an all-zero sockaddr_un is a valid value.
            let mut raw: libc::sockaddr_un = unsafe { std::mem::zeroed() };
            raw.sun_family = libc::sa_family_t::try_from(libc::AF_UNIX).unwrap();
            for (target, byte) in raw.sun_path.iter_mut().zip(bytes) {
                *target = libc::c_char::from_ne_bytes([*byte]);
            }
            let length = size_of::<libc::sa_family_t>() + bytes.len();
            (raw, libc::socklen_t::try_from(length).unwrap())
        }
        let Some(name) = name else {
            return UnixStream::connect(path).unwrap();
        };
        // SAFETY: plain socket creation; the descriptor is owned below.
        let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        assert!(fd >= 0, "{}", io::Error::last_os_error());
        // SAFETY: `fd` is a new socket nobody else owns.
        let stream = unsafe { UnixStream::from_raw_fd(fd) };
        let mut abstract_name = vec![0];
        abstract_name.extend_from_slice(name);
        let (raw, length) = address(&abstract_name);
        // SAFETY: `raw` is a valid sockaddr_un of `length` bytes.
        let bound = unsafe { libc::bind(fd, (&raw const raw).cast(), length) };
        assert_eq!(bound, 0, "{}", io::Error::last_os_error());
        let (raw, length) = address(path.as_os_str().as_bytes());
        // SAFETY: `raw` is a valid sockaddr_un of `length` bytes.
        let connected = unsafe { libc::connect(fd, (&raw const raw).cast(), length) };
        assert_eq!(connected, 0, "{}", io::Error::last_os_error());
        stream
    }

    /// An abstract name unique to this test run, so parallel tests and
    /// other processes on the host never collide.
    fn address(unit: &str, credential: &str) -> Vec<u8> {
        let random: u64 = rand_core::RngCore::next_u64(&mut rand_core::OsRng);
        format!("{random:x}/unit/{unit}/{credential}").into_bytes()
    }

    /// Whether the client received the refusal: more bytes than systemd
    /// accepts for a credential, none of them part of a secret.
    fn assert_refused(received: &[u8]) {
        assert_eq!(received.len(), reply::REFUSAL_LEN);
        assert!(received.iter().all(|byte| *byte == reply::REFUSAL_BYTE));
    }

    fn message(result: Result<()>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    #[test]
    fn an_allowlisted_unit_receives_its_secret() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        result.unwrap();
        assert_eq!(received, SECRET.as_bytes());
    }

    #[test]
    fn an_unknown_unit_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(
            Some(&address("other.service", "tik-metio-key")),
            &Fixed::in_unit("other.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("not in the allowlist"));
    }

    #[test]
    fn a_credential_off_the_allowlist_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-default-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("not in the allowlist"));
    }

    #[test]
    fn a_peer_outside_the_claimed_unit_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("evil.service"),
        );
        assert_refused(&received);
        let message = message(result);
        assert!(message.contains("tik-backend.service"), "{message}");
        assert!(message.contains("evil.service"), "{message}");
    }

    #[test]
    fn a_peer_in_no_unit_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let peers = Fixed(Ok(Peer {
            uid: UID,
            cgroup: String::from("0::/user.slice/user-1000.slice/session-2.scope\n"),
        }));
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &peers,
        );
        assert_refused(&received);
        assert!(message(result).contains("session-2.scope"));
    }

    #[test]
    fn a_peer_of_another_user_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let peers = Fixed(Ok(Peer {
            uid: UID + 1,
            cgroup: cgroup_of("tik-backend.service"),
        }));
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &peers,
        );
        assert_refused(&received);
        assert!(message(result).contains("1001"));
    }

    #[test]
    fn a_peer_the_kernel_cannot_name_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let peers = Fixed(Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT)));
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &peers,
        );
        assert_refused(&received);
        assert!(message(result).contains("Could not verify"));
    }

    #[test]
    fn a_malformed_address_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let name = address("tik-backend.service", "tik-metio-key/extra");
        let (result, received) =
            fixture.request(Some(&name), &Fixed::in_unit("tik-backend.service"));
        assert_refused(&received);
        assert!(message(result).contains("tik-metio-key/extra"));
    }

    #[test]
    fn an_unbound_peer_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(None, &Fixed::in_unit("tik-backend.service"));
        assert_refused(&received);
        assert!(message(result).contains("abstract address"));
    }

    #[test]
    fn a_secret_missing_from_the_store_is_refused() {
        i18n::init_for_tests();
        let mut fixture = Fixture::new();
        fixture.configuration.systemd_credentials[0].secret = String::from("tik/gone");
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("tik/gone"));
    }

    #[test]
    fn a_store_the_identities_cannot_decrypt_is_refused() {
        i18n::init_for_tests();
        let mut fixture = Fixture::new();
        let other = fixture.temp.path().join("other-identity.txt");
        std::fs::write(
            &other,
            format!(
                "{}\n",
                age::secrecy::ExposeSecret::expose_secret(
                    &x25519::Identity::generate().to_string()
                )
            ),
        )
        .unwrap();
        fixture.configuration.stores[0].identities = vec![Identity { file: other }];
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(result.is_err());
    }

    #[test]
    fn an_unknown_store_is_refused() {
        i18n::init_for_tests();
        let mut fixture = Fixture::new();
        fixture.configuration.systemd_credentials[0].store = String::from("work");
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("'work'"));
    }

    #[test]
    fn an_empty_secret_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let mut store = crate::models::configuration::decrypt_store_bytes(
            &secrets::read_encrypted(fixture.configuration.stores[0].path()).unwrap(),
            &fixture
                .configuration
                .read_identity_files_without_terminal(
                    fixture
                        .configuration
                        .all_identity_files(&fixture.configuration.stores[0]),
                )
                .unwrap(),
        )
        .unwrap();
        store
            .secrets
            .insert(String::from("tik/metio/claude"), String::new());
        encrypt_store_to_path(&store, fixture.configuration.stores[0].path()).unwrap();
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("is empty"));
    }

    #[test]
    fn an_ambiguous_allowlist_is_refused() {
        i18n::init_for_tests();
        let mut fixture = Fixture::new();
        let duplicate = fixture.configuration.systemd_credentials[0].clone();
        fixture.configuration.systemd_credentials.push(duplicate);
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("more than once"));
    }

    #[test]
    fn a_remote_store_is_refused() {
        i18n::init_for_tests();
        let mut fixture = Fixture::new();
        fixture.configuration.stores[0].remote =
            Some(crate::models::configuration::RemoteLocation {
                server: String::from("https://pasejo.example"),
                org: String::from("org"),
                store: String::from("store"),
            });
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        assert_refused(&received);
        assert!(message(result).contains("personal"));
    }

    #[test]
    fn a_non_utf8_address_is_refused() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let mut name = address("tik-backend.service", "tik-metio-key");
        name.push(0xff);
        let (result, received) =
            fixture.request(Some(&name), &Fixed::in_unit("tik-backend.service"));
        assert_refused(&received);
        assert!(message(result).contains("\\xff"));
    }

    #[test]
    fn a_refusal_to_a_peer_that_stops_reading_keeps_its_reason() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let limit = 1024 * 1024 + 1;
        let (result, received) = fixture.request_reading(
            Some(&address("other.service", "tik-metio-key")),
            &Fixed::in_unit("other.service"),
            Some(limit),
        );
        assert_eq!(received.len(), usize::try_from(limit).unwrap());
        assert!(received.iter().all(|byte| *byte == reply::REFUSAL_BYTE));
        assert!(message(result).contains("not in the allowlist"));
    }

    #[test]
    fn an_allowlisted_secret_is_sent_without_refusal_bytes() {
        i18n::init_for_tests();
        let fixture = Fixture::new();
        let (result, received) = fixture.request(
            Some(&address("tik-backend.service", "tik-metio-key")),
            &Fixed::in_unit("tik-backend.service"),
        );
        result.unwrap();
        assert!(!received.contains(&reply::REFUSAL_BYTE));
        assert!(received.len() < reply::REFUSAL_LEN);
    }

    mod decide {
        use super::super::*;
        use super::{UID, cgroup_of};

        fn entries() -> Vec<SystemdCredential> {
            vec![SystemdCredential {
                unit: String::from("tik-backend.service"),
                credential: String::from("tik-metio-key"),
                store: String::from("personal"),
                secret: String::from("tik/metio/claude"),
            }]
        }

        fn request(unit: &str, credential: &str) -> Request {
            Request {
                unit: unit.to_owned(),
                credential: credential.to_owned(),
            }
        }

        fn peer_in(unit: &str) -> Peer {
            Peer {
                uid: UID,
                cgroup: cgroup_of(unit),
            }
        }

        #[test]
        fn a_matching_peer_gets_its_entry() {
            let entries = entries();
            let entry = decide(
                &request("tik-backend.service", "tik-metio-key"),
                &peer_in("tik-backend.service"),
                UID,
                &entries,
            )
            .unwrap();
            assert_eq!(entry.secret, "tik/metio/claude");
        }

        #[test]
        fn another_user_is_denied_before_the_cgroup_is_judged() {
            let peer = Peer {
                uid: UID + 1,
                cgroup: String::new(),
            };
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer,
                    UID,
                    &entries()
                ),
                Err(Denial::OtherUser)
            );
        }

        #[test]
        fn root_peer_of_a_user_server_is_denied() {
            let peer = Peer {
                uid: 0,
                cgroup: String::from("0::/system.slice/tik-backend.service\n"),
            };
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer,
                    UID,
                    &entries()
                ),
                Err(Denial::OtherUser)
            );
        }

        #[test]
        fn a_cgroup_outside_any_unit_is_denied() {
            let peer = Peer {
                uid: UID,
                cgroup: String::from("0::/user.slice/user-1000.slice/session-2.scope\n"),
            };
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer,
                    UID,
                    &entries()
                ),
                Err(Denial::NotAUnit)
            );
        }

        #[test]
        fn an_empty_cgroup_is_denied() {
            let peer = Peer {
                uid: UID,
                cgroup: String::new(),
            };
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer,
                    UID,
                    &entries()
                ),
                Err(Denial::NotAUnit)
            );
        }

        #[test]
        fn a_peer_in_another_unit_is_denied_even_when_that_unit_is_allowlisted() {
            let mut entries = entries();
            entries.push(SystemdCredential {
                unit: String::from("other.service"),
                credential: String::from("tik-metio-key"),
                store: String::from("personal"),
                secret: String::from("other"),
            });
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer_in("other.service"),
                    UID,
                    &entries
                ),
                Err(Denial::UnitMismatch)
            );
        }

        #[test]
        fn an_unknown_unit_is_denied() {
            assert_eq!(
                decide(
                    &request("unknown.service", "tik-metio-key"),
                    &peer_in("unknown.service"),
                    UID,
                    &entries()
                ),
                Err(Denial::Allowlist(Refusal::NotAllowed))
            );
        }

        #[test]
        fn an_unknown_credential_is_denied() {
            assert_eq!(
                decide(
                    &request("tik-backend.service", "unknown"),
                    &peer_in("tik-backend.service"),
                    UID,
                    &entries()
                ),
                Err(Denial::Allowlist(Refusal::NotAllowed))
            );
        }

        #[test]
        fn a_unit_name_differing_in_case_is_denied() {
            assert_eq!(
                decide(
                    &request("Tik-Backend.service", "tik-metio-key"),
                    &peer_in("Tik-Backend.service"),
                    UID,
                    &entries()
                ),
                Err(Denial::Allowlist(Refusal::NotAllowed))
            );
        }

        #[test]
        fn an_empty_allowlist_denies_everything() {
            assert_eq!(
                decide(
                    &request("tik-backend.service", "tik-metio-key"),
                    &peer_in("tik-backend.service"),
                    UID,
                    &[]
                ),
                Err(Denial::Allowlist(Refusal::NotAllowed))
            );
        }
    }
}
