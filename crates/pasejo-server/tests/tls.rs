// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The built-in TLS listener and the clients' TLS configuration, exercised
//! over real handshakes with a certificate generated per test.

#![allow(clippy::unwrap_used)]

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use common::Harness;
use pasejo_client::transport::system_clock;
use pasejo_client::{Client, DeviceIdentity};
use pasejo_protocol::Id;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::DeviceKind;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection, StreamOwned,
};

struct Certificate {
    der: CertificateDer<'static>,
    chain: PathBuf,
    key: PathBuf,
    _directory: tempfile::TempDir,
}

fn certificate() -> Certificate {
    let generated =
        rcgen::generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
            .unwrap();
    let directory = tempfile::tempdir().unwrap();
    let certificate = directory.path().join("certificate.pem");
    let key = directory.path().join("key.pem");
    std::fs::write(&certificate, generated.cert.pem()).unwrap();
    std::fs::write(&key, generated.signing_key.serialize_pem()).unwrap();
    Certificate {
        der: generated.cert.der().clone(),
        chain: certificate,
        key,
        _directory: directory,
    }
}

fn client(address: SocketAddr, root: &CertificateDer<'static>) -> Client {
    let device = DeviceIdentity {
        id: Id::random(),
        signer: Arc::new(CompositeKey::generate()),
        kind: DeviceKind::Age,
        recipient: "age1unused".into(),
        label: "tls".into(),
        protection: None,
        attestation: None,
    };
    Client::with_roots(
        &format!("https://{address}"),
        device,
        system_clock(),
        Duration::from_secs(10),
        &[root.to_vec()],
    )
}

/// Completes one handshake with a plain rustls client and returns the
/// negotiated key exchange group and the status line of `GET /v1/server`.
fn handshake(
    provider: Arc<CryptoProvider>,
    root: &CertificateDer<'static>,
    address: SocketAddr,
) -> (NamedGroup, String) {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connection =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut stream = StreamOwned::new(connection, TcpStream::connect(address).unwrap());
    stream
        .write_all(b"GET /v1/server HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut status = [0; 12];
    stream.read_exact(&mut status).unwrap();
    let group = stream.conn.negotiated_key_exchange_group().unwrap().name();
    (group, String::from_utf8_lossy(&status).into_owned())
}

/// A server that completes one handshake with `config`, answers `{}` and
/// reports the negotiated key exchange group, or `None` when the handshake
/// failed.
fn serve_once(
    config: Arc<rustls::ServerConfig>,
) -> (SocketAddr, std::thread::JoinHandle<Option<NamedGroup>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        let connection = ServerConnection::new(config).unwrap();
        let mut stream = StreamOwned::new(connection, socket);
        while stream.conn.is_handshaking() {
            if stream.conn.complete_io(&mut stream.sock).is_err() {
                return None;
            }
        }
        let group = stream.conn.negotiated_key_exchange_group().unwrap().name();
        // Closing a socket that holds unread data resets the connection, and
        // macOS delivers that reset before the answer the client has not read
        // yet, so the request head is read before answering.
        let mut head = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut buffer) {
                Ok(0) | Err(_) => break,
                Ok(read) => head.extend_from_slice(&buffer[..read]),
            }
        }
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}",
        );
        stream.conn.send_close_notify();
        let _ = stream.flush();
        Some(group)
    });
    (address, server)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_tls_listener_serves_the_api_over_x25519mlkem768() {
    let harness = Harness::start().await;
    let certificate = certificate();
    let config = axum_server::tls_rustls::RustlsConfig::from_config(
        pasejo_server::tls::server_config(&certificate.chain, &certificate.key, false).unwrap(),
    );
    let handle = axum_server::Handle::new();
    let router = pasejo_server::app::router(harness.state.clone())
        .into_make_service_with_connect_info::<SocketAddr>();
    let listening = handle.clone();
    tokio::spawn(async move {
        axum_server::bind_rustls("127.0.0.1:0".parse().unwrap(), config)
            .handle(listening)
            .serve(router)
            .await
            .unwrap();
    });
    let address = handle.listening().await.unwrap();

    let root = certificate.der.clone();
    let server: serde_json::Value = tokio::task::spawn_blocking(move || {
        client(address, &root)
            .anonymous("GET", "/v1/server", None::<&()>)
            .unwrap()
    })
    .await
    .unwrap();
    assert!(server.is_object());

    let root = certificate.der.clone();
    let (group, status) = tokio::task::spawn_blocking(move || {
        handshake(pasejo_client::tls::crypto_provider(), &root, address)
    })
    .await
    .unwrap();
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert_eq!(status, "HTTP/1.1 200");
}

/// Attempts one TLS handshake with `versions` and `provider`, answering the
/// negotiated group or the error.
fn try_handshake(
    provider: Arc<CryptoProvider>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    root: &CertificateDer<'static>,
    address: SocketAddr,
) -> Result<NamedGroup, rustls::Error> {
    let mut roots = RootCertStore::empty();
    roots.add(root.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut connection =
        ClientConnection::new(Arc::new(config), ServerName::try_from("localhost").unwrap())
            .unwrap();
    let mut socket = TcpStream::connect(address).unwrap();
    while connection.is_handshaking() {
        connection.complete_io(&mut socket).map_err(|error| {
            error
                .into_inner()
                .and_then(|inner| inner.downcast::<rustls::Error>().ok())
                .map_or(rustls::Error::HandshakeNotComplete, |inner| *inner)
        })?;
    }
    Ok(connection.negotiated_key_exchange_group().unwrap().name())
}

fn classic_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..aws_lc_rs::default_provider()
    })
}

#[test]
fn the_strict_listener_refuses_clients_without_the_hybrid_group() {
    let certificate = certificate();
    let config =
        pasejo_server::tls::server_config(&certificate.chain, &certificate.key, false).unwrap();

    let (address, server) = serve_once(Arc::clone(&config));
    let _ = client(address, &certificate.der).anonymous::<(), serde_json::Value>(
        "GET",
        "/v1/server",
        None,
    );
    assert_eq!(server.join().unwrap(), Some(NamedGroup::X25519MLKEM768));

    let (address, server) = serve_once(Arc::clone(&config));
    let refused = try_handshake(
        classic_provider(),
        rustls::ALL_VERSIONS,
        &certificate.der,
        address,
    );
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(server.join().unwrap(), None);

    // TLS 1.2 has no hybrid group, so the strict listener speaks 1.3 only.
    let (address, server) = serve_once(config);
    let refused = try_handshake(
        pasejo_client::tls::crypto_provider(),
        &[&rustls::version::TLS12],
        &certificate.der,
        address,
    );
    assert!(refused.is_err(), "{refused:?}");
    assert_eq!(server.join().unwrap(), None);
}

#[test]
fn a_listener_with_classic_key_exchange_admits_classic_clients() {
    let certificate = certificate();
    let config =
        pasejo_server::tls::server_config(&certificate.chain, &certificate.key, true).unwrap();

    let (address, server) = serve_once(Arc::clone(&config));
    let _ = client(address, &certificate.der).anonymous::<(), serde_json::Value>(
        "GET",
        "/v1/server",
        None,
    );
    assert_eq!(server.join().unwrap(), Some(NamedGroup::X25519MLKEM768));

    let (address, server) = serve_once(config);
    let (group, _) = handshake(classic_provider(), &certificate.der, address);
    assert_eq!(group, NamedGroup::X25519);
    assert_eq!(server.join().unwrap(), Some(NamedGroup::X25519));
}

/// A server configuration offering only the classic X25519 group.
fn classic_server(certificate: &Certificate) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    let key = PrivateKeyDer::from_pem_file(&certificate.key).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519],
        ..aws_lc_rs::default_provider()
    }))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![certificate.der.clone()], key)
    .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(config)
}

#[test]
fn a_client_reports_or_refuses_a_server_that_negotiates_a_classic_group() {
    use pasejo_client::tls::KeyExchange;

    let certificate = certificate();
    let observed = Arc::new(std::sync::Mutex::new(Vec::new()));
    let observer = {
        let observed = Arc::clone(&observed);
        KeyExchange::Observed(Arc::new(move |group| {
            observed.lock().unwrap().push(group);
        }))
    };

    let (address, server) = serve_once(classic_server(&certificate));
    let answer = client(address, &certificate.der)
        .key_exchange(&observer)
        .anonymous::<(), serde_json::Value>("GET", "/v1/server", None);
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(server.join().unwrap(), Some(NamedGroup::X25519));
    assert_eq!(*observed.lock().unwrap(), vec![NamedGroup::X25519]);

    let strict =
        pasejo_server::tls::server_config(&certificate.chain, &certificate.key, false).unwrap();
    let (address, server) = serve_once(strict);
    let answer = client(address, &certificate.der)
        .key_exchange(&observer)
        .anonymous::<(), serde_json::Value>("GET", "/v1/server", None);
    assert!(answer.is_ok(), "{answer:?}");
    assert_eq!(server.join().unwrap(), Some(NamedGroup::X25519MLKEM768));
    assert_eq!(observed.lock().unwrap().len(), 1, "no hybrid report");

    let (address, server) = serve_once(classic_server(&certificate));
    let refused = client(address, &certificate.der)
        .key_exchange(&KeyExchange::PostQuantum)
        .anonymous::<(), serde_json::Value>("GET", "/v1/server", None);
    assert!(refused.is_err());
    assert_eq!(server.join().unwrap(), None);
}
