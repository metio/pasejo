// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The TLS configuration of the server's listener and of its outgoing
//! requests.
//!
//! Every configuration names its crypto provider explicitly. The build
//! compiles only the aws-lc-rs provider, and `main` also installs it as the
//! process default, so a dependency that asks rustls for the default gets
//! the same provider instead of a startup panic.

use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore, ServerConfig};

/// aws-lc-rs with the hybrid post-quantum key exchange `X25519MLKEM768`
/// preferred, then the classic groups for peers that lack it.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// aws-lc-rs with `X25519MLKEM768` as its only key exchange.
#[must_use]
pub fn post_quantum_provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

/// Installs [`crypto_provider`] as the process default, unless a provider is
/// installed already.
pub fn install_default() {
    // A second call finds the provider of the first and keeps it.
    let _ = Arc::unwrap_or_clone(crypto_provider()).install_default();
}

/// The listener's configuration: the certificate chain and private key from
/// PEM files and ALPN for HTTP/2 and HTTP/1.1.
///
/// Without `classic_key_exchange` it speaks TLS 1.3 with `X25519MLKEM768` only,
/// so a client lacking the hybrid group fails the handshake instead of getting
/// a session a quantum computer could later decrypt; with it, TLS 1.3 and 1.2
/// and the classic groups after the hybrid one.
///
/// # Errors
///
/// Fails when a file cannot be read or parsed, or when the key does not
/// match the certificate.
pub fn server_config(
    certificate: &Path,
    key: &Path,
    classic_key_exchange: bool,
) -> anyhow::Result<Arc<ServerConfig>> {
    let chain = CertificateDer::pem_file_iter(certificate)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .with_context(|| format!("cannot read the certificate {}", certificate.display()))?;
    let key = PrivateKeyDer::from_pem_file(key)
        .with_context(|| format!("cannot read the private key {}", key.display()))?;
    let builder = if classic_key_exchange {
        ServerConfig::builder_with_provider(crypto_provider()).with_safe_default_protocol_versions()
    } else {
        ServerConfig::builder_with_provider(post_quantum_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
    };
    let mut config = builder
        .context("the TLS provider supports no protocol version")?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("the private key does not match the certificate")?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A reqwest client builder whose TLS configuration uses
/// [`crypto_provider`] and the bundled web PKI roots.
///
/// # Errors
///
/// Fails when the provider supports none of the default protocol versions.
pub fn http_client() -> anyhow::Result<reqwest::ClientBuilder> {
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .context("the TLS provider supports no protocol version")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(reqwest::Client::builder().use_preconfigured_tls(config))
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::*;

    #[test]
    fn the_hybrid_post_quantum_group_comes_first() {
        let groups: Vec<NamedGroup> = crypto_provider()
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect();
        assert_eq!(groups.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(groups.contains(&NamedGroup::X25519));
    }

    #[test]
    fn the_process_default_prefers_the_hybrid_group() {
        install_default();
        let installed = CryptoProvider::get_default().map(|provider| provider.kx_groups[0].name());
        assert_eq!(installed, Some(NamedGroup::X25519MLKEM768));
    }
}
