// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The TLS configuration every pasejo client connection uses.
//!
//! Every agent passes its crypto provider explicitly, so no connection
//! depends on rustls' process-level default or on which rustls features
//! other crates in the build enable.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

/// aws-lc-rs with the hybrid post-quantum key exchange `X25519MLKEM768`
/// offered first, then the classic groups for servers that lack it.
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

/// A ureq TLS configuration over [`crypto_provider`] that trusts exactly the
/// DER-encoded certificate authorities `roots`, or the bundled ones when
/// `roots` is empty.
#[must_use]
pub fn config(roots: &[Vec<u8>]) -> TlsConfig {
    let builder = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crypto_provider());
    if roots.is_empty() {
        builder.build()
    } else {
        let roots = roots
            .iter()
            .map(|der| Certificate::from_der(der).to_owned())
            .collect();
        builder
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .build()
    }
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
}
