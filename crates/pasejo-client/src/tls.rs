// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The TLS configuration every pasejo client connection uses.
//!
//! Every agent passes its crypto provider explicitly, so no connection
//! depends on rustls' process-level default or on which rustls features
//! other crates in the build enable.

use std::fmt;
use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, ProtocolVersion};
use ureq::tls::{Certificate, RootCerts, TlsConfig, TlsProvider};

/// Called with the group of every handshake that settled on a classic key
/// exchange, which an attacker recording the session can break once a
/// quantum computer exists.
pub type ClassicObserver = Arc<dyn Fn(NamedGroup) + Send + Sync>;

/// Which key exchanges a client accepts from a server.
#[derive(Clone, Default)]
pub enum KeyExchange {
    /// The hybrid post-quantum group first, then the classic groups.
    #[default]
    Classic,
    /// As [`KeyExchange::Classic`], calling the observer for every
    /// handshake that settled on a classic group.
    Observed(ClassicObserver),
    /// TLS 1.3 with `X25519MLKEM768` only, so a server without it fails the
    /// handshake.
    PostQuantum,
}

impl fmt::Debug for KeyExchange {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Classic => "Classic",
            Self::Observed(_) => "Observed",
            Self::PostQuantum => "PostQuantum",
        })
    }
}

/// aws-lc-rs with the hybrid post-quantum key exchange `X25519MLKEM768`
/// offered first, then the classic groups for servers that lack it.
#[must_use]
pub fn crypto_provider() -> Arc<CryptoProvider> {
    provider_for(&KeyExchange::Classic)
}

/// aws-lc-rs offering the groups `key_exchange` accepts.
#[must_use]
pub fn provider_for(key_exchange: &KeyExchange) -> Arc<CryptoProvider> {
    let classic: [&'static dyn SupportedKxGroup; 4] = [
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let kx_groups = match key_exchange {
        KeyExchange::Classic => classic.to_vec(),
        KeyExchange::Observed(observer) => classic
            .into_iter()
            .map(|inner| -> &'static dyn SupportedKxGroup {
                // A provider lives as long as the agents built from it and
                // rustls takes groups as `'static`; one leak per client is
                // bounded by the number of clients a process builds.
                Box::leak(Box::new(Observed {
                    inner,
                    observer: Arc::clone(observer),
                }))
            })
            .collect(),
        KeyExchange::PostQuantum => vec![kx_group::X25519MLKEM768],
    };
    Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    })
}

/// A ureq TLS configuration over [`crypto_provider`] that trusts exactly the
/// DER-encoded certificate authorities `roots`, or the bundled ones when
/// `roots` is empty.
#[must_use]
pub fn config(roots: &[Vec<u8>]) -> TlsConfig {
    config_with(roots, &KeyExchange::Classic)
}

/// A ureq TLS configuration over [`provider_for`] `key_exchange` that
/// trusts `roots` as [`config`] does.
#[must_use]
pub fn config_with(roots: &[Vec<u8>], key_exchange: &KeyExchange) -> TlsConfig {
    let builder = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(provider_for(key_exchange));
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

/// Whether `group` resists a quantum computer.
#[must_use]
pub fn post_quantum(group: NamedGroup) -> bool {
    group == NamedGroup::X25519MLKEM768
}

struct Observed {
    inner: &'static dyn SupportedKxGroup,
    observer: ClassicObserver,
}

impl fmt::Debug for Observed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Observed")
            .field(&self.inner.name())
            .finish()
    }
}

impl SupportedKxGroup for Observed {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(ObservedExchange {
            inner: self.inner.start()?,
            observer: Arc::clone(&self.observer),
        }))
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn name(&self) -> NamedGroup {
        self.inner.name()
    }

    fn fips(&self) -> bool {
        self.inner.fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        self.inner.usable_for_version(version)
    }
}

/// rustls completes only the exchange the handshake settled on: `complete`
/// for the group the server chose, `complete_hybrid_component` when it chose
/// the classic half of the hybrid key share.
struct ObservedExchange {
    inner: Box<dyn ActiveKeyExchange>,
    observer: ClassicObserver,
}

impl ActiveKeyExchange for ObservedExchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let group = self.inner.group();
        if !post_quantum(group) {
            (self.observer)(group);
        }
        self.inner.complete(peer_pub_key)
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        self.inner.hybrid_component()
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        if let Some((group, _)) = self.inner.hybrid_component() {
            (self.observer)(group);
        }
        self.inner.complete_hybrid_component(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        self.inner.pub_key()
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        self.inner.ffdhe_group()
    }

    fn group(&self) -> NamedGroup {
        self.inner.group()
    }
}

#[cfg(test)]
mod tests {
    use rustls::NamedGroup;

    use super::*;

    fn groups(key_exchange: &KeyExchange) -> Vec<NamedGroup> {
        provider_for(key_exchange)
            .kx_groups
            .iter()
            .map(|group| group.name())
            .collect()
    }

    #[test]
    fn the_hybrid_post_quantum_group_comes_first() {
        let offered = groups(&KeyExchange::Classic);
        assert_eq!(offered.first(), Some(&NamedGroup::X25519MLKEM768));
        assert!(offered.contains(&NamedGroup::X25519));
        assert_eq!(groups(&KeyExchange::Observed(Arc::new(|_| {}))), offered);
    }

    #[test]
    fn the_post_quantum_mode_offers_the_hybrid_group_alone() {
        assert_eq!(
            groups(&KeyExchange::PostQuantum),
            vec![NamedGroup::X25519MLKEM768]
        );
    }
}
