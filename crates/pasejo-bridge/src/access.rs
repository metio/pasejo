// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which caller may read which store.
//!
//! Every bearer token maps to one tenant and the stores that tenant may
//! read. [`Credentials::authorize`] is the only way to obtain an
//! [`Authorized`], and [`crate::bridge::Bridge::read`] reads only for one,
//! so no route reaches a store without passing the allow list.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

/// What one bearer token grants.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    tenant: String,
    /// Store identifiers or labels, compared exactly with the store a
    /// request names.
    stores: BTreeSet<String>,
}

impl Access {
    /// A grant of `stores` to `tenant`. [`crate::config::Settings::parse`]
    /// checks both before building one.
    #[must_use]
    pub const fn new(tenant: String, stores: BTreeSet<String>) -> Self {
        Self { tenant, stores }
    }

    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    #[must_use]
    pub const fn stores(&self) -> &BTreeSet<String> {
        &self.stores
    }
}

/// The configured bearer tokens, by the SHA-256 of the token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Credentials(Vec<([u8; 32], Access)>);

/// Why a request may not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// No bearer token, or one no credential holds.
    Unauthenticated,
    /// The credential's allow list does not name the store. A store that
    /// does not exist is refused the same way, so a caller cannot tell the
    /// two apart.
    StoreNotAllowed { tenant: String, store: String },
}

/// A tenant's permission to read one store, checked against its allow list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authorized {
    tenant: String,
    store: String,
}

impl Authorized {
    #[must_use]
    pub fn tenant(&self) -> &str {
        &self.tenant
    }

    /// The store as the request named it: an identifier or a label.
    #[must_use]
    pub fn store(&self) -> &str {
        &self.store
    }
}

impl Credentials {
    #[must_use]
    pub const fn new(credentials: Vec<([u8; 32], Access)>) -> Self {
        Self(credentials)
    }

    /// The grant of the credential whose token is `token`, compared with
    /// every configured hash in constant time.
    fn access(&self, token: &str) -> Option<&Access> {
        let hash: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut found = None;
        for (candidate, access) in &self.0 {
            let difference = candidate
                .iter()
                .zip(hash)
                .fold(0, |difference, (left, right)| difference | (left ^ right));
            if difference == 0 {
                found = Some(access);
            }
        }
        found
    }

    /// Admits a request presenting `token` to read `store`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Unauthenticated`] without a known token,
    /// [`Refusal::StoreNotAllowed`] when the credential does not list
    /// `store`.
    pub fn authorize(&self, token: Option<&str>, store: &str) -> Result<Authorized, Refusal> {
        let access = token
            .and_then(|token| self.access(token))
            .ok_or(Refusal::Unauthenticated)?;
        if !access.stores.contains(store) {
            return Err(Refusal::StoreNotAllowed {
                tenant: access.tenant.clone(),
                store: store.to_owned(),
            });
        }
        Ok(Authorized {
            tenant: access.tenant.clone(),
            store: store.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn access(tenant: &str, stores: &[&str]) -> Access {
        Access::new(
            tenant.to_owned(),
            stores.iter().map(|store| (*store).to_owned()).collect(),
        )
    }

    fn credentials() -> Credentials {
        Credentials::new(vec![
            (
                Sha256::digest(b"token-a").into(),
                access("team-a", &["store-a"]),
            ),
            (
                Sha256::digest(b"token-b").into(),
                access("team-b", &["store-b", "shared"]),
            ),
        ])
    }

    #[test]
    fn a_tenant_reads_the_stores_it_lists() {
        let credentials = credentials();
        let authorized = credentials.authorize(Some("token-a"), "store-a").unwrap();
        assert_eq!(authorized.tenant(), "team-a");
        assert_eq!(authorized.store(), "store-a");
        let authorized = credentials.authorize(Some("token-b"), "shared").unwrap();
        assert_eq!(authorized.tenant(), "team-b");
    }

    #[test]
    fn a_tenant_cannot_read_another_tenants_store() {
        assert_eq!(
            credentials().authorize(Some("token-a"), "store-b"),
            Err(Refusal::StoreNotAllowed {
                tenant: "team-a".into(),
                store: "store-b".into(),
            })
        );
    }

    #[test]
    fn an_unknown_store_is_refused_like_another_tenants() {
        let credentials = credentials();
        let unknown = credentials.authorize(Some("token-a"), "nowhere");
        assert_eq!(
            unknown,
            Err(Refusal::StoreNotAllowed {
                tenant: "team-a".into(),
                store: "nowhere".into(),
            })
        );
    }

    #[test]
    fn stores_compare_exactly() {
        let credentials = credentials();
        for store in ["Store-a", "store-a ", "store", "store-a/x", ""] {
            assert!(
                matches!(
                    credentials.authorize(Some("token-a"), store),
                    Err(Refusal::StoreNotAllowed { .. })
                ),
                "{store:?}"
            );
        }
    }

    #[test]
    fn unknown_or_missing_tokens_are_unauthenticated() {
        let credentials = credentials();
        assert_eq!(
            credentials.authorize(None, "store-a"),
            Err(Refusal::Unauthenticated)
        );
        assert_eq!(
            credentials.authorize(Some("token-c"), "store-a"),
            Err(Refusal::Unauthenticated)
        );
        assert_eq!(
            Credentials::default().authorize(Some("token-a"), "store-a"),
            Err(Refusal::Unauthenticated)
        );
    }
}
