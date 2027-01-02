// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The keys of the SPIFFE trust domains, read from the files `[[spiffe]]`
//! names.
//!
//! An organization's log decides whether it trusts a domain, and the file
//! holds the keys the domain signs with. A file is read at every sign-in,
//! so replacing it counts at once, and a file that cannot be used refuses
//! its domain instead of falling back to keys read before.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use pasejo_protocol::encoding::sha256;
use pasejo_protocol::spiffe::TrustDomain;
use pasejo_protocol::spiffe::svid::{Bundle, BundleError};
use tokio::io::AsyncReadExt as _;

use crate::config::SpiffeDomain;

/// The longest bundle file read. SPIRE's bundles hold a few keys and take
/// a few kilobytes.
pub const MAX_BUNDLE_LEN: u64 = 256 * 1024;

/// Why a bundle file cannot be used.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    #[error("the bundle file cannot be read: {0}")]
    Io(#[from] std::io::Error),
    #[error("the bundle file is longer than {MAX_BUNDLE_LEN} bytes")]
    TooLong,
    #[error(transparent)]
    Bundle(#[from] BundleError),
}

/// Reads the bundle at `path` and the SHA-256 of the bytes it was parsed
/// from.
///
/// # Errors
///
/// Fails when the file cannot be read, is longer than [`MAX_BUNDLE_LEN`],
/// or holds no usable JWT-SVID key.
pub async fn read_bundle(path: &Path) -> Result<(Bundle, [u8; 32]), FileError> {
    let file = tokio::fs::File::open(path).await?;
    let mut bytes = Vec::new();
    file.take(MAX_BUNDLE_LEN + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > MAX_BUNDLE_LEN {
        return Err(FileError::TooLong);
    }
    Ok((Bundle::parse(&bytes)?, sha256(&bytes)))
}

/// The bundles one sign-in is checked against.
#[derive(Debug, Default)]
pub struct Bundles {
    pub bundles: BTreeMap<TrustDomain, Bundle>,
    /// The SHA-256 of the file each bundle was read from.
    pub digests: BTreeMap<TrustDomain, [u8; 32]>,
    /// The domains left out because of their file, with the reason.
    pub unusable: Vec<String>,
}

/// Reads the files of the `configured` domains an organization trusts. A
/// domain whose file cannot be used is left out, so it refuses its own
/// tokens only.
pub async fn read_bundles(configured: &[SpiffeDomain], trusted: &BTreeSet<TrustDomain>) -> Bundles {
    let mut read = Bundles::default();
    for SpiffeDomain {
        trust_domain,
        bundle_file,
    } in configured
    {
        if !trusted.contains(trust_domain) {
            continue;
        }
        match read_bundle(bundle_file).await {
            Ok((bundle, digest)) => {
                read.bundles.insert(trust_domain.clone(), bundle);
                read.digests.insert(trust_domain.clone(), digest);
            }
            Err(error) => {
                let reason = format!("{}: {error}", trust_domain.as_str());
                tracing::warn!("SPIFFE trust domain {reason}");
                read.unusable.push(reason);
            }
        }
    }
    read
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use p256::ecdsa::SigningKey;
    use pasejo_protocol::encoding::b64;
    use serde_json::json;

    use super::*;

    fn bundle(usage: &str) -> Vec<u8> {
        let key = SigningKey::random(&mut rand_core::OsRng);
        let point = key.verifying_key().to_encoded_point(false);
        json!({"keys": [{
            "kty": "EC", "crv": "P-256", "kid": "one", "use": usage,
            "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
        }]})
        .to_string()
        .into_bytes()
    }

    #[tokio::test]
    async fn a_bundle_is_read_with_the_digest_of_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bundle.json");
        let mut bytes = bundle("jwt-svid");
        // The longest file admitted, padded with the white space JSON
        // allows.
        bytes.resize(usize::try_from(MAX_BUNDLE_LEN).unwrap(), b' ');
        std::fs::write(&path, &bytes).unwrap();
        assert_eq!(read_bundle(&path).await.unwrap().1, sha256(&bytes));
        bytes.push(b' ');
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(read_bundle(&path).await, Err(FileError::TooLong)));
    }

    #[tokio::test]
    async fn an_unusable_file_leaves_out_its_own_domain_only() {
        let dir = tempfile::tempdir().unwrap();
        let domain = |name: &str, content: Option<&[u8]>| {
            let bundle_file = dir.path().join(name);
            if let Some(content) = content {
                std::fs::write(&bundle_file, content).unwrap();
            }
            SpiffeDomain {
                trust_domain: TrustDomain::parse(name).unwrap(),
                bundle_file,
            }
        };
        let configured = [
            domain("good.example", Some(&bundle("jwt-svid"))),
            domain("x509.example", Some(&bundle("x509-svid"))),
            domain("broken.example", Some(b"{\"keys\": [")),
            domain("missing.example", None),
            domain("untrusted.example", Some(&bundle("jwt-svid"))),
        ];
        let trusted = configured[..4]
            .iter()
            .map(|domain| domain.trust_domain.clone())
            .collect();
        let read = read_bundles(&configured, &trusted).await;
        let good = TrustDomain::parse("good.example").unwrap();
        assert_eq!(read.bundles.keys().collect::<Vec<_>>(), [&good]);
        assert_eq!(read.digests.keys().collect::<Vec<_>>(), [&good]);
        assert_eq!(read.unusable.len(), 3, "{:?}", read.unusable);
    }
}
