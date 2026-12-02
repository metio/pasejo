// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The webhook an organization's admins configure for the organization's
//! audit chain.
//!
//! The server generates the signing secret and shows it to the admin once,
//! when the webhook is created and on every rotation. The server has to
//! keep the secret readable to sign deliveries, so a secret the admin
//! chose would protect nothing more and might be reused elsewhere or be
//! guessable; a generated one always carries 256 random bits. It is stored
//! sealed with a key derived from the master key and bound to the
//! organization, and no request returns it again.
//!
//! The URL is checked when it is configured and again before each round,
//! because the backend sending requests on behalf of an organization must
//! not be pointed at the networks it runs in: with [`Targets::Public`] only
//! `https` URLs naming a public host are accepted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use pasejo_protocol::Id;
use pasejo_protocol::Millis;
use pasejo_protocol::crypto::{Key, open, seal};
use pasejo_protocol::encoding::{b64, random};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use crate::audit::chain;
use crate::storage::{AuditStorage, StorageResult, StoredWebhook, WebhookStorage};
use crate::webhook::{self, Delivered, Endpoint, Transport};

/// The sink name under which organization webhooks' positions are stored.
pub const SINK: &str = "org-webhook";

/// How many events one request to an organization webhook carries at
/// most.
pub const BATCH: u64 = 100;

/// The longest webhook URL accepted, in bytes.
pub const MAX_URL_LEN: usize = 2048;

/// The prefix of generated secrets, which makes a leaked one recognizable.
const SECRET_PREFIX: &str = "pasejo-whsec-";

/// Which URLs an organization webhook may name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Targets {
    /// `https` URLs naming a public host only.
    #[default]
    Public,
    /// `http` and `https` URLs naming any host, for servers whose operator
    /// runs receivers on their own network.
    Any,
}

/// Why a webhook URL is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TargetError {
    #[error("the webhook URL is longer than {MAX_URL_LEN} bytes")]
    TooLong,
    #[error("the webhook URL is not an absolute URL")]
    Invalid,
    #[error("the webhook URL must use {0}")]
    Scheme(&'static str),
    #[error("the webhook URL must not carry a user name or password")]
    Credentials,
    #[error("the webhook URL must name a public host")]
    Private,
}

/// The URL `text` as stored, when `targets` allows it. The fragment is
/// dropped, since it never reaches the receiver.
///
/// # Errors
///
/// Fails when the URL is too long, does not parse, uses another scheme,
/// carries credentials or names a host `targets` does not allow.
pub fn check_url(text: &str, targets: Targets) -> Result<String, TargetError> {
    let text = text.trim();
    if text.len() > MAX_URL_LEN {
        return Err(TargetError::TooLong);
    }
    let mut url = Url::parse(text).map_err(|_| TargetError::Invalid)?;
    match (url.scheme(), targets) {
        ("https", _) | ("http", Targets::Any) => {}
        (_, Targets::Public) => return Err(TargetError::Scheme("https")),
        (_, Targets::Any) => return Err(TargetError::Scheme("http or https")),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TargetError::Credentials);
    }
    let public = match url.host() {
        None => return Err(TargetError::Invalid),
        Some(Host::Ipv4(ip)) => is_public(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => is_public(IpAddr::V6(ip)),
        Some(Host::Domain(domain)) => is_public_name(domain),
    };
    if !public && targets == Targets::Public {
        return Err(TargetError::Private);
    }
    url.set_fragment(None);
    Ok(url.to_string())
}

/// Whether a host name may name a public host: it has a dot and none of
/// the suffixes reserved for local networks.
fn is_public_name(domain: &str) -> bool {
    const LOCAL: [&str; 6] = [
        "localhost",
        "local",
        "internal",
        "localdomain",
        "home.arpa",
        "lan",
    ];
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    domain.contains('.')
        && !LOCAL
            .iter()
            .any(|suffix| domain == *suffix || domain.ends_with(&format!(".{suffix}")))
}

/// Whether `ip` is a public unicast address: not loopback, private,
/// link-local, shared, reserved, documentation, multicast or unspecified.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => is_public_v6(ip),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_multicast()
        || a == 0
        || a >= 240
        || (a == 100 && (64..128).contains(&b))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 192 && b == 0 && c == 0))
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = ip.segments();
    // NAT64 (64:ff9b::/96) reaches the IPv4 address in its last 32 bits.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., high, low] = segments;
        return is_public_v4(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)));
    }
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        || (segments[0] & 0xffc0) == 0xfec0
        || (segments[0] == 0x2001 && segments[1] == 0x0db8)
        || segments[..6] == [0, 0, 0, 0, 0, 0])
}

/// A new signing secret.
#[must_use]
pub fn new_secret() -> Zeroizing<String> {
    Zeroizing::new(format!("{SECRET_PREFIX}{}", b64(&random::<32>())))
}

fn aad(org: Id) -> Vec<u8> {
    format!("pasejo org webhook secret v1 {org}").into_bytes()
}

/// `secret` sealed with `key` for `org`.
///
/// # Errors
///
/// Fails only for secrets beyond the AES-GCM limit.
pub fn seal_secret(key: &Key, org: Id, secret: &str) -> anyhow::Result<Vec<u8>> {
    Ok(seal(key, secret.as_bytes(), &aad(org))?)
}

/// The secret `sealed` holds for `org`.
///
/// # Errors
///
/// Fails when the key or the organization do not match.
pub fn open_secret(key: &Key, org: Id, sealed: &[u8]) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    Ok(open(key, sealed, &aad(org))?)
}

/// Sets the webhook URL of `org`, which [`check_url`] accepted. A new
/// webhook gets a new secret, which is answered here and never again; a
/// changed URL keeps the secret and answers `None`.
///
/// # Errors
///
/// Fails when the storage does.
pub async fn set<S: WebhookStorage>(
    storage: &S,
    key: &Key,
    org: Id,
    url: String,
    now: Millis,
) -> StorageResult<Option<Zeroizing<String>>> {
    if let Some(mut webhook) = storage.org_webhook(org).await? {
        webhook.url = url;
        storage.put_org_webhook(org, &webhook).await?;
        return Ok(None);
    }
    let secret = new_secret();
    let webhook = StoredWebhook {
        url,
        sealed_secret: seal_secret(key, org, &secret)?,
        created: now,
        rotated: now,
    };
    storage.put_org_webhook(org, &webhook).await?;
    Ok(Some(secret))
}

/// Replaces the secret of `org`'s webhook and answers the new one, or
/// `None` when the organization has no webhook.
///
/// # Errors
///
/// Fails when the storage does.
pub async fn rotate<S: WebhookStorage>(
    storage: &S,
    key: &Key,
    org: Id,
    now: Millis,
) -> StorageResult<Option<Zeroizing<String>>> {
    let Some(mut webhook) = storage.org_webhook(org).await? else {
        return Ok(None);
    };
    let secret = new_secret();
    webhook.sealed_secret = seal_secret(key, org, &secret)?;
    webhook.rotated = now;
    storage.put_org_webhook(org, &webhook).await?;
    Ok(Some(secret))
}

/// Delivers at most `batch` events of `org`'s chain to its webhook; does
/// nothing when it has none.
///
/// # Errors
///
/// Fails when the storage does, the stored URL is no longer allowed, the
/// secret does not open, the request fails or the webhook refuses the
/// batch.
pub async fn deliver<S, T>(
    storage: &S,
    transport: &T,
    key: &Key,
    org: Id,
    batch: u64,
    targets: Targets,
    now: Millis,
) -> anyhow::Result<Delivered>
where
    S: AuditStorage + WebhookStorage,
    T: Transport,
{
    let Some(stored) = storage.org_webhook(org).await? else {
        return Ok(Delivered::default());
    };
    let url = check_url(&stored.url, targets)?;
    let secret = open_secret(key, org, &stored.sealed_secret)?;
    let endpoint = Endpoint {
        url: &url,
        secret: &secret,
        sink: SINK,
        batch,
    };
    webhook::deliver_chain(storage, transport, endpoint, &chain(Some(org)), now).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_targets_need_https_and_a_public_host() {
        assert_eq!(
            check_url(" https://hooks.example.com/a?b=c#frag ", Targets::Public).unwrap(),
            "https://hooks.example.com/a?b=c"
        );
        assert_eq!(
            check_url("https://93.184.215.14:8443/", Targets::Public).unwrap(),
            "https://93.184.215.14:8443/"
        );
        for (url, error) in [
            ("http://hooks.example.com/", TargetError::Scheme("https")),
            ("ftp://hooks.example.com/", TargetError::Scheme("https")),
            ("hooks.example.com", TargetError::Invalid),
            (
                "https://user:pw@hooks.example.com/",
                TargetError::Credentials,
            ),
            ("https://localhost/", TargetError::Private),
            ("https://api.localhost/", TargetError::Private),
            ("https://receiver/", TargetError::Private),
            ("https://siem.internal/", TargetError::Private),
            ("https://nas.local./", TargetError::Private),
            ("https://127.0.0.1/", TargetError::Private),
            ("https://2130706433/", TargetError::Private),
            ("https://10.1.2.3/", TargetError::Private),
            ("https://172.16.0.1/", TargetError::Private),
            ("https://192.168.1.1/", TargetError::Private),
            ("https://169.254.169.254/", TargetError::Private),
            ("https://100.64.0.1/", TargetError::Private),
            ("https://0.0.0.0/", TargetError::Private),
            ("https://[::1]/", TargetError::Private),
            ("https://[fd00::1]/", TargetError::Private),
            ("https://[fe80::1]/", TargetError::Private),
            ("https://[::ffff:10.0.0.1]/", TargetError::Private),
            ("https://[64:ff9b::a00:1]/", TargetError::Private),
        ] {
            assert_eq!(check_url(url, Targets::Public), Err(error), "{url}");
        }
        let long = format!("https://hooks.example.com/{}", "a".repeat(MAX_URL_LEN));
        assert_eq!(check_url(&long, Targets::Public), Err(TargetError::TooLong));
    }

    #[test]
    fn any_targets_allow_http_and_local_hosts() {
        for url in ["http://127.0.0.1:8080/hook", "https://siem.internal/"] {
            assert!(check_url(url, Targets::Any).is_ok(), "{url}");
        }
        assert_eq!(
            check_url("ftp://127.0.0.1/", Targets::Any),
            Err(TargetError::Scheme("http or https"))
        );
        assert_eq!(
            check_url("http://u@127.0.0.1/", Targets::Any),
            Err(TargetError::Credentials)
        );
    }

    #[test]
    fn public_addresses_are_global_unicast() {
        for ip in ["93.184.215.14", "2606:4700::1111", "64:ff9b::5db8:d70e"] {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "2001:db8::1",
            "fec0::1",
        ] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn secrets_are_sealed_for_one_organization() {
        let key = Key([3; 32]);
        let org = Id::random();
        let secret = new_secret();
        assert!(secret.starts_with(SECRET_PREFIX));
        assert_ne!(*secret, *new_secret());
        let sealed = seal_secret(&key, org, &secret).unwrap();
        assert_eq!(
            open_secret(&key, org, &sealed).unwrap().as_slice(),
            secret.as_bytes()
        );
        assert!(open_secret(&key, Id::random(), &sealed).is_err());
        assert!(open_secret(&Key([4; 32]), org, &sealed).is_err());
    }
}
