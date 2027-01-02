// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The audience of a JWT-SVID that signs a device in.
//!
//! ```text
//! <origin>#pasejo-key-<SHA-256 of the signing key, 64 lowercase hex digits>
//! ```
//!
//! It names the server and commits to the device's signing key, so a stolen
//! token is of no use at another server or with another key. The workload
//! asks for this audience and the server recomputes it, which is why both
//! sides build it here.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::Error;
use crate::attestation::hex;
use crate::encoding::{b64, sha256};
use crate::envelope::PublicKey;

/// Longest DNS name, without a trailing dot.
const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

const MALFORMED: Error = Error::Encoding("server origin");

/// The origin of a server, `scheme://host[:port]`, in the one form browsers
/// and the `url` crate serialize it in.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin(String);

impl Origin {
    /// The origin of an `http` or `https` URL.
    ///
    /// Scheme and host are lowercased, an IPv6 address is written in its
    /// shortest form, a default port is dropped, and path, query and
    /// fragment are cut off. A trailing dot of the host stays, since it
    /// makes another origin.
    ///
    /// # Errors
    ///
    /// Fails for other schemes and for every authority that URL parsers
    /// repair or read differently: user information, percent-encoding,
    /// backslashes, hosts outside ASCII (their Punycode form is accepted),
    /// IPv4 shorthand, IPv4-mapped IPv6 addresses, and ports that are empty
    /// or start with a zero.
    pub fn of_url(url: &str) -> Result<Self, Error> {
        let (scheme, rest) = url.split_once("://").ok_or(MALFORMED)?;
        let scheme = scheme.to_ascii_lowercase();
        let default_port = match scheme.as_str() {
            "http" => 80,
            "https" => 443,
            _ => return Err(MALFORMED),
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (host, port) = split_port(authority)?;
        let host = canonical_host(host)?;
        Ok(Self(match port {
            Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
            _ => format!("{scheme}://{host}"),
        }))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

fn split_port(authority: &str) -> Result<(&str, Option<u16>), Error> {
    // The colons inside the brackets of an IPv6 address separate no port.
    let host_end = authority.find(']').map_or(0, |bracket| bracket + 1);
    let Some(colon) = authority[host_end..].find(':') else {
        return Ok((authority, None));
    };
    let (host, port) = authority.split_at(host_end + colon);
    let port = &port[1..];
    // `u16::from_str` takes a sign and leading zeros.
    if !port.bytes().all(|byte| byte.is_ascii_digit()) || (port.len() > 1 && port.starts_with('0'))
    {
        return Err(MALFORMED);
    }
    let port = port.parse().map_err(|_| MALFORMED)?;
    Ok((host, Some(port)))
}

fn canonical_host(host: &str) -> Result<String, Error> {
    if let Some(bracketed) = host.strip_prefix('[') {
        let address: Ipv6Addr = bracketed
            .strip_suffix(']')
            .and_then(|address| address.parse().ok())
            .ok_or(MALFORMED)?;
        // The standard library writes a mapped address in dotted form and
        // URL parsers in hexadecimal.
        if address.to_ipv4_mapped().is_some() {
            return Err(MALFORMED);
        }
        return Ok(format!("[{address}]"));
    }
    let host = host.to_ascii_lowercase();
    let name = host.strip_suffix('.').unwrap_or(&host);
    if name.len() > MAX_NAME_LEN || !name.split('.').all(is_label) {
        return Err(MALFORMED);
    }
    // URL parsers read a host whose last label is a number as an IPv4
    // address, shorthand and all; only the plain form is accepted.
    if name.rsplit('.').next().is_some_and(is_number) && host.parse::<Ipv4Addr>().is_err() {
        return Err(MALFORMED);
    }
    Ok(host)
}

fn is_label(label: &str) -> bool {
    (1..=MAX_LABEL_LEN).contains(&label.len())
        && label
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_'))
}

fn is_number(label: &str) -> bool {
    label.strip_prefix("0x").map_or_else(
        || label.bytes().all(|byte| byte.is_ascii_digit()),
        |digits| digits.bytes().all(|byte| byte.is_ascii_hexdigit()),
    )
}

/// The commitment to a signing key: the SHA-256 of its algorithm name, one
/// space and its bytes in unpadded base64url, as 64 lowercase hexadecimal
/// digits.
#[must_use]
pub fn key_commitment(key: &PublicKey) -> String {
    let text = format!("{} {}", key.algorithm(), b64(key.bytes()));
    hex(&sha256(text.as_bytes()))
}

/// The audience of a token that signs the device holding `key` in at the
/// server at `origin`.
#[must_use]
pub fn audience(origin: &Origin, key: &PublicKey) -> String {
    format!("{origin}#pasejo-key-{}", key_commitment(key))
}
