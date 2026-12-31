// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! SPIFFE identities of workloads: the identifiers, the audience a workload
//! asks its JWT-SVID for, and the verification of such a token.
//!
//! [`TrustDomain`] and [`SpiffeId`] hold canonical identifiers only, so one
//! identity has one spelling and comparing strings compares identities.
//! [`audience`] binds a token to one server and one signing key, and
//! [`svid`] verifies tokens against the bundles of trust domains.

pub mod audience;
mod json;
pub mod svid;

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::Error;

/// Longest trust domain name (SPIFFE-ID.md, 2.3).
pub const MAX_TRUST_DOMAIN_LEN: usize = 255;
/// Longest SPIFFE ID (SPIFFE-ID.md, 2.3).
pub const MAX_ID_LEN: usize = 2048;

const SCHEME: &str = "spiffe://";

/// The name of a SPIFFE trust domain: 1 to 255 lowercase letters, digits,
/// dots, dashes and underscores (SPIFFE-ID.md, 2.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TrustDomain(String);

impl TrustDomain {
    /// Parses the bare name, without scheme and path.
    ///
    /// # Errors
    ///
    /// Fails for a name that is not canonical; nothing is repaired.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let allowed = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_');
        if text.is_empty() || text.len() > MAX_TRUST_DOMAIN_LEN || !text.bytes().all(allowed) {
            return Err(Error::Encoding("SPIFFE trust domain"));
        }
        Ok(Self(text.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The SPIFFE ID of a workload: `spiffe://`, a trust domain and a path of at
/// least one segment (SPIFFE-ID.md, 2.1 to 2.3).
///
/// The ID of a trust domain itself, which has no path, is no workload's and
/// does not parse. Which paths may sign in is not decided here.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpiffeId {
    text: String,
    /// Where the path starts in `text`.
    path: usize,
}

impl SpiffeId {
    /// Parses an ID.
    ///
    /// # Errors
    ///
    /// Fails for an ID that is not canonical; nothing is repaired.
    pub fn parse(text: &str) -> Result<Self, Error> {
        const MALFORMED: Error = Error::Encoding("SPIFFE ID");
        if text.len() > MAX_ID_LEN {
            return Err(MALFORMED);
        }
        let (domain, segments) = text
            .strip_prefix(SCHEME)
            .and_then(|rest| rest.split_once('/'))
            .ok_or(MALFORMED)?;
        TrustDomain::parse(domain).map_err(|_| MALFORMED)?;
        if !segments.split('/').all(is_segment) {
            return Err(MALFORMED);
        }
        Ok(Self {
            text: text.to_owned(),
            path: SCHEME.len() + domain.len(),
        })
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    #[must_use]
    pub fn trust_domain(&self) -> TrustDomain {
        TrustDomain(self.text[SCHEME.len()..self.path].to_owned())
    }

    /// The path with its leading slash.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.text[self.path..]
    }
}

fn is_segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

/// Writes a type as the text it parses from.
macro_rules! as_text {
    ($type:ty) => {
        impl fmt::Display for $type {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl FromStr for $type {
            type Err = Error;

            fn from_str(text: &str) -> Result<Self, Error> {
                Self::parse(text)
            }
        }

        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::parse(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

as_text!(TrustDomain);
as_text!(SpiffeId);
