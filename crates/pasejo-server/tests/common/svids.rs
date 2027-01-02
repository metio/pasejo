// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JWT-SVIDs of a scratch trust domain.

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer as _;
use pasejo_protocol::encoding::b64;
use serde_json::{Value, json};

pub const DOMAIN: &str = "example.org";

/// A scratch SPIFFE issuer with one P-256 key.
pub struct Issuer {
    key: SigningKey,
    kid: &'static str,
}

impl Issuer {
    pub fn new(kid: &'static str) -> Self {
        let key = SigningKey::random(&mut rand_core::OsRng);
        Self { key, kid }
    }

    pub fn jwk(&self, usage: &str) -> Value {
        let point = self.key.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "kid": self.kid, "use": usage,
            "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
        })
    }

    /// A JWT-SVID for `subject`; `exp` counts seconds.
    pub fn token(&self, subject: &str, audience: &str, exp: u64) -> String {
        let header = json!({"alg": "ES256", "kid": self.kid, "typ": "JWT"}).to_string();
        let claims = json!({"sub": subject, "aud": [audience], "exp": exp}).to_string();
        let signed = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
        let signature: p256::ecdsa::Signature = self.key.sign(signed.as_bytes());
        format!("{signed}.{}", b64(&signature.to_bytes()))
    }
}
