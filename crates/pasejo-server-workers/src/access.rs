// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Cloudflare Access in front of the operator's routes.
//!
//! An Access application on `/_operator/` signs every request it lets
//! through with a JWT in the `Cf-Access-Jwt-Assertion` header. We check it
//! besides the operator's bearer token ([`crate::operator::authorized`]):
//! RS256 under a key of the team's published key set, issued by the team
//! domain, for the application's audience tag, and within its lifetime.
//! RS256 is classical; Access offers nothing else, and the bearer token
//! beside it is compared by SHA-256.
//!
//! The key set is fetched from
//! `https://<team domain>/cdn-cgi/access/certs` and cached for
//! [`KEYS_TTL`]; a token naming an unknown key refetches it, at most once
//! per [`REFETCH_INTERVAL`], since Access rotates its keys.

use std::collections::BTreeMap;

use pasejo_protocol::Millis;
use pasejo_protocol::encoding::unb64;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::{BoxedUint, PublicKey};
use serde::Deserialize;

/// The header Access puts its JWT in.
pub const JWT_HEADER: &str = "Cf-Access-Jwt-Assertion";

/// The variable naming the Access team domain, such as
/// `metio.cloudflareaccess.com`; a bare team name gets
/// `.cloudflareaccess.com` appended.
pub const TEAM_DOMAIN: &str = "ACCESS_TEAM_DOMAIN";

/// The variable naming the Access application's audience tag.
pub const AUDIENCE: &str = "ACCESS_AUDIENCE";

/// How long a fetched key set is used before it is fetched again.
pub const KEYS_TTL: Millis = 60 * 60 * 1_000;

/// How often an unknown key may cause a fetch.
pub const REFETCH_INTERVAL: Millis = 60 * 1_000;

/// How far the token's times may disagree with ours.
pub const LEEWAY: Millis = 60 * 1_000;

/// The Access application the operator's routes sit behind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessConfig {
    team_domain: String,
    audience: String,
}

impl AccessConfig {
    /// The configuration from the Worker's variables; `None` when either
    /// is missing or empty, or the team domain is not a host name.
    #[must_use]
    pub fn from_vars(team_domain: Option<&str>, audience: Option<&str>) -> Option<Self> {
        let team = team_domain?.trim().trim_end_matches('/');
        let team = team.strip_prefix("https://").unwrap_or(team);
        let audience = audience?.trim();
        if team.is_empty()
            || audience.is_empty()
            || !team
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
        {
            return None;
        }
        let team_domain = if team.contains('.') {
            team.to_owned()
        } else {
            format!("{team}.cloudflareaccess.com")
        };
        Some(Self {
            team_domain,
            audience: audience.to_owned(),
        })
    }

    /// Where the team publishes its signing keys.
    #[must_use]
    pub fn certs_url(&self) -> String {
        format!("https://{}/cdn-cgi/access/certs", self.team_domain)
    }

    /// The issuer Access writes into its tokens.
    #[must_use]
    pub fn issuer(&self) -> String {
        format!("https://{}", self.team_domain)
    }
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    alg: Option<String>,
    n: Option<String>,
    e: Option<String>,
}

/// A fetched key set: the RSA keys by key id, and when they were fetched.
#[derive(Debug, Clone)]
pub struct Keys {
    keys: BTreeMap<String, PublicKey>,
    fetched: Millis,
}

impl Keys {
    /// The RSA signing keys of a JWKS document fetched at `now`; keys of
    /// other types or algorithms are skipped.
    ///
    /// # Errors
    ///
    /// Fails when the document is not a key set or holds no usable key.
    pub fn parse(document: &[u8], now: Millis) -> anyhow::Result<Self> {
        let set: JwkSet = serde_json::from_slice(document)?;
        let mut keys = BTreeMap::new();
        for jwk in set.keys {
            if jwk.kty != "RSA" || jwk.alg.as_deref().is_some_and(|alg| alg != "RS256") {
                continue;
            }
            let (Some(kid), Some(n), Some(e)) = (jwk.kid, jwk.n, jwk.e) else {
                continue;
            };
            let (Ok(n), Ok(e)) = (unb64(&n), unb64(&e)) else {
                continue;
            };
            if let Ok(key) = PublicKey::new(
                BoxedUint::from_be_slice_vartime(&n),
                BoxedUint::from_be_slice_vartime(&e),
            ) {
                keys.insert(kid, key);
            }
        }
        anyhow::ensure!(!keys.is_empty(), "the key set holds no RS256 key");
        Ok(Self { keys, fetched: now })
    }

    /// Whether the set may still be used at `now`.
    #[must_use]
    pub const fn fresh(&self, now: Millis) -> bool {
        now.saturating_sub(self.fetched) < KEYS_TTL
    }

    /// Whether a token naming an unknown key may refetch the set at `now`.
    #[must_use]
    pub const fn may_refetch(&self, now: Millis) -> bool {
        now.saturating_sub(self.fetched) >= REFETCH_INTERVAL
    }
}

/// What checking an Access token found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The token is valid; the email Access authenticated, if it named one.
    Valid { email: Option<String> },
    /// The token names a key the set does not hold.
    UnknownKey,
    /// The token is not valid, for the reason named.
    Invalid(&'static str),
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    aud: Audience,
    iss: String,
    exp: u64,
    nbf: Option<u64>,
    email: Option<String>,
}

/// Checks the Access token `jwt` against `config` and `keys` at `now`.
#[must_use]
pub fn verify(jwt: &str, config: &AccessConfig, keys: &Keys, now: Millis) -> Verdict {
    let mut parts = jwt.trim().split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Verdict::Invalid("not a JWT");
    };
    let Some(parsed) = unb64(header)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Header>(&bytes).ok())
    else {
        return Verdict::Invalid("malformed header");
    };
    if parsed.alg != "RS256" {
        return Verdict::Invalid("not RS256");
    }
    let Some(key) = parsed.kid.as_deref().and_then(|kid| keys.keys.get(kid)) else {
        return Verdict::UnknownKey;
    };
    let Some(signature) = unb64(signature)
        .ok()
        .and_then(|bytes| Signature::try_from(bytes.as_slice()).ok())
    else {
        return Verdict::Invalid("malformed signature");
    };
    let signed = format!("{header}.{payload}");
    if VerifyingKey::<Sha256>::new(key.clone())
        .verify(signed.as_bytes(), &signature)
        .is_err()
    {
        return Verdict::Invalid("bad signature");
    }
    let Some(claims) = unb64(payload)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Claims>(&bytes).ok())
    else {
        return Verdict::Invalid("malformed claims");
    };
    let audience_matches = match &claims.aud {
        Audience::One(aud) => *aud == config.audience,
        Audience::Many(auds) => auds.contains(&config.audience),
    };
    if !audience_matches {
        return Verdict::Invalid("wrong audience");
    }
    if claims.iss != config.issuer() {
        return Verdict::Invalid("wrong issuer");
    }
    let seconds = |value: u64| value.saturating_mul(1_000);
    if seconds(claims.exp).saturating_add(LEEWAY) <= now {
        return Verdict::Invalid("expired");
    }
    if claims
        .nbf
        .is_some_and(|nbf| seconds(nbf) > now.saturating_add(LEEWAY))
    {
        return Verdict::Invalid("not yet valid");
    }
    Verdict::Valid {
        email: claims.email,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;

    use pasejo_protocol::encoding::b64;
    use rand::rngs::SysRng;
    use rsa::PrivateKey;
    use rsa::pkcs1v15::SigningKey;
    use rsa::signature::{SignatureEncoding, Signer};
    use rsa::traits::PublicKeyParts;
    use serde_json::json;

    use super::*;

    const NOW: Millis = 1_800_000_000_000;

    fn private_key() -> &'static PrivateKey {
        static KEY: OnceLock<PrivateKey> = OnceLock::new();
        KEY.get_or_init(|| PrivateKey::new(&mut SysRng, 1024).unwrap())
    }

    fn config() -> AccessConfig {
        AccessConfig::from_vars(Some("metio"), Some("aud-tag")).unwrap()
    }

    fn jwks(kid: &str) -> Vec<u8> {
        let public = private_key().to_public_key();
        serde_json::to_vec(&json!({
            "keys": [
                {"kid": "ec", "kty": "EC", "alg": "ES256", "crv": "P-256", "x": "AA", "y": "AA"},
                {"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig",
                 "n": b64(&public.n_bytes()), "e": b64(&public.e_bytes())}
            ],
            "public_cert": {"kid": kid, "cert": "unused"}
        }))
        .unwrap()
    }

    fn token(header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let signing = format!(
            "{}.{}",
            b64(&serde_json::to_vec(header).unwrap()),
            b64(&serde_json::to_vec(claims).unwrap())
        );
        let signature = SigningKey::<Sha256>::new(private_key().clone()).sign(signing.as_bytes());
        format!("{signing}.{}", b64(&signature.to_bytes()))
    }

    fn claims() -> serde_json::Value {
        json!({
            "aud": ["aud-tag"],
            "iss": "https://metio.cloudflareaccess.com",
            "exp": NOW / 1_000 + 300,
            "nbf": NOW / 1_000 - 10,
            "iat": NOW / 1_000 - 10,
            "email": "operator@example.com",
            "sub": "abc"
        })
    }

    fn header(kid: &str) -> serde_json::Value {
        json!({"alg": "RS256", "kid": kid, "typ": "JWT"})
    }

    #[test]
    fn configuration_names_the_team_domain() {
        let config = config();
        assert_eq!(
            config.certs_url(),
            "https://metio.cloudflareaccess.com/cdn-cgi/access/certs"
        );
        assert_eq!(
            AccessConfig::from_vars(Some("https://metio.cloudflareaccess.com/"), Some("aud-tag")),
            Some(config.clone())
        );
        assert_eq!(AccessConfig::from_vars(Some("metio"), None), None);
        assert_eq!(AccessConfig::from_vars(Some(""), Some("a")), None);
        assert_eq!(
            AccessConfig::from_vars(Some("evil.com/x?"), Some("a")),
            None
        );
    }

    #[test]
    fn a_token_signed_by_the_team_for_the_audience_is_valid() {
        let keys = Keys::parse(&jwks("k1"), NOW).unwrap();
        assert_eq!(
            verify(&token(&header("k1"), &claims()), &config(), &keys, NOW),
            Verdict::Valid {
                email: Some("operator@example.com".to_owned())
            }
        );
        let mut single = claims();
        single["aud"] = json!("aud-tag");
        assert!(matches!(
            verify(&token(&header("k1"), &single), &config(), &keys, NOW),
            Verdict::Valid { .. }
        ));
    }

    #[test]
    fn tokens_that_do_not_fit_are_refused() {
        let keys = Keys::parse(&jwks("k1"), NOW).unwrap();
        let check = |claims: serde_json::Value| {
            verify(&token(&header("k1"), &claims), &config(), &keys, NOW)
        };
        let mut wrong = claims();
        wrong["aud"] = json!(["other"]);
        assert_eq!(check(wrong), Verdict::Invalid("wrong audience"));
        let mut wrong = claims();
        wrong["iss"] = json!("https://other.cloudflareaccess.com");
        assert_eq!(check(wrong), Verdict::Invalid("wrong issuer"));
        let mut wrong = claims();
        wrong["exp"] = json!(NOW / 1_000 - 120);
        assert_eq!(check(wrong), Verdict::Invalid("expired"));
        let mut wrong = claims();
        wrong["nbf"] = json!(NOW / 1_000 + 120);
        assert_eq!(check(wrong), Verdict::Invalid("not yet valid"));

        assert_eq!(
            verify(&token(&header("k2"), &claims()), &config(), &keys, NOW),
            Verdict::UnknownKey
        );
        let none = json!({"alg": "none", "kid": "k1"});
        assert_eq!(
            verify(&token(&none, &claims()), &config(), &keys, NOW),
            Verdict::Invalid("not RS256")
        );
        // A payload changed after signing.
        let valid = token(&header("k1"), &claims());
        let mut parts: Vec<&str> = valid.split('.').collect();
        let mut forged = claims();
        forged["email"] = json!("attacker@example.com");
        let forged = b64(&serde_json::to_vec(&forged).unwrap());
        parts[1] = &forged;
        assert_eq!(
            verify(&parts.join("."), &config(), &keys, NOW),
            Verdict::Invalid("bad signature")
        );
        assert_eq!(
            verify("a.b", &config(), &keys, NOW),
            Verdict::Invalid("not a JWT")
        );
    }

    #[test]
    fn key_sets_expire_and_refetch_at_most_once_a_minute() {
        let keys = Keys::parse(&jwks("k1"), NOW).unwrap();
        assert!(keys.fresh(NOW + KEYS_TTL - 1));
        assert!(!keys.fresh(NOW + KEYS_TTL));
        assert!(!keys.may_refetch(NOW + REFETCH_INTERVAL - 1));
        assert!(keys.may_refetch(NOW + REFETCH_INTERVAL));
        assert!(Keys::parse(br#"{"keys":[]}"#, NOW).is_err());
        assert!(Keys::parse(b"not json", NOW).is_err());
    }
}
