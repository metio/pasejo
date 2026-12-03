// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! JSON Web Token verification against a JSON Web Key Set, shared by OIDC
//! sign-in and workload sign-in.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use pasejo_protocol::Millis;
use serde_json::Value;
use tokio::sync::RwLock;
use url::Url;

/// Algorithms accepted for signed tokens. Symmetric algorithms are never
/// accepted, so a public key can never double as an HMAC secret.
const ASYMMETRIC: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];

/// A key set fetched from a URL or read from a file, refetched at most once
/// a minute when a token names an unknown key.
pub struct JwksCache {
    url: Option<Url>,
    file: Option<PathBuf>,
    http: reqwest::Client,
    cached: RwLock<Option<(JwkSet, std::time::Instant)>>,
}

impl JwksCache {
    #[must_use]
    pub fn new(url: Option<Url>, file: Option<PathBuf>, http: reqwest::Client) -> Self {
        Self {
            url,
            file,
            http,
            cached: RwLock::new(None),
        }
    }

    pub async fn set_url(&mut self, url: Url) {
        self.url = Some(url);
        *self.cached.write().await = None;
    }

    async fn fetch(&self) -> anyhow::Result<JwkSet> {
        if let Some(file) = &self.file {
            let text = tokio::fs::read_to_string(file)
                .await
                .with_context(|| format!("cannot read {}", file.display()))?;
            return Ok(serde_json::from_str(&text)?);
        }
        let url = self
            .url
            .clone()
            .ok_or_else(|| anyhow!("no key set location"))?;
        Ok(self
            .http
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?)
    }

    async fn keys(&self, refresh: bool) -> anyhow::Result<JwkSet> {
        {
            let cached = self.cached.read().await;
            if let Some((set, fetched)) = cached.as_ref() {
                let fresh = fetched.elapsed() < Duration::from_secs(3_600);
                let recent = fetched.elapsed() < Duration::from_secs(60);
                if (fresh && !refresh) || recent {
                    return Ok(set.clone());
                }
            }
        }
        let set = self.fetch().await?;
        *self.cached.write().await = Some((set.clone(), std::time::Instant::now()));
        Ok(set)
    }

    /// Verifies `token`'s signature, issuer, audience, expiry and not-before
    /// time and returns its claims.
    ///
    /// # Errors
    ///
    /// Fails for any token that does not verify.
    pub async fn verify(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
        now: Millis,
    ) -> anyhow::Result<Value> {
        let header = decode_header(token).context("malformed token")?;
        if !ASYMMETRIC.contains(&header.alg) {
            bail!("token algorithm {:?} is not accepted", header.alg);
        }
        let mut set = self.keys(false).await?;
        let mut jwk = find(&set, header.kid.as_deref());
        if jwk.is_none() {
            set = self.keys(true).await?;
            jwk = find(&set, header.kid.as_deref());
        }
        let jwk = jwk.ok_or_else(|| anyhow!("token names an unknown key"))?;
        if let Some(algorithm) = jwk.common.key_algorithm
            && format!("{algorithm:?}") != format!("{:?}", header.alg)
        {
            bail!("token algorithm does not match its key");
        }
        let key = DecodingKey::from_jwk(&jwk).context("unusable key")?;
        let mut validation = Validation::new(header.alg);
        validation.set_issuer(&[issuer]);
        validation.set_audience(&[audience]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        // `nbf` stays optional, since identity providers need not send it;
        // one that is present must be a number and must have passed.
        validation.validate_nbf = true;
        // The library checks expiry against the system clock; checking our
        // own clock as well keeps tests with a moved clock honest.
        validation.leeway = 60;
        let data = decode::<Value>(token, &key, &validation).context("token does not verify")?;
        let expires = data.claims.get("exp").and_then(Value::as_u64).unwrap_or(0);
        if expires.saturating_mul(1_000) + 60_000 < now {
            bail!("token expired");
        }
        Ok(data.claims)
    }
}

fn find(set: &JwkSet, kid: Option<&str>) -> Option<jsonwebtoken::jwk::Jwk> {
    match kid {
        Some(kid) => set.find(kid).cloned(),
        None if set.keys.len() == 1 => set.keys.first().cloned(),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{Value, json};

    use super::JwksCache;

    const ISSUER: &str = "https://issuer.example";
    const AUDIENCE: &str = "pasejo-server";

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn seconds() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    struct Fixture {
        key: SigningKey,
        cache: JwksCache,
        _directory: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let key = SigningKey::from_bytes(&[7; 32]);
            let directory = tempfile::tempdir().unwrap();
            let file = directory.path().join("jwks.json");
            let set = json!({"keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "x": b64(key.verifying_key().as_bytes()),
                "kid": "k-1",
                "alg": "EdDSA",
                "use": "sig",
            }]});
            std::fs::write(&file, set.to_string()).unwrap();
            let cache = JwksCache::new(
                None,
                Some(file),
                crate::tls::http_client().unwrap().build().unwrap(),
            );
            Self {
                key,
                cache,
                _directory: directory,
            }
        }

        fn sign(&self, header: &Value, claims: &Value) -> String {
            let input = format!(
                "{}.{}",
                b64(header.to_string().as_bytes()),
                b64(claims.to_string().as_bytes())
            );
            let signature = self.key.sign(input.as_bytes());
            format!("{input}.{}", b64(&signature.to_bytes()))
        }

        fn token(&self, claims: &Value) -> String {
            self.sign(&json!({"alg": "EdDSA", "typ": "JWT", "kid": "k-1"}), claims)
        }

        async fn verify(&self, token: &str) -> anyhow::Result<Value> {
            self.cache
                .verify(token, ISSUER, AUDIENCE, seconds() * 1_000)
                .await
        }
    }

    fn claims() -> Value {
        let now = seconds();
        json!({
            "iss": ISSUER,
            "sub": "system:serviceaccount:ci:builder",
            "aud": AUDIENCE,
            "iat": now,
            "nbf": now,
            "exp": now + 600,
        })
    }

    fn with(name: &str, value: &Value) -> Value {
        let mut claims = claims();
        claims[name] = value.clone();
        claims
    }

    fn without(name: &str) -> Value {
        let mut claims = claims();
        claims.as_object_mut().unwrap().remove(name);
        claims
    }

    #[tokio::test]
    async fn well_formed_tokens_verify() {
        let fixture = Fixture::new();
        let verified = fixture.verify(&fixture.token(&claims())).await.unwrap();
        assert_eq!(verified["sub"], "system:serviceaccount:ci:builder");
        let listed = with("aud", &json!(["other", AUDIENCE]));
        fixture.verify(&fixture.token(&listed)).await.unwrap();
        fixture
            .verify(&fixture.token(&without("nbf")))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn time_claims_of_the_wrong_type_are_refused() {
        let fixture = Fixture::new();
        let far = seconds() + 1_000_000;
        for (name, value) in [
            ("exp", json!(far.to_string())),
            ("exp", json!("never")),
            ("exp", json!([far])),
            ("exp", json!({"seconds": far})),
            ("exp", json!(true)),
            ("exp", Value::Null),
            ("nbf", json!(far.to_string())),
            ("nbf", json!("99999999999")),
            ("nbf", json!([0])),
            ("nbf", json!({"seconds": 0})),
            ("nbf", json!(false)),
        ] {
            let token = fixture.token(&with(name, &value));
            assert!(
                fixture.verify(&token).await.is_err(),
                "{name} = {value} verified"
            );
        }
    }

    #[tokio::test]
    async fn issuer_audience_and_subject_of_the_wrong_type_are_refused() {
        let fixture = Fixture::new();
        for (name, value) in [
            ("aud", json!(1)),
            ("aud", json!([1, 2])),
            ("aud", json!([AUDIENCE, 2])),
            ("aud", json!({"aud": AUDIENCE})),
            ("aud", json!(true)),
            ("aud", Value::Null),
            ("iss", json!(1)),
            ("iss", json!([1])),
            ("iss", json!({"iss": ISSUER})),
            ("iss", Value::Null),
            ("sub", json!(1)),
            ("sub", json!(["system:serviceaccount:ci:builder"])),
            ("sub", Value::Null),
        ] {
            let token = fixture.token(&with(name, &value));
            assert!(
                fixture.verify(&token).await.is_err(),
                "{name} = {value} verified"
            );
        }
    }

    #[tokio::test]
    async fn required_claims_must_be_present() {
        let fixture = Fixture::new();
        for name in ["exp", "iss", "aud", "sub"] {
            let token = fixture.token(&without(name));
            assert!(
                fixture.verify(&token).await.is_err(),
                "a token without {name} verified"
            );
        }
    }

    #[tokio::test]
    async fn times_are_checked_with_a_minute_of_leeway() {
        let fixture = Fixture::new();
        let now = seconds();
        for (name, value, accepted) in [
            ("exp", now - 30, true),
            ("exp", now - 600, false),
            ("nbf", now + 30, true),
            ("nbf", now + 600, false),
        ] {
            let token = fixture.token(&with(name, &json!(value)));
            assert_eq!(
                fixture.verify(&token).await.is_ok(),
                accepted,
                "{name} = now {:+}",
                i128::from(value) - i128::from(now)
            );
        }
    }

    #[tokio::test]
    async fn the_server_clock_expires_tokens_too() {
        let fixture = Fixture::new();
        let token = fixture.token(&claims());
        let later = (seconds() + 3_600) * 1_000;
        assert!(
            fixture
                .cache
                .verify(&token, ISSUER, AUDIENCE, later)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn wrong_issuers_and_audiences_are_refused() {
        let fixture = Fixture::new();
        for claims in [
            with("iss", &json!("https://other.example")),
            with("aud", &json!("kubernetes")),
            with("aud", &json!(["kubernetes"])),
            with("aud", &json!([])),
        ] {
            let token = fixture.token(&claims);
            assert!(fixture.verify(&token).await.is_err(), "{claims} verified");
        }
    }

    #[tokio::test]
    async fn only_asymmetric_algorithms_matching_the_key_are_accepted() {
        let fixture = Fixture::new();
        for alg in ["none", "HS256", "HS384", "HS512", "ES256", "RS256"] {
            let token = fixture.sign(&json!({"alg": alg, "typ": "JWT", "kid": "k-1"}), &claims());
            assert!(fixture.verify(&token).await.is_err(), "{alg} verified");
        }
        let unsigned = format!(
            "{}.{}.",
            b64(json!({"alg": "none", "kid": "k-1"}).to_string().as_bytes()),
            b64(claims().to_string().as_bytes())
        );
        assert!(fixture.verify(&unsigned).await.is_err());
    }

    #[tokio::test]
    async fn forged_signatures_and_unknown_keys_are_refused() {
        let fixture = Fixture::new();
        let forger = Fixture {
            key: SigningKey::from_bytes(&[9; 32]),
            ..Fixture::new()
        };
        assert!(fixture.verify(&forger.token(&claims())).await.is_err());
        let unknown = fixture.sign(&json!({"alg": "EdDSA", "kid": "k-2"}), &claims());
        assert!(fixture.verify(&unknown).await.is_err());
    }
}
