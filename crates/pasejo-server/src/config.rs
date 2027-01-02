// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use pasejo_protocol::spiffe::TrustDomain;
use pasejo_protocol::spiffe::audience::Origin;
use pasejo_server_core::passkeys::{RegistrationPolicy, RelyingParty, RequirePostQuantum};
use pasejo_server_core::plans::Limits as PlanLimits;
use serde::Deserialize;
use url::Url;

use crate::net::Network;

/// The server's configuration file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    pub public_url: Url,
    pub database_url: String,
    pub master_key_file: PathBuf,
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub oidc: Option<Oidc>,
    #[serde(default)]
    pub workload: Vec<WorkloadIssuer>,
    /// The SPIFFE trust domains whose workloads sign in by a binding in an
    /// organization's log.
    #[serde(default)]
    pub spiffe: Vec<SpiffeDomain>,
    #[serde(default)]
    pub break_glass: BreakGlass,
    #[serde(default)]
    pub audit: Audit,
    #[serde(default)]
    pub orgs: Orgs,
    #[serde(default)]
    pub trusted_proxies: Vec<Network>,
    /// Where `/metrics` is served. Unset, metrics are not served at all;
    /// the main listener never serves them.
    #[serde(default)]
    pub metrics_listen: Option<SocketAddr>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub apps: Apps,
    #[serde(default)]
    pub passkeys: Passkeys,
    #[serde(default)]
    pub plans: Plans,
    #[serde(default)]
    pub billing: Billing,
    /// The operator's policy layer: keys and values every organization on
    /// this server is held to, as `key = value`.
    #[serde(default)]
    pub policy: std::collections::BTreeMap<String, serde_json::Value>,
}

fn default_listen() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 8080))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub certificate: PathBuf,
    pub key: PathBuf,
    /// Also offers TLS 1.2 and the classic groups X25519, P-256 and P-384,
    /// whose sessions a recording attacker can decrypt once a quantum
    /// computer exists. Off by default: the listener speaks TLS 1.3 with
    /// `X25519MLKEM768` only.
    #[serde(default)]
    pub classic_key_exchange: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Oidc {
    pub issuer: String,
    pub client_id: String,
    pub client_secret_file: Option<PathBuf>,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
}

fn default_scopes() -> Vec<String> {
    ["openid", "email", "profile"].map(String::from).to_vec()
}

/// A SPIFFE trust domain and the file holding its JWT-SVID keys. Each
/// organization decides in its log whether it trusts the domain.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpiffeDomain {
    pub trust_domain: TrustDomain,
    /// The domain's bundle, a JWK set as `spire-server bundle show -format
    /// spiffe` prints it. It is read at every sign-in, so it is replaced in
    /// one step.
    pub bundle_file: PathBuf,
}

/// A workload token issuer and the rules mapping its subjects to machines.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadIssuer {
    pub issuer: String,
    #[serde(default = "default_audience")]
    pub audience: String,
    pub jwks_url: Option<Url>,
    pub jwks_file: Option<PathBuf>,
    pub rules: Vec<WorkloadRule>,
}

fn default_audience() -> String {
    "pasejo-server".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadRule {
    /// An exact subject, or a prefix ending in `*`.
    pub subject: String,
    /// The machine user the subject signs in as.
    pub machine: String,
}

impl WorkloadRule {
    #[must_use]
    pub fn matches(&self, subject: &str) -> bool {
        self.subject
            .strip_suffix('*')
            .map_or(self.subject == subject, |prefix| {
                subject.starts_with(prefix)
            })
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakGlass {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_break_glass_networks")]
    pub networks: Vec<Network>,
}

impl Default for BreakGlass {
    fn default() -> Self {
        Self {
            enabled: false,
            networks: default_break_glass_networks(),
        }
    }
}

fn default_break_glass_networks() -> Vec<Network> {
    ["127.0.0.0/8", "::1/128"]
        .iter()
        .filter_map(|network| network.parse().ok())
        .collect()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    #[serde(default = "default_checkpoint_every")]
    pub checkpoint_every: u64,
    #[serde(default = "default_checkpoint_interval")]
    pub checkpoint_interval_seconds: u64,
    /// The least time between two audit tree heads.
    #[serde(default = "default_checkpoint_interval")]
    pub tree_interval_seconds: u64,
    pub retention_days: Option<u64>,
    #[serde(default)]
    pub stdout: bool,
    /// The operator's webhook, which receives every chain.
    pub webhook: Option<Webhook>,
    /// Which URLs organization admins may point their organization's
    /// webhook at: `public` (https to public hosts) or `any`.
    #[serde(default)]
    pub org_webhook_targets: pasejo_server_core::org_webhook::Targets,
}

impl Default for Audit {
    fn default() -> Self {
        Self {
            checkpoint_every: default_checkpoint_every(),
            checkpoint_interval_seconds: default_checkpoint_interval(),
            tree_interval_seconds: default_checkpoint_interval(),
            retention_days: None,
            stdout: false,
            webhook: None,
            org_webhook_targets: pasejo_server_core::org_webhook::Targets::default(),
        }
    }
}

const fn default_checkpoint_every() -> u64 {
    1_000
}

const fn default_checkpoint_interval() -> u64 {
    3_600
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Webhook {
    pub url: Url,
    pub secret_file: PathBuf,
    #[serde(default = "default_batch")]
    pub batch: usize,
}

const fn default_batch() -> usize {
    100
}

/// Who may create organizations.
#[derive(Debug, Clone, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Creation {
    #[default]
    Anyone,
    Nobody,
    Listed,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Orgs {
    #[serde(default)]
    pub creation: Creation,
    /// Email addresses allowed to create organizations under `listed`.
    #[serde(default)]
    pub creators: Vec<String>,
    /// Whether every organization on this server must wrap store keys for
    /// post-quantum recipients only, whatever its own settings say.
    #[serde(default)]
    pub require_pq_wrappings: bool,
}

impl Orgs {
    /// The founding grant `[orgs]` describes.
    #[must_use]
    pub fn grant(&self) -> pasejo_server_core::founding::Grant<'_> {
        use pasejo_server_core::founding::Grant;
        match self.creation {
            Creation::Anyone => Grant::Anyone,
            Creation::Nobody => Grant::Nobody,
            Creation::Listed => Grant::Listed(&self.creators),
        }
    }
}

/// Native apps signing in through the system browser.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Apps {
    /// Redirect URIs an app sign-in may return to; the private-use scheme of
    /// the pasejo apps by default.
    #[serde(default = "default_app_redirect_uris")]
    pub redirect_uris: Vec<String>,
}

impl Default for Apps {
    fn default() -> Self {
        Self {
            redirect_uris: default_app_redirect_uris(),
        }
    }
}

fn default_app_redirect_uris() -> Vec<String> {
    vec!["wtf.metio.pasejo:/auth".into()]
}

/// Sign-up and sign-in with passkeys on the server's own pages.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passkeys {
    #[serde(default)]
    pub enabled: bool,
    /// The relying party identifier passkeys are scoped to; the host of
    /// `public_url` by default.
    #[serde(default)]
    pub rp_id: Option<String>,
    /// The origins whose pages run passkey ceremonies; the origin of
    /// `public_url` by default.
    #[serde(default)]
    pub origins: Vec<String>,
    /// The origins of native apps that run ceremonies as their own WebAuthn
    /// clients, such as `android:apk-key-hash:<base64url SHA-256 of the
    /// signing certificate>` for the Android app. Empty by default: an app
    /// signs in through the browser unless its origin is listed.
    #[serde(default)]
    pub app_origins: Vec<String>,
    /// Who may create an account with a passkey.
    #[serde(default)]
    pub registration: RegistrationPolicy,
    /// `"register"` lets sign-up, adding a passkey and account recovery
    /// register ML-DSA passkeys only; stored classic passkeys keep signing
    /// in. Off by default. A person whose authenticators cannot create
    /// ML-DSA passkeys can then neither sign up nor recover an account, so
    /// set it once the clients people use can create them.
    #[serde(default)]
    pub require_post_quantum: Option<RequirePostQuantum>,
}

const fn default_lapsed_replacements_per_day() -> u64 {
    pasejo_server_core::plans::LAPSED_REPLACEMENTS_PER_DAY
}

/// The plans organizations are held to.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plans {
    /// The plan a new organization gets, and an imported one unless the
    /// import names another. Unset, they get no plan record and nothing
    /// limits them.
    #[serde(default)]
    pub default: Option<String>,
    /// How many organizations one account may found; unlimited when unset.
    #[serde(default)]
    pub orgs_per_account: Option<u64>,
    /// Whether the data of an organization whose subscription lapsed thirty
    /// days ago is deleted. Off unless set: deletion cannot be undone.
    #[serde(default)]
    pub delete_lapsed: bool,
    /// How many commits a lapsed organization may make a day that each
    /// replace one existing object, which keeps HOTP codes working; `0`
    /// leaves a lapsed organization without them.
    #[serde(default = "default_lapsed_replacements_per_day")]
    pub lapsed_replacements_per_day: u64,
    /// The limits of each plan, by name.
    #[serde(default)]
    pub catalog: std::collections::BTreeMap<String, PlanLimits>,
}

impl Default for Plans {
    fn default() -> Self {
        Self {
            default: None,
            orgs_per_account: None,
            delete_lapsed: false,
            lapsed_replacements_per_day: default_lapsed_replacements_per_day(),
            catalog: std::collections::BTreeMap::new(),
        }
    }
}

impl Plans {
    /// The limits of `plan`. A plan the catalog does not name allows
    /// nothing to grow, so a typo in a record fails closed.
    #[must_use]
    pub fn limits(&self, plan: &str) -> PlanLimits {
        self.catalog
            .get(plan)
            .copied()
            .unwrap_or_else(PlanLimits::none)
    }
}

/// The payment providers whose notifications set plan records. Without
/// one, the server serves no billing endpoint and plans are set by
/// `pasejo-server plan set`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Billing {
    #[serde(default)]
    pub paddle: Option<Paddle>,
}

impl Billing {
    /// The checkout the server offers, if any.
    #[must_use]
    pub fn checkout(&self) -> Option<&PaddleCheckout> {
        self.paddle.as_ref()?.checkout.as_ref()
    }

    /// Paddle's API, when the server opens customer portal sessions.
    #[must_use]
    pub fn paddle_api(&self) -> Option<&PaddleApi> {
        self.paddle.as_ref()?.api.as_ref()
    }
}

/// A Paddle Billing notification destination.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paddle {
    /// The file holding the destination's secret key (`pdl_ntfset_…`).
    pub secret_file: PathBuf,
    /// How many seconds a signature's timestamp may be from the server's
    /// clock.
    #[serde(default = "default_paddle_tolerance_seconds")]
    pub tolerance_seconds: u64,
    /// Paddle price identifiers (`pri_…`), each with the plan of
    /// `plans.catalog` it sells.
    #[serde(default)]
    pub prices: std::collections::BTreeMap<String, String>,
    /// The checkout of the server's `/checkout` page; without it, the
    /// server sells nothing itself.
    #[serde(default)]
    pub checkout: Option<PaddleCheckout>,
    /// Paddle's API, which opens customer portal sessions for the admins
    /// of an organization a subscription pays for; without it, the server
    /// links to no portal.
    #[serde(default)]
    pub api: Option<PaddleApi>,
}

/// Paddle's API and the key the server calls it with.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaddleApi {
    /// The API's base URL: `https://api.paddle.com`, or
    /// `https://sandbox-api.paddle.com` for Paddle's sandbox.
    #[serde(default = "default_paddle_api_url")]
    pub url: String,
    /// The file holding the API key (`pdl_live_apikey_…` or
    /// `pdl_sdbx_apikey_…`), which needs the permission
    /// `customer_portal_session.write`.
    pub key_file: PathBuf,
}

fn default_paddle_api_url() -> String {
    "https://api.paddle.com".to_owned()
}

/// The Paddle checkout the `/checkout` page opens with Paddle.js.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaddleCheckout {
    /// The client-side token Paddle.js is initialized with: `live_…`, or
    /// `test_…` for Paddle's sandbox. Paddle meant it to be public.
    pub client_token: String,
    /// The price the checkout sells, one of `billing.paddle.prices`.
    pub price: String,
}

impl PaddleCheckout {
    /// Whether the token is one of Paddle's sandbox.
    #[must_use]
    pub fn sandbox(&self) -> bool {
        self.client_token.starts_with("test_")
    }
}

/// Refuses a Paddle API base URL other than a bare `https` origin, or an
/// `http` one on a loopback host, which only a local stand-in serves.
fn check_paddle_api_url(text: &str) -> anyhow::Result<()> {
    let url = url::Url::parse(text)
        .map_err(|error| anyhow::anyhow!("billing.paddle.api.url {text}: {error}"))?;
    let loopback = match url.host() {
        Some(url::Host::Domain(host)) => host == "localhost",
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        None => false,
    };
    let scheme = url.scheme() == "https" || (url.scheme() == "http" && loopback);
    if !scheme
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        bail!("billing.paddle.api.url must be an https origin such as https://api.paddle.com");
    }
    Ok(())
}

const fn default_paddle_tolerance_seconds() -> u64 {
    pasejo_server_core::billing::paddle::DEFAULT_TOLERANCE / 1_000
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    #[serde(default = "default_auth_per_minute")]
    pub auth_per_minute: u32,
    #[serde(default = "default_body")]
    pub body_bytes: usize,
    #[serde(default = "default_commit_body")]
    pub commit_body_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            auth_per_minute: default_auth_per_minute(),
            body_bytes: default_body(),
            commit_body_bytes: default_commit_body(),
        }
    }
}

const fn default_auth_per_minute() -> u32 {
    30
}

const fn default_body() -> usize {
    1 << 20
}

const fn default_commit_body() -> usize {
    32 << 20
}

impl Config {
    /// Reads and checks a configuration file.
    ///
    /// # Errors
    ///
    /// Fails when the file cannot be read, does not parse or is
    /// inconsistent.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text)
    }

    /// Parses and checks configuration text.
    ///
    /// # Errors
    ///
    /// Fails when the text does not parse or is inconsistent.
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let config: Self = toml::from_str(text).context("invalid configuration")?;
        config.check()?;
        Ok(config)
    }

    fn check(&self) -> anyhow::Result<()> {
        if !matches!(self.public_url.scheme(), "http" | "https") {
            bail!("public_url must use http or https");
        }
        for issuer in &self.workload {
            if issuer.jwks_url.is_some() == issuer.jwks_file.is_some() {
                bail!(
                    "workload issuer {} needs exactly one of jwks_url and jwks_file",
                    issuer.issuer
                );
            }
            if issuer.rules.is_empty() {
                bail!("workload issuer {} has no rules", issuer.issuer);
            }
        }
        let mut domains = BTreeSet::new();
        for domain in &self.spiffe {
            if !domains.insert(&domain.trust_domain) {
                bail!("spiffe names {} twice", domain.trust_domain.as_str());
            }
        }
        if !self.spiffe.is_empty() {
            self.origin()?;
        }
        if self.passkeys.enabled {
            self.relying_party()?;
        }
        if let Some(plan) = &self.plans.default
            && !self.plans.catalog.contains_key(plan)
        {
            bail!("plans.default names {plan}, which plans.catalog lacks");
        }
        if let Some(paddle) = &self.billing.paddle {
            for (price, plan) in &paddle.prices {
                if !self.plans.catalog.contains_key(plan) {
                    bail!(
                        "billing.paddle.prices maps {price} to {plan}, which plans.catalog lacks"
                    );
                }
            }
            if let Some(checkout) = &paddle.checkout {
                if !(checkout.client_token.starts_with("live_")
                    || checkout.client_token.starts_with("test_"))
                {
                    bail!("billing.paddle.checkout.client_token must start with live_ or test_");
                }
                if !paddle.prices.contains_key(&checkout.price) {
                    bail!(
                        "billing.paddle.checkout.price {} is not in billing.paddle.prices",
                        checkout.price
                    );
                }
            }
            if let Some(api) = &paddle.api {
                check_paddle_api_url(&api.url)?;
            }
        }
        if self.audit.checkpoint_every == 0 {
            bail!("audit.checkpoint_every must be positive");
        }
        for (key, value) in &self.policy {
            let known = match crate::policy::operator_scope(key) {
                pasejo_protocol::policy::Scope::Server => crate::policy::parse_server(key, value),
                scope @ pasejo_protocol::policy::Scope::Client => {
                    pasejo_protocol::policy::parse_layer(key, scope, value).is_some()
                }
            };
            if !known {
                bail!("policy.{key} is unknown, or its value is invalid");
            }
        }
        Ok(())
    }

    #[must_use]
    pub fn https(&self) -> bool {
        self.public_url.scheme() == "https"
    }

    /// The origin of `public_url`, which the audience of a JWT-SVID names.
    ///
    /// # Errors
    ///
    /// Fails when workloads and the server could write the origin
    /// differently.
    pub fn origin(&self) -> anyhow::Result<Origin> {
        Origin::of_url(self.public_url.as_str())
            .with_context(|| format!("public_url {} has no usable origin", self.public_url))
    }

    /// The relying party of the `[passkeys]` section. Every origin must be
    /// the relying party's domain or below it, as WebAuthn requires.
    ///
    /// # Errors
    ///
    /// Fails when the identifier is no domain or an origin lies outside it.
    pub fn relying_party(&self) -> anyhow::Result<RelyingParty> {
        let rp_id = match &self.passkeys.rp_id {
            Some(rp_id) => rp_id.clone(),
            None => self
                .public_url
                .host_str()
                .context("public_url has no host")?
                .to_owned(),
        };
        let origins = if self.passkeys.origins.is_empty() {
            vec![self.public_url.origin().ascii_serialization()]
        } else {
            self.passkeys.origins.clone()
        };
        for origin in &origins {
            let url = Url::parse(origin).with_context(|| format!("passkeys origin {origin}"))?;
            let host = url.host_str().unwrap_or_default();
            if url.origin().ascii_serialization() != *origin
                || !(host == rp_id || host.ends_with(&format!(".{rp_id}")))
            {
                bail!("passkeys origin {origin} is not an origin on {rp_id}");
            }
        }
        RelyingParty::new(&rp_id, origins)?.with_app_origins(&self.passkeys.app_origins)
    }

    /// An absolute URL below the public URL.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("{}{}", self.public_url.as_str().trim_end_matches('/'), path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
public_url = "https://pasejo.example.com"
database_url = "sqlite://pasejo.db"
master_key_file = "master.key"
"#;

    #[test]
    fn a_minimal_configuration_gets_safe_defaults() {
        let config = Config::parse(MINIMAL).unwrap();
        assert!(!config.break_glass.enabled);
        assert!(config.break_glass.networks[0].contains("127.0.0.1".parse().unwrap()));
        assert_eq!(config.orgs.creation, Creation::Anyone);
        assert_eq!(config.limits.body_bytes, 1 << 20);
        assert_eq!(config.audit.checkpoint_every, 1_000);
        assert!(config.https());
        assert_eq!(
            config.url("/auth/verify"),
            "https://pasejo.example.com/auth/verify"
        );
    }

    #[test]
    fn spiffe_trust_domains_are_canonical_and_named_once() {
        let domain = |name: &str| {
            format!("[[spiffe]]\ntrust_domain = \"{name}\"\nbundle_file = \"b.json\"\n")
        };
        let config = Config::parse(&format!(
            "{MINIMAL}{}{}",
            domain("a.example"),
            domain("b.example")
        ))
        .unwrap();
        assert_eq!(config.spiffe.len(), 2);
        assert_eq!(
            config.origin().unwrap().as_str(),
            "https://pasejo.example.com"
        );
        for refused in [
            domain("A.example"),
            domain("spiffe://a.example"),
            domain("a.example") + &domain("a.example"),
            "[[spiffe]]\ntrust_domain = \"a.example\"\n".to_owned(),
        ] {
            assert!(
                Config::parse(&format!("{MINIMAL}{refused}")).is_err(),
                "{refused}"
            );
        }
        let mapped = MINIMAL.replace("pasejo.example.com", "[::ffff:192.0.2.1]");
        assert!(Config::parse(&mapped).is_ok());
        assert!(Config::parse(&format!("{mapped}{}", domain("a.example"))).is_err());
    }

    #[test]
    fn unknown_fields_and_bad_values_are_refused() {
        assert!(Config::parse(&format!("{MINIMAL}\nbogus = 1")).is_err());
        assert!(
            Config::parse(
                r#"public_url = "ftp://x"
database_url = "sqlite://x"
master_key_file = "k""#
            )
            .is_err()
        );
        let both = format!(
            "{MINIMAL}\n[[workload]]\nissuer = \"i\"\njwks_url = \"https://i/jwks\"\njwks_file = \"f\"\nrules = [{{ subject = \"s\", machine = \"m\" }}]"
        );
        assert!(Config::parse(&both).is_err());
        let no_rules =
            format!("{MINIMAL}\n[[workload]]\nissuer = \"i\"\njwks_file = \"f\"\nrules = []");
        assert!(Config::parse(&no_rules).is_err());
    }

    #[test]
    fn passkeys_default_to_the_public_url_and_refuse_foreign_origins() {
        let config = Config::parse(MINIMAL).unwrap();
        assert!(!config.passkeys.enabled);
        assert_eq!(config.passkeys.registration, RegistrationPolicy::Nobody);
        let enabled = Config::parse(&format!(
            "{MINIMAL}\n[passkeys]\nenabled = true\nregistration = \"anyone\""
        ))
        .unwrap();
        assert_eq!(enabled.passkeys.registration, RegistrationPolicy::Anyone);
        assert_eq!(enabled.relying_party().unwrap().id(), "pasejo.example.com");
        assert!(
            Config::parse(&format!(
                "{MINIMAL}\n[passkeys]\nenabled = true\nrp_id = \"example.com\"\norigins = [\"https://app.example.com\"]"
            ))
            .is_ok()
        );
        for origins in [
            "[\"https://evil.test\"]",
            "[\"https://notexample.com\"]",
            "[\"https://app.example.com/path\"]",
        ] {
            assert!(
                Config::parse(&format!(
                    "{MINIMAL}\n[passkeys]\nenabled = true\nrp_id = \"example.com\"\norigins = {origins}"
                ))
                .is_err(),
                "{origins}"
            );
        }
        assert!(Config::parse(&format!("{MINIMAL}\n[passkeys]\nregistration = \"some\"")).is_err());
    }

    #[test]
    fn post_quantum_passkeys_are_required_for_registration_only_when_set() {
        let config = Config::parse(MINIMAL).unwrap();
        assert_eq!(config.passkeys.require_post_quantum, None);
        let config = Config::parse(&format!(
            "{MINIMAL}\n[passkeys]\nenabled = true\nrequire_post_quantum = \"register\""
        ))
        .unwrap();
        assert_eq!(
            config.passkeys.require_post_quantum,
            Some(RequirePostQuantum::Register)
        );
        for refused in ["\"sign-in\"", "\"\"", "true"] {
            assert!(
                Config::parse(&format!(
                    "{MINIMAL}\n[passkeys]\nenabled = true\nrequire_post_quantum = {refused}"
                ))
                .is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn app_origins_must_be_app_origins() {
        let android = format!(
            "android:apk-key-hash:{}",
            pasejo_protocol::encoding::b64(&[0xff; 32])
        );
        assert!(
            Config::parse(&format!(
                "{MINIMAL}\n[passkeys]\nenabled = true\napp_origins = [\"{android}\"]"
            ))
            .is_ok()
        );
        for refused in [
            "https://pasejo.example.com",
            "android:apk-key-hash:short",
            "*",
        ] {
            assert!(
                Config::parse(&format!(
                    "{MINIMAL}\n[passkeys]\nenabled = true\napp_origins = [\"{refused}\"]"
                ))
                .is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn plans_default_to_none_and_keep_deletion_off() {
        let config = Config::parse(MINIMAL).unwrap();
        assert_eq!(config.plans.default, None);
        assert!(!config.plans.delete_lapsed);
        assert_eq!(config.plans.lapsed_replacements_per_day, 100);
        let plans = Config::parse(&format!(
            "{MINIMAL}\n[plans]\ndefault = \"team\"\norgs_per_account = 2\nlapsed_replacements_per_day = 0\n[plans.catalog.team]\nseats = 5\nstores = 3"
        ))
        .unwrap();
        assert_eq!(plans.plans.lapsed_replacements_per_day, 0);
        assert_eq!(plans.plans.limits("team").seats, Some(5));
        assert_eq!(plans.plans.limits("team").devices_per_person, None);
        assert_eq!(plans.plans.limits("gone"), PlanLimits::none());
        assert!(Config::parse(&format!("{MINIMAL}\n[plans]\ndefault = \"team\"")).is_err());
        assert!(Config::parse(&format!("{MINIMAL}\n[plans.catalog.team]\nseat = 5")).is_err());
    }

    #[test]
    fn billing_is_off_by_default_and_prices_must_name_catalog_plans() {
        let config = Config::parse(MINIMAL).unwrap();
        assert!(config.billing.paddle.is_none());
        let paddle = Config::parse(&format!(
            "{MINIMAL}\n[plans.catalog.team]\nseats = 5\n[billing.paddle]\nsecret_file = \"paddle.key\"\n[billing.paddle.prices]\npri_1 = \"team\""
        ))
        .unwrap();
        let paddle = paddle.billing.paddle.unwrap();
        assert_eq!(paddle.tolerance_seconds, 5);
        assert_eq!(paddle.prices["pri_1"], "team");
        assert!(
            Config::parse(&format!(
                "{MINIMAL}\n[billing.paddle]\nsecret_file = \"paddle.key\"\n[billing.paddle.prices]\npri_1 = \"team\""
            ))
            .is_err()
        );
        assert!(
            Config::parse(&format!(
                "{MINIMAL}\n[billing.paddle]\nsecret_file = \"k\"\nsecret = \"inline\""
            ))
            .is_err()
        );
        let paddle = "[plans.catalog.team]\nseats = 5\n[billing.paddle]\nsecret_file = \"k\"\n[billing.paddle.prices]\npri_1 = \"team\"\n[billing.paddle.checkout]";
        let checkout = Config::parse(&format!(
            "{MINIMAL}\n{paddle}\nclient_token = \"test_abc\"\nprice = \"pri_1\""
        ))
        .unwrap();
        assert!(checkout.billing.checkout().unwrap().sandbox());
        assert!(
            !Config::parse(&format!(
                "{MINIMAL}\n{paddle}\nclient_token = \"live_abc\"\nprice = \"pri_1\""
            ))
            .unwrap()
            .billing
            .checkout()
            .unwrap()
            .sandbox()
        );
        for wrong in [
            "client_token = \"pdl_abc\"\nprice = \"pri_1\"",
            "client_token = \"test_abc\"\nprice = \"pri_2\"",
        ] {
            assert!(Config::parse(&format!("{MINIMAL}\n{paddle}\n{wrong}")).is_err());
        }
        let api = "[plans.catalog.team]\nseats = 5\n[billing.paddle]\nsecret_file = \"k\"\n[billing.paddle.api]\nkey_file = \"a\"";
        let config = Config::parse(&format!("{MINIMAL}\n{api}")).unwrap();
        assert_eq!(
            config.billing.paddle_api().unwrap().url,
            "https://api.paddle.com"
        );
        for url in [
            "https://sandbox-api.paddle.com",
            "https://sandbox-api.paddle.com/",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
        ] {
            assert!(
                Config::parse(&format!("{MINIMAL}\n{api}\nurl = \"{url}\"")).is_ok(),
                "{url}"
            );
        }
        for url in [
            "http://api.paddle.com",
            "https://api.paddle.com/v1",
            "https://user@api.paddle.com",
            "https://api.paddle.com/?x=1",
            "ftp://api.paddle.com",
            "api.paddle.com",
        ] {
            assert!(
                Config::parse(&format!("{MINIMAL}\n{api}\nurl = \"{url}\"")).is_err(),
                "{url}"
            );
        }
    }

    #[test]
    fn workload_rules_match_exact_subjects_and_prefixes() {
        let exact = WorkloadRule {
            subject: "system:serviceaccount:ns:bridge".into(),
            machine: "bridge".into(),
        };
        assert!(exact.matches("system:serviceaccount:ns:bridge"));
        assert!(!exact.matches("system:serviceaccount:ns:bridge2"));
        let prefix = WorkloadRule {
            subject: "repo:metio/pasejo:*".into(),
            machine: "ci".into(),
        };
        assert!(prefix.matches("repo:metio/pasejo:ref:refs/heads/main"));
        assert!(!prefix.matches("repo:metio/other:ref:refs/heads/main"));
    }
}
