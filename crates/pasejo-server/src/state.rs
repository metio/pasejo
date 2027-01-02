// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Context;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Body, OrgLog};
use pasejo_protocol::{Id, Millis};
use pasejo_server_core::api::Effect;
pub use pasejo_server_core::context::{Actor, RequestCtx};
pub use pasejo_server_core::keys::ServerKeys;
use pasejo_server_core::log;
pub use pasejo_server_core::parse_id;
use pasejo_server_core::plans::{Limits, PlanRecord};
use pasejo_server_core::storage::plans::PlanStorage;
use pasejo_server_core::storage::{AccountStorage, LogStorage, NewOrg};
use tokio::sync::{Notify, RwLock};
use zeroize::Zeroizing;

use crate::clock::Clock;
use crate::config::Config;
use crate::db::Db;
use crate::error::{ApiError, ApiResult};
use crate::jwt::JwksCache;

/// Reads the master key file, 32 bytes as base64url text, and derives the
/// server's keys from it.
///
/// # Errors
///
/// Fails when the file is missing or does not hold 32 bytes.
pub fn load_keys(path: &Path) -> anyhow::Result<ServerKeys> {
    let text = Zeroizing::new(
        std::fs::read_to_string(path)
            .with_context(|| format!("cannot read master key {}", path.display()))?,
    );
    ServerKeys::parse(&text)
}

/// Counters exported at `/metrics`.
#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: [AtomicU64; 5],
    pub audit_events: AtomicU64,
    pub refusals: AtomicU64,
    pub commits: AtomicU64,
    pub object_reads: AtomicU64,
}

impl Metrics {
    pub fn request(&self, status: u16) {
        let class = usize::from((status / 100).clamp(1, 5)) - 1;
        self.requests[class].fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut text = String::from(
            "# HELP pasejo_requests_total HTTP requests by status class.\n# TYPE pasejo_requests_total counter\n",
        );
        for (index, counter) in self.requests.iter().enumerate() {
            let _ = writeln!(
                text,
                "pasejo_requests_total{{class=\"{}xx\"}} {}",
                index + 1,
                counter.load(Ordering::Relaxed)
            );
        }
        for (name, help, counter) in [
            (
                "pasejo_audit_events_total",
                "Audit events recorded.",
                &self.audit_events,
            ),
            ("pasejo_refusals_total", "Refused requests.", &self.refusals),
            ("pasejo_commits_total", "Accepted commits.", &self.commits),
            (
                "pasejo_object_reads_total",
                "Secret objects served.",
                &self.object_reads,
            ),
        ] {
            let _ = writeln!(
                text,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
                counter.load(Ordering::Relaxed)
            );
        }
        text
    }
}

type Windows = HashMap<(&'static str, IpAddr), (Millis, u32)>;

/// Fixed-window request counting per bucket and address.
#[derive(Debug, Default)]
pub struct RateLimiter {
    windows: Mutex<Windows>,
}

impl RateLimiter {
    /// Counts a request and tells whether it stays within `limit` per
    /// minute.
    pub fn allow(&self, bucket: &'static str, address: IpAddr, limit: u32, now: Millis) -> bool {
        let mut windows = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if windows.len() > 100_000 {
            windows.retain(|_, (start, _)| now.saturating_sub(*start) < 60_000);
        }
        let entry = windows.entry((bucket, address)).or_insert((now, 0));
        if now.saturating_sub(entry.0) >= 60_000 {
            *entry = (now, 0);
        }
        entry.1 += 1;
        let allowed = entry.1 <= limit;
        drop(windows);
        allowed
    }
}

/// Replayed membership logs, refreshed when the stored head moves.
#[derive(Default)]
pub struct LogCache {
    logs: RwLock<HashMap<Id, Arc<OrgLog>>>,
    appends: Mutex<HashMap<Id, Arc<tokio::sync::Mutex<()>>>>,
}

impl LogCache {
    /// The organization's current log.
    ///
    /// # Errors
    ///
    /// Fails with `unknown_org` when it has no log.
    pub async fn get(&self, db: &Db, org: Id) -> ApiResult<Arc<OrgLog>> {
        let Some(stored) = db.log_last_seq(org).await? else {
            return Err(ApiError::new(ErrorCode::UnknownOrg, "unknown organization"));
        };
        let cached = self.logs.read().await.get(&org).cloned();
        if let Some(log) = &cached
            && log::is_current(log, stored)
        {
            return Ok(Arc::clone(log));
        }
        let envelopes = db
            .log_after(org, cached.as_deref().map(log::last_seq))
            .await?;
        let log = Arc::new(log::catch_up(org, cached.as_deref(), envelopes)?);
        self.logs.write().await.insert(org, Arc::clone(&log));
        Ok(log)
    }

    /// The lock serializing appends to `org`'s log in this process.
    fn append_lock(&self, org: Id) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self
            .appends
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(locks.entry(org).or_default())
    }
}

/// Everything a request handler needs.
pub struct Inner {
    pub config: Config,
    pub db: Db,
    pub clock: Arc<Clock>,
    pub keys: ServerKeys,
    pub logs: LogCache,
    pub audit: crate::audit::Audit,
    pub limiter: RateLimiter,
    pub metrics: Metrics,
    pub http: reqwest::Client,
    pub oidc: Option<crate::oidc::Oidc>,
    /// The relying party of passkey sign-in, when `[passkeys]` enables it.
    pub passkeys: Option<pasejo_server_core::passkeys::RelyingParty>,
    pub workload: Vec<(crate::config::WorkloadIssuer, JwksCache)>,
    pub webhook_wake: Notify,
    /// When each periodic task of [`crate::app::maintain`] is next due.
    pub maintenance: tokio::sync::Mutex<pasejo_server_core::maintenance::Schedule>,
    /// The roots and revocations device attestations are checked against.
    pub attestation: pasejo_protocol::attestation::Anchors,
    /// The payment providers whose notifications set plan records.
    pub billing: crate::billing::Providers,
    /// Paddle's API for customer portal sessions, when
    /// `[billing.paddle.api]` configures it.
    pub paddle_portal: Option<crate::billing::PaddlePortal>,
}

#[derive(Clone)]
pub struct AppState(pub Arc<Inner>);

impl std::ops::Deref for AppState {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.0
    }
}

impl AppState {
    /// Builds the state from a configuration and an opened database.
    ///
    /// # Errors
    ///
    /// Fails when a client or secret file cannot be set up.
    pub fn new(
        config: Config,
        db: Db,
        keys: ServerKeys,
        clock: Arc<Clock>,
    ) -> anyhow::Result<Self> {
        let http = crate::tls::http_client()?
            .timeout(std::time::Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        let oidc = config
            .oidc
            .as_ref()
            .map(|oidc| crate::oidc::Oidc::new(oidc, &config, http.clone()))
            .transpose()?;
        let workload = config
            .workload
            .iter()
            .map(|issuer| {
                (
                    issuer.clone(),
                    JwksCache::new(
                        issuer.jwks_url.clone(),
                        issuer.jwks_file.clone(),
                        http.clone(),
                    ),
                )
            })
            .collect();
        for domain in &config.spiffe {
            // Whatever delivers the bundle may start after the server.
            if !domain.bundle_file.exists() {
                tracing::warn!(
                    "{} does not exist, so no workload of {} signs in",
                    domain.bundle_file.display(),
                    domain.trust_domain.as_str()
                );
            }
        }
        let audit = crate::audit::Audit::new(&config.audit);
        let billing = crate::billing::Providers::from_config(&config)?;
        let paddle_portal = crate::billing::PaddlePortal::from_config(&config, http.clone())?;
        let passkeys = config
            .passkeys
            .enabled
            .then(|| config.relying_party())
            .transpose()?;
        Ok(Self(Arc::new(Inner {
            config,
            db,
            clock,
            keys,
            logs: LogCache::default(),
            audit,
            limiter: RateLimiter::default(),
            metrics: Metrics::default(),
            http,
            oidc,
            passkeys,
            workload,
            webhook_wake: Notify::new(),
            maintenance: tokio::sync::Mutex::default(),
            attestation: pasejo_protocol::attestation::Anchors::bundled(),
            billing,
            paddle_portal,
        })))
    }

    /// This state checking device attestations against `anchors`, such as a
    /// test authority's. Only a state nothing else holds yet changes.
    #[must_use]
    pub fn with_attestation_anchors(
        mut self,
        anchors: pasejo_protocol::attestation::Anchors,
    ) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.0) {
            inner.attestation = anchors;
        }
        self
    }

    #[must_use]
    pub fn now(&self) -> Millis {
        self.clock.now()
    }
}

impl pasejo_server_core::api::Backend for AppState {
    type Storage = Db;
    type AppendGuard = tokio::sync::OwnedMutexGuard<()>;

    fn storage(&self) -> &Db {
        &self.db
    }

    async fn log(&self, org: Id) -> ApiResult<Arc<OrgLog>> {
        self.logs.get(&self.db, org).await
    }

    fn operator(&self) -> &pasejo_server_core::policy::OperatorTable {
        &self.config.policy
    }

    async fn admit_route(&self, org: Id, method: &str, path: &str) -> ApiResult<()> {
        crate::plans::admit_route(self, org, method, path).await
    }

    async fn admit_entry(&self, log: &OrgLog, body: &Body) -> ApiResult<()> {
        crate::plans::admit_entry(self, log, body).await
    }

    async fn plan(&self, org: Id) -> ApiResult<Option<(PlanRecord, Option<Limits>)>> {
        let record = PlanStorage::plan(&self.db, org).await?;
        Ok(record.map(|record| {
            let limits = self.config.plans.catalog.get(&record.plan).copied();
            (record, limits)
        }))
    }

    async fn storage_bytes(&self, org: Id) -> ApiResult<u64> {
        Ok(PlanStorage::storage_bytes(&self.db, org).await?)
    }

    fn now(&self) -> Millis {
        self.clock.now()
    }

    fn require_pq_wrappings(&self) -> bool {
        self.config.orgs.require_pq_wrappings
    }

    fn entry_limit(&self) -> usize {
        self.config.limits.body_bytes
    }

    fn anchors(&self) -> &pasejo_protocol::attestation::Anchors {
        &self.attestation
    }

    async fn lock_appends(&self, org: Id) -> Self::AppendGuard {
        self.logs.append_lock(org).lock_owned().await
    }

    async fn record(&self, ctx: &RequestCtx, event: crate::audit::Event) -> ApiResult<()> {
        crate::audit::record(self, Some(ctx), event).await?;
        Ok(())
    }

    async fn carry_out(&self, effect: Effect) -> ApiResult<()> {
        match effect {
            Effect::RevokeSessions {
                org, signing_keys, ..
            } => {
                for signing_key in &signing_keys {
                    self.db.revoke_sessions_of_key(signing_key, org).await?;
                }
            }
            // `GET /v1/me` reads the organizations of an account from the
            // logs themselves.
            Effect::Membership(_) => {}
        }
        Ok(())
    }

    /// Stores the entry, then carries out its effects. Both live in this
    /// database, and revoking sessions is repeatable, so a failure between
    /// the two leaves nothing a retry of the effect cannot finish.
    async fn commit_entry(
        &self,
        org: Id,
        seq: u64,
        envelope: &Envelope,
        time: Millis,
        effects: Vec<Effect>,
    ) -> ApiResult<bool> {
        if !self.db.append_log(org, seq, envelope, time).await? {
            return Ok(false);
        }
        for effect in effects {
            pasejo_server_core::api::Backend::carry_out(self, effect).await?;
        }
        Ok(true)
    }

    async fn commit_genesis(&self, org: NewOrg<'_>, effects: Vec<Effect>) -> ApiResult<bool> {
        if !self.db.create_org(org).await? {
            return Ok(false);
        }
        for effect in effects {
            pasejo_server_core::api::Backend::carry_out(self, effect).await?;
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_key_files_must_hold_32_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        std::fs::write(
            &path,
            format!("{}\n", pasejo_protocol::encoding::b64(&[1; 32])),
        )
        .unwrap();
        assert!(load_keys(&path).is_ok());
        std::fs::write(&path, pasejo_protocol::encoding::b64(&[1; 16])).unwrap();
        assert!(load_keys(&path).is_err());
        std::fs::write(&path, "not base64!").unwrap();
        assert!(load_keys(&path).is_err());
        assert!(load_keys(&directory.path().join("missing")).is_err());
    }

    #[test]
    fn rate_limits_reset_each_minute() {
        let limiter = RateLimiter::default();
        let address: IpAddr = "192.0.2.1".parse().unwrap();
        assert!(limiter.allow("auth", address, 2, 0));
        assert!(limiter.allow("auth", address, 2, 1));
        assert!(!limiter.allow("auth", address, 2, 2));
        assert!(limiter.allow("other", address, 2, 2));
        assert!(limiter.allow("auth", "192.0.2.2".parse().unwrap(), 2, 2));
        assert!(limiter.allow("auth", address, 2, 60_000));
    }

    #[test]
    fn metrics_render_in_prometheus_text() {
        let metrics = Metrics::default();
        metrics.request(200);
        metrics.request(404);
        metrics.request(404);
        let text = metrics.render();
        assert!(text.contains("pasejo_requests_total{class=\"2xx\"} 1"));
        assert!(text.contains("pasejo_requests_total{class=\"4xx\"} 2"));
        assert!(text.contains("# TYPE pasejo_audit_events_total counter"));
    }
}
