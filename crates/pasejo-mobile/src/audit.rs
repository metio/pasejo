// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The audit trails of the organization and of the signed-in account: read
//! page by page, and verified against the server's checkpoints and its
//! audit tree from where the last verification ended.
//!
//! Every call makes its audit requests without holding the device, so
//! autofill and reads go on while a first verification pages through a
//! long chain.

use pasejo_protocol::api::{self, ErrorCode};
use pasejo_protocol::audit::{Chain, Verified};
use pasejo_protocol::checkpoint::AuditEvent;
use pasejo_protocol::encoding::Hash;
use pasejo_protocol::tree::TreePin;
use pasejo_protocol::{Id, Millis};
use serde::{Deserialize, Serialize};

use crate::device::Device;
use crate::error::{AuditRefusal, MobileError};

/// The most events one page holds, as the server serves them.
const PAGE: u32 = 1000;

/// What a verification of one chain accepted, for the next one to start
/// from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditTrust {
    /// The last verified event's sequence number and hash.
    last: Option<(u64, Hash)>,
    /// The last audit tree head and the chain's leaf in it.
    pin: Option<TreePin>,
}

impl From<&Verified> for AuditTrust {
    fn from(verified: &Verified) -> Self {
        Self {
            last: verified.last,
            pin: verified.pin.clone(),
        }
    }
}

/// One event of an audit trail.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuditEventView {
    pub seq: u64,
    /// Milliseconds since the Unix epoch.
    pub time: u64,
    pub actor_user: Option<String>,
    /// The acting user's name, when the server lists the user.
    pub actor_name: Option<String>,
    pub actor_device: Option<String>,
    /// What happened, such as `object.read`.
    pub action: String,
    /// How it ended, such as `ok` or `denied`.
    pub outcome: String,
    pub store: Option<String>,
    pub detail: Option<String>,
}

/// Consecutive events of an audit trail, oldest first.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuditPageView {
    pub events: Vec<AuditEventView>,
    /// The `since` of the next page, or `None` on the last one.
    pub next: Option<u64>,
}

/// What a verification covered.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuditVerification {
    /// Events checked by this run: those after the last verified one.
    pub events: u64,
    /// Checkpoints whose server signature and hash matched.
    pub checkpoints: u64,
    /// Co-signatures by the organization's devices that verified.
    pub cosignatures: u64,
    /// The last verified event, by this run or an earlier one.
    pub last_seq: Option<u64>,
    /// The latest head of the server's audit tree, or `None` while it has
    /// signed none.
    pub tree: Option<u64>,
    /// The event of this trail that tree head vouches for, or `None`
    /// while the trail is younger than it.
    pub anchored_seq: Option<u64>,
}

impl From<&Verified> for AuditVerification {
    fn from(verified: &Verified) -> Self {
        Self {
            events: verified.events as u64,
            checkpoints: verified.checkpoints as u64,
            cosignatures: verified.cosignatures as u64,
            last_seq: verified.last.map(|(seq, _)| seq),
            tree: verified.tree,
            anchored_seq: verified.leaf.as_ref().map(|leaf| leaf.seq),
        }
    }
}

/// A period in which the organization allowed offline reads, whose reads
/// reach its audit trail only when a device reports them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct OfflineReadPeriod {
    /// Milliseconds since the Unix epoch.
    pub from: u64,
    /// `None` while offline reads are still allowed.
    pub until: Option<u64>,
}

impl From<(Millis, Option<Millis>)> for OfflineReadPeriod {
    fn from((from, until): (Millis, Option<Millis>)) -> Self {
        Self { from, until }
    }
}

/// Converts the error of an audit request: a refusal of the audit routes
/// says why the server serves no trail.
pub fn audit_error(error: pasejo_client::Error) -> MobileError {
    let refusal = match error.code() {
        Some(ErrorCode::Forbidden) => AuditRefusal::NotPermitted,
        Some(ErrorCode::Unavailable | ErrorCode::NotFound) => AuditRefusal::NotOffered,
        _ => return error.into(),
    };
    MobileError::Audit { refusal }
}

fn event_view(event: AuditEvent, name: &impl Fn(Id) -> Option<String>) -> AuditEventView {
    AuditEventView {
        seq: event.seq,
        time: event.time,
        actor_name: event.actor_user.and_then(name),
        actor_user: event.actor_user.map(|id| id.to_string()),
        actor_device: event.actor_device.map(|id| id.to_string()),
        action: event.action,
        outcome: event.outcome,
        store: event.store.map(|id| id.to_string()),
        detail: event.detail,
    }
}

fn page_view(page: api::AuditPage, name: impl Fn(Id) -> Option<String>) -> AuditPageView {
    AuditPageView {
        events: page
            .events
            .into_iter()
            .map(|event| event_view(event, &name))
            .collect(),
        next: page.next,
    }
}

fn page_size(limit: u32) -> u64 {
    limit.clamp(1, PAGE).into()
}

#[uniffi::export]
impl Device {
    /// Up to `limit` (at most 1000) events of the organization's audit
    /// trail after `since`, 0 for the first page. The server records the
    /// read in the trail itself. The page is not verified;
    /// [`Device::verify_org_audit`] checks the trail.
    ///
    /// # Errors
    ///
    /// `Audit` for a person who is neither an admin nor an auditor and for
    /// a server without audit trails; fails before joining and like every
    /// call otherwise.
    pub fn org_audit_page(&self, since: u64, limit: u32) -> Result<AuditPageView, MobileError> {
        let org = self.joined()?;
        let client = self.detached();
        let result = client
            .audit_page(org, since, page_size(limit))
            .and_then(|page| Ok((page, client.users(org)?)));
        let (page, users) = self.audited(&client, result)?;
        Ok(page_view(page, |id| {
            users
                .iter()
                .find(|user| user.id == id)
                .map(|user| user.name.clone())
        }))
    }

    /// Up to `limit` (at most 1000) events of the signed-in account's own
    /// audit trail after `since`: its sign-ins and what else it did outside
    /// organizations.
    ///
    /// # Errors
    ///
    /// `Audit` for a server without audit trails, and like every call
    /// otherwise.
    pub fn account_audit_page(&self, since: u64, limit: u32) -> Result<AuditPageView, MobileError> {
        let client = self.detached();
        let result = client
            .account_audit_page(since, page_size(limit))
            .and_then(|page| Ok((page, client.me()?)));
        let (page, me) = self.audited(&client, result)?;
        Ok(page_view(page, |id| {
            (id == me.user).then(|| me.name.clone())
        }))
    }

    /// Verifies the organization's audit trail after the last verified
    /// event: the chain of events, the checkpoints the server signed and
    /// devices co-signed, and the trail's place in the server's audit
    /// tree. What it accepted becomes part of [`Device::state`], which the
    /// app saves, and the next verification holds the server to it. A
    /// failed verification changes nothing.
    ///
    /// # Errors
    ///
    /// `AuditFailed` when a check fails, `Audit` and the rest like
    /// [`Device::org_audit_page`].
    pub fn verify_org_audit(&self) -> Result<AuditVerification, MobileError> {
        let server_key = self.checkpoint_key()?;
        let log = self.verified_log()?;
        let org = log.state().org;
        self.verify_chain(Chain::Org(org), |client, trust| {
            client.verify_audit(org, &server_key, Some(&log), trust.last, trust.pin.as_ref())
        })
    }

    /// Verifies the signed-in account's own audit trail as
    /// [`Device::verify_org_audit`] does the organization's.
    ///
    /// # Errors
    ///
    /// `AuditFailed` when a check fails, `NotSignedIn` without a session,
    /// and like [`Device::account_audit_page`].
    pub fn verify_account_audit(&self) -> Result<AuditVerification, MobileError> {
        let server_key = self.checkpoint_key()?;
        let user = self
            .detached()
            .session()
            .and_then(|session| session.user)
            .ok_or(MobileError::NotSignedIn)?;
        self.verify_chain(Chain::Account(user), |client, trust| {
            client.verify_account_audit(user, &server_key, trust.last, trust.pin.as_ref())
        })
    }

    /// When the organization allowed offline reads, oldest first, for the
    /// app to show beside the trail: a read made offline appears there only
    /// once its device reported it.
    ///
    /// # Errors
    ///
    /// Fails before joining, when the server refuses, and when the log does
    /// not verify.
    pub fn offline_read_periods(&self) -> Result<Vec<OfflineReadPeriod>, MobileError> {
        self.administer(|_, log, _, _| {
            Ok(log
                .offline_read_periods()
                .into_iter()
                .map(OfflineReadPeriod::from)
                .collect())
        })
    }
}

impl Device {
    /// Runs `verify` from the trust point of `chain` and keeps what it
    /// accepted.
    fn verify_chain(
        &self,
        chain: Chain,
        verify: impl FnOnce(&pasejo_client::Client, &AuditTrust) -> pasejo_client::Result<Verified>,
    ) -> Result<AuditVerification, MobileError> {
        let name = chain.name();
        let trust = self.audit_trust(&name);
        let client = self.detached();
        let verified = self.audited(&client, verify(&client, &trust))?;
        self.advance_audit_trust(name, &trust, AuditTrust::from(&verified));
        Ok(AuditVerification::from(&verified))
    }
}

#[cfg(test)]
mod tests {
    use pasejo_client::Error;
    use pasejo_protocol::audit::{Failure, FailureKind};

    use super::*;
    use crate::error::AuditFailure;

    fn answer(status: u16, code: Option<ErrorCode>) -> MobileError {
        audit_error(Error::Api {
            status,
            code,
            message: "no".into(),
            current_version: None,
            policy: None,
        })
    }

    #[test]
    fn refusals_of_the_audit_routes_say_why() {
        let refused = |refusal| MobileError::Audit { refusal };
        assert_eq!(
            answer(403, Some(ErrorCode::Forbidden)),
            refused(AuditRefusal::NotPermitted)
        );
        for (status, code) in [(503, ErrorCode::Unavailable), (404, ErrorCode::NotFound)] {
            assert_eq!(
                answer(status, Some(code)),
                refused(AuditRefusal::NotOffered)
            );
        }
        // An outage in front of the server names no code.
        assert!(matches!(answer(503, None), MobileError::Refused { .. }));
        assert_eq!(
            answer(401, Some(ErrorCode::Unauthorized)),
            MobileError::NotSignedIn
        );
    }

    #[test]
    fn an_outage_and_a_failed_verification_stay_apart() {
        assert_eq!(
            audit_error(Error::Transport("down".into())),
            MobileError::Network {
                reason: "down".into()
            }
        );
        for (kind, failure) in [
            (FailureKind::Checkpoint, AuditFailure::Checkpoint),
            (FailureKind::Cosignature, AuditFailure::Cosignature),
            (FailureKind::Chain, AuditFailure::Chain),
            (FailureKind::Tree, AuditFailure::Tree),
        ] {
            assert_eq!(
                audit_error(Error::Audit(Failure {
                    kind,
                    message: "broken".into()
                })),
                MobileError::AuditFailed {
                    failure,
                    reason: "broken".into()
                }
            );
        }
    }

    #[test]
    fn pages_hold_between_one_and_a_thousand_events() {
        assert_eq!(page_size(0), 1);
        assert_eq!(page_size(50), 50);
        assert_eq!(page_size(u32::MAX), 1000);
    }

    #[test]
    fn a_trust_point_survives_its_serialization() {
        let trust = AuditTrust {
            last: Some((7, Hash::of(b"seven"))),
            pin: Some(TreePin {
                tree: 2,
                digest: Hash::of(b"tree"),
                leaf: Some((6, Hash::of(b"six"))),
            }),
        };
        let json = serde_json::to_string(&trust).unwrap();
        assert_eq!(serde_json::from_str::<AuditTrust>(&json).unwrap(), trust);
    }
}
