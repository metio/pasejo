// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Joining an organization: enrolling this device, recognizing the
//! organization by its fingerprint, redeeming an invitation and pinning.
//!
//! The organization's log is compared with the fingerprint before anything
//! that cannot be taken back. A server hands the log only to members, their
//! devices and people with an enrollment, so a stranger's device enrolls
//! first and withdraws when the fingerprint differs.

use pasejo_protocol::Id;
use pasejo_protocol::api::{EnrollmentStatus, ErrorCode};
use pasejo_protocol::device::OrgFingerprint;
use pasejo_protocol::log::OrgLog;

use super::{Device, Enrollment, Inner, parse_id};
use crate::error::{InvalidReason, MobileError};
use crate::founding::FoundingRefusal;

const fn mismatch() -> MobileError {
    MobileError::invalid(InvalidReason::FingerprintMismatch)
}

impl Inner {
    /// Joins `org`, redeeming `invitation` when the person is no member.
    ///
    /// The organization is pinned last, because the app takes a pinned one
    /// to mean joined; a join that fails stays retryable. No request follows
    /// the redemption, so a lost answer undoes no finished join.
    fn join(
        &mut self,
        org: &str,
        fingerprint: &str,
        invitation: Option<&str>,
    ) -> Result<Enrollment, MobileError> {
        let (org, fingerprint) = self.joinable(org, fingerprint)?;
        let cached = self.log.is_some();
        let log = self.compared_log(org, &fingerprint)?;
        if let Some(token) = invitation {
            self.redeem(org, &log, token)?;
        }
        self.state.org = Some(org);
        self.state.genesis = Some(log.genesis_hash());
        let device = self.state.device;
        let active = self.keep_log(log).state().active_device(device).is_some();
        if !cached {
            // Reads trust the log in memory since the last unlock. The log
            // of a first join stays in the state alone, as in a restored
            // device, so the next call asks the server.
            self.log = None;
        }
        Ok(Enrollment {
            pending: !active,
            active,
        })
    }

    /// Parses the organization and fingerprint to join, refusing others
    /// than the ones this device joined and any while it founds one: joining
    /// would leave an organization behind that nobody knows about.
    fn joinable(&self, org: &str, fingerprint: &str) -> Result<(Id, OrgFingerprint), MobileError> {
        let org = parse_id(org)?;
        let fingerprint: OrgFingerprint = fingerprint
            .parse()
            .map_err(|_| MobileError::invalid(InvalidReason::NotAFingerprint))?;
        if self.state.founding.is_some() {
            return Err(FoundingRefusal::Waiting.into());
        }
        if self.state.org.is_some_and(|joined| joined != org) {
            return Err(MobileError::invalid(InvalidReason::OtherOrganization));
        }
        if self
            .state
            .genesis
            .is_some_and(|pinned| !fingerprint.matches(&pinned))
        {
            return Err(mismatch());
        }
        Ok((org, fingerprint))
    }

    /// The current log of `org`: on a joined device an extension of the one
    /// it verified last, under the pinned genesis.
    fn joining_log(&mut self, org: Id) -> pasejo_client::Result<OrgLog> {
        match self.state.genesis {
            Some(genesis) => self.pinned_log(org, genesis),
            None => self.client.fetch_log(org, None, None),
        }
    }

    /// The log of `org`, once its genesis matches `fingerprint` and the
    /// organization knows this device.
    fn compared_log(
        &mut self,
        org: Id,
        fingerprint: &OrgFingerprint,
    ) -> Result<OrgLog, MobileError> {
        match self.joining_log(org) {
            Ok(log) => {
                if !fingerprint.matches(&log.genesis_hash()) {
                    return Err(mismatch());
                }
                if !self.resume(&log)? {
                    self.enroll_once(org)?;
                }
                Ok(log)
            }
            Err(error) if error.is(ErrorCode::Forbidden) => self.enroll_first(org, fingerprint),
            Err(error) => self.checked(Err(error)),
        }
    }

    /// Enrolls this device of somebody who is neither a member nor
    /// enrolled, which lets them read the log, and compares it.
    ///
    /// A mismatch withdraws the enrollment, unless a request to join waited
    /// before: the server drops that request with the person's last
    /// enrollment, and the invitation it came from stays spent.
    fn enroll_first(
        &mut self,
        org: Id,
        fingerprint: &OrgFingerprint,
    ) -> Result<OrgLog, MobileError> {
        let me = self.client.me();
        let asked = self.checked(me)?.orgs.iter().any(|known| known.id == org);
        let enrolled = self.client.enroll(org);
        self.checked(enrolled)?;
        let fetched = self.joining_log(org);
        let log = self.checked(fetched)?;
        if fingerprint.matches(&log.genesis_hash()) {
            return Ok(log);
        }
        if !asked {
            // The mismatch is what the person has to know, whether or not
            // the server takes the enrollment back.
            let _ = self.client.refuse_enrollment(org, self.state.device);
        }
        Err(mismatch())
    }

    /// Takes over the identifier of the active device that holds this
    /// installation's keys, as one does that forgot its server and was set
    /// up again with the same keys, and returns whether it found one. The
    /// server identifies a session by its signing key and refuses to enroll
    /// a key an active device holds, so without this such an installation
    /// could not join again.
    fn resume(&mut self, log: &OrgLog) -> Result<bool, MobileError> {
        let user = self.client.user()?;
        let Some(device) = log
            .state()
            .devices_of(user)
            .find(|device| {
                device.signing_key == self.state.signing_key
                    && device.recipient == self.state.recipient
            })
            .map(|device| device.id)
        else {
            return Ok(false);
        };
        self.state.device = device;
        self.client.device.id = device;
        Ok(true)
    }

    /// Enrolls this device in `org` unless the organization already knows
    /// it.
    fn enroll_once(&mut self, org: Id) -> Result<(), MobileError> {
        let known = match self.client.enrollment_status(org) {
            Err(error) if error.is(ErrorCode::NotFound) => Ok(EnrollmentStatus {
                pending: false,
                active: false,
            }),
            other => other,
        };
        let known = self.checked(known)?;
        if known.pending || known.active {
            return Ok(());
        }
        let enrolled = self.client.enroll(org);
        self.checked(enrolled)
    }

    /// Redeems `token` unless `log` lists the person as a member, who has
    /// nothing to redeem and would spend a token meant for somebody else.
    fn redeem(&mut self, org: Id, log: &OrgLog, token: &str) -> Result<(), MobileError> {
        if log.state().members.contains_key(&self.client.user()?) {
            return Ok(());
        }
        let redeemed = match self.client.redeem_invitation(token.trim()) {
            Err(error) if error.is(ErrorCode::NotFound) => {
                return Err(MobileError::invalid(InvalidReason::InvitationUnusable));
            }
            other => other,
        };
        if self.checked(redeemed)? == org {
            Ok(())
        } else {
            Err(MobileError::invalid(
                InvalidReason::InvitationForOtherOrganization,
            ))
        }
    }
}

// UniFFI passes arguments from the foreign side as owned values, and each
// call holds the device lock until it returns.
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
#[uniffi::export]
impl Device {
    /// Joins `org` and enrolls this device unless the organization already
    /// knows it. `genesis` is what an admin showed or managed configuration
    /// supplied to recognize the organization by: its whole genesis hash, or
    /// the printed fingerprint of 40 hexadecimal digits, whose white space
    /// and case do not matter. Either way the whole hash is pinned.
    ///
    /// # Errors
    ///
    /// `Invalid` with `NotAnIdentifier` or `NotAFingerprint` for malformed
    /// input, with `OtherOrganization` once this device joined another one,
    /// and with `FingerprintMismatch` when the organization is not the one
    /// `genesis` names. `Founding` with `Waiting`, before anything is sent,
    /// while this device founds an organization. Otherwise when the server
    /// refuses or cannot be reached.
    ///
    /// No failure pins anything. After a mismatch this device is enrolled
    /// only if it was before the call, if the server did not take the new
    /// enrollment back, or if the person's request to join waited already,
    /// which withdrawing would delete. After any other failure it may be
    /// enrolled, and calling again goes on from there.
    pub fn join(&self, org: String, genesis: String) -> Result<Enrollment, MobileError> {
        self.lock_inner().join(&org, &genesis, None)
    }

    /// Joins `org` as [`Device::join`] does and redeems `invitation`, the
    /// token an admin created for it, which asks the organization to take
    /// this device's user as a member. A member's token is not sent.
    ///
    /// The token is redeemed last, after the organization matched
    /// `genesis`. When the answer is lost, the same call with the same token
    /// is safe: the server repeats its answer to the person who redeemed it
    /// while the request to join waits.
    ///
    /// # Errors
    ///
    /// `Invalid` with `InvitationUnusable` for a token that is unknown,
    /// expired, revoked or used by somebody else, and `Plan` when the
    /// organization's plan takes no more members; neither spends the token.
    /// `Invalid` with `InvitationForOtherOrganization` for a token of
    /// another organization, which is spent then and leaves a request to
    /// join that one. After these this device waits for approval in `org`
    /// without having joined it: the app calls again with another token, or
    /// [`Device::join`] to go on without one. And like [`Device::join`],
    /// whose mismatch never sends the token.
    pub fn join_with_invitation(
        &self,
        org: String,
        genesis: String,
        invitation: String,
    ) -> Result<Enrollment, MobileError> {
        self.lock_inner().join(&org, &genesis, Some(&invitation))
    }

    /// Whether the organization approved this device yet.
    ///
    /// # Errors
    ///
    /// Fails before [`Device::join`] and when the server refuses.
    pub fn enrollment(&self) -> Result<Enrollment, MobileError> {
        let inner = self.lock_inner();
        let (org, _) = inner.org()?;
        let status = inner.client.enrollment_status(org)?;
        Ok(Enrollment {
            pending: status.pending,
            active: status.active,
        })
    }
}
