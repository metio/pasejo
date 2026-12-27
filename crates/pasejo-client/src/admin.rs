// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Management operations through `pasejo-admin`: drafted and checked
//! there, signed with this device's key and sent here.

use pasejo_admin::{Actor, Draft, Operation, Refusal, Route, Signed};
use pasejo_protocol::api::{Append, Appended, ErrorCode, Proposal};
use pasejo_protocol::log::OrgLog;
use pasejo_protocol::policy::{ClientFacts, Policy};

use crate::error::{Error, Result};
use crate::transport::Client;

/// What became of a change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Changed {
    /// The server appended the entry.
    Recorded(Appended),
    /// The change waits for a second admin's co-signature.
    Proposed(Proposal),
}

impl Client {
    /// Makes `operation` as this device: checks it against `log`, the
    /// effective `policy` and the log's rules, signs it and appends it, or
    /// proposes it when it needs a second admin. When another entry took
    /// the next sequence number first, the log is refreshed and the
    /// operation drafted and checked again, once. `log` follows every
    /// entry the server accepted.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::Declined`] when a check of `pasejo-admin`
    /// refuses, with [`Error::Refused`] when the log's rules do, and like
    /// any call when the server refuses.
    pub fn change(
        &self,
        log: &mut OrgLog,
        policy: &Policy,
        client: ClientFacts,
        operation: &Operation,
    ) -> Result<Changed> {
        self.retried(log, |log| {
            let draft = self.drafted(log, policy, client, operation)?;
            self.submit(log, &draft)
        })
    }

    /// [`Client::change`] for a change this device makes alone.
    ///
    /// # Errors
    ///
    /// Fails with [`Error::NeedsSecondAdmin`], sending nothing, when the
    /// change would only be proposed, and like [`Client::change`].
    pub(crate) fn record(
        &self,
        log: &mut OrgLog,
        policy: &Policy,
        client: ClientFacts,
        operation: &Operation,
    ) -> Result<Changed> {
        self.retried(log, |log| {
            let draft = self.drafted(log, policy, client, operation)?;
            if draft.route == Route::Propose {
                return Err(Error::NeedsSecondAdmin);
            }
            self.submit(log, &draft)
        })
    }

    /// Runs `attempt`, and once more on a refreshed log when another entry
    /// took the next sequence number first.
    fn retried(
        &self,
        log: &mut OrgLog,
        attempt: impl Fn(&mut OrgLog) -> Result<Changed>,
    ) -> Result<Changed> {
        match attempt(log) {
            Err(error) if error.is(ErrorCode::Conflict) => {
                let org = log.state().org;
                *log = self.fetch_log(org, Some(log.clone()), None)?;
                attempt(log)
            }
            other => other,
        }
    }

    fn drafted(
        &self,
        log: &OrgLog,
        policy: &Policy,
        client: ClientFacts,
        operation: &Operation,
    ) -> Result<Draft> {
        let actor = Actor {
            device: self.device.id,
            client,
            now: self.now(),
        };
        Ok(pasejo_admin::draft(log, policy, &actor, operation)?)
    }

    /// Signs `draft` and appends or proposes it.
    fn submit(&self, log: &mut OrgLog, draft: &Draft) -> Result<Changed> {
        let signature = pasejo_admin::sign(draft, &*self.device.signer)?;
        let org = log.state().org;
        match pasejo_admin::finish(log, draft, signature)? {
            Signed::Append {
                envelope,
                log: extended,
            } => {
                let appended: Appended = self.call(
                    "POST",
                    &format!("/v1/orgs/{org}/log"),
                    &Append { entry: envelope },
                )?;
                *log = *extended;
                Ok(Changed::Recorded(appended))
            }
            Signed::Propose { envelope } => Ok(Changed::Proposed(self.call(
                "POST",
                &format!("/v1/orgs/{org}/log/proposals"),
                &Append { entry: envelope },
            )?)),
        }
    }
}

/// A rejection of the log's rules stays [`Error::Refused`], as for every
/// other change of this device's own; the other checks are
/// [`Error::Declined`].
impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Log(rejection) => Self::refused(rejection),
            refusal => Self::Declined(refusal),
        }
    }
}
