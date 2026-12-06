// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Management operations through `pasejo-admin`: drafted and checked
//! there, signed with this device's key and sent here.

use pasejo_admin::{Actor, Operation, Refusal, Signed};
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
        match self.change_once(log, policy, client, operation) {
            Err(error) if error.is(ErrorCode::Conflict) => {
                let org = log.state().org;
                *log = self.fetch_log(org, Some(log.clone()), None)?;
                self.change_once(log, policy, client, operation)
            }
            other => other,
        }
    }

    fn change_once(
        &self,
        log: &mut OrgLog,
        policy: &Policy,
        client: ClientFacts,
        operation: &Operation,
    ) -> Result<Changed> {
        let actor = Actor {
            device: self.device.id,
            client,
            now: self.now(),
        };
        let draft = pasejo_admin::draft(log, policy, &actor, operation)?;
        let signature = pasejo_admin::sign(&draft, &*self.device.signer)?;
        let org = log.state().org;
        match pasejo_admin::finish(log, &draft, signature)? {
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
