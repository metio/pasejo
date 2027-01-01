// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Founding an organization from the app.
//!
//! It takes two steps, because the answer to the founding request can be
//! lost after the server stored the organization. The first step keeps the
//! signed genesis in the device's state and sends nothing; the second sends
//! exactly that genesis, and can be repeated until it is known whether the
//! server holds the organization.

use pasejo_client::Error;
use pasejo_protocol::api::{self, ErrorCode};
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{OrgLog, Settings};
use pasejo_protocol::request::MAX_SKEW_MILLIS;
use pasejo_protocol::rules::MAX_ENTRY_SKEW;
use pasejo_protocol::{Id, Millis, Rejection};
use serde::{Deserialize, Serialize};

use super::{Device, Inner, OrgInfo};
use crate::error::{InvalidReason, MobileError};
use crate::founding::{Founding, FoundingRefusal, FoundingRequestState};

/// How far ahead of this phone's clock a genesis may be dated. A server
/// takes entries dated up to [`MAX_ENTRY_SKEW`] ahead of its own clock, and
/// no entry is dated before the genesis, so an organization whose genesis
/// is dated further ahead takes no entries until the time comes. Request
/// proofs keep this phone within [`MAX_SKEW_MILLIS`] of the server.
const GENESIS_LEEWAY: Millis = MAX_ENTRY_SKEW - MAX_SKEW_MILLIS;

/// An organization between [`Device::begin_founding`] and the
/// [`Device::finish_founding`] that settles it. It holds no secret.
#[derive(Serialize, Deserialize)]
pub(super) struct PendingFounding {
    org: Id,
    name: String,
    /// The user the genesis names as founder. Nobody else can send it.
    founder: Id,
    genesis: Envelope,
    /// Whether the genesis certainly never left this phone: set by this
    /// process's begin and cleared by the first request. A restored
    /// founding may have been sent after the app last saved its state.
    #[serde(skip)]
    unsent: bool,
}

impl PendingFounding {
    /// The log that starts with the kept genesis.
    fn log(&self) -> Result<OrgLog, MobileError> {
        OrgLog::genesis(self.genesis.clone()).map_err(|error| Error::from(error).into())
    }
}

/// Whether `error` refuses the founding for good, so the request stored
/// nothing and repeating it unchanged would be refused again. An ended
/// session, a wrong clock and a rate limit pass, and after an unknown
/// outcome the server may hold the organization.
const fn refuses_founding(error: &Error) -> bool {
    !error.outcome_unknown()
        && !matches!(
            error.code(),
            None | Some(ErrorCode::Unauthorized | ErrorCode::InvalidProof | ErrorCode::RateLimited)
        )
}

impl Inner {
    /// Refuses to go on with a founding another user began.
    fn own_founding(&self, founding: &PendingFounding) -> Result<(), MobileError> {
        if self.client.user()? == founding.founder {
            Ok(())
        } else {
            Err(FoundingRefusal::OtherAccount.into())
        }
    }

    /// Takes the organization `log` describes, which this device founded,
    /// as the joined one.
    fn adopt(&mut self, log: OrgLog) -> OrgInfo {
        self.state.founding = None;
        self.state.org = Some(log.state().org);
        self.state.genesis = Some(log.genesis_hash());
        let info = self.org_info(&log);
        self.keep_log(log);
        info
    }
}

// UniFFI passes arguments from the foreign side as owned values, and each
// call holds the device lock until it returns.
#[allow(clippy::needless_pass_by_value, clippy::significant_drop_tightening)]
#[uniffi::export]
impl Device {
    /// Prepares the organization `name` with this device as its founder's
    /// first device, and answers the name of the founding that now waits
    /// for [`Device::finish_founding`]. Nothing is sent.
    ///
    /// The founding is part of [`Device::state`], which the app saves before
    /// it calls [`Device::finish_founding`]. Its genesis carries this
    /// device's record, so [`Device::declare_tier`] and [`Device::attest`]
    /// come before this call.
    ///
    /// A founding that was never sent is replaced, which is how a person
    /// changes the name. One that may have been sent stays as it is, and
    /// this call answers its name rather than `name`; that includes every
    /// founding of a restored device.
    ///
    /// # Errors
    ///
    /// `Invalid` with `OtherOrganization` once this device joined an
    /// organization and with `OrganizationName` for a name that is empty or
    /// longer than 200 bytes; `NotSignedIn` without a session; and
    /// `Founding` with `OtherAccount` while the founding of another user
    /// waits.
    pub fn begin_founding(&self, name: String) -> Result<String, MobileError> {
        let mut inner = self.lock_inner();
        if inner.state.org.is_some() {
            return Err(MobileError::invalid(InvalidReason::OtherOrganization));
        }
        let founder = inner.client.user()?;
        if let Some(waiting) = &inner.state.founding {
            inner.own_founding(waiting)?;
            if !waiting.unsent {
                return Ok(waiting.name.clone());
            }
        }
        let org = Id::random();
        let name = name.trim().to_owned();
        let genesis = inner.client.org_genesis(org, &name, Settings::default())?;
        OrgLog::genesis(genesis.clone()).map_err(|error| match error {
            Rejection::InvalidName => MobileError::invalid(InvalidReason::OrganizationName),
            error => Error::from(error).into(),
        })?;
        inner.state.founding = Some(PendingFounding {
            org,
            name: name.clone(),
            founder,
            genesis,
            unsent: true,
        });
        Ok(name)
    }

    /// The name of the organization whose founding waits for
    /// [`Device::finish_founding`]. While one waits, this device joins no
    /// other organization; forgetting the server gives the founding up.
    #[must_use]
    pub fn pending_founding(&self) -> Option<String> {
        self.lock_inner()
            .state
            .founding
            .as_ref()
            .map(|founding| founding.name.clone())
    }

    /// Founds the organization [`Device::begin_founding`] prepared and
    /// joins it. The server decides whether the signed-in account may found
    /// one: through its `[orgs]` configuration, an operator's founding
    /// grant, or a subscription.
    ///
    /// Repeating the call is safe and founds no second organization: when
    /// an earlier request arrived and only its answer was lost, this device
    /// takes the organization the server holds. After an error,
    /// [`Device::pending_founding`] tells whether the founding still waits.
    /// It does unless the server refused it for good or the phone's clock
    /// was set back.
    ///
    /// # Errors
    ///
    /// `Founding` with `NoFounding` when none waits, with `OtherAccount`,
    /// before anything is sent, when another user is signed in than the one
    /// who began it, and with `ClockSetBack` when the genesis is dated in
    /// this phone's future, after which the app begins again; `Refused`,
    /// `Plan` or `Policy` when the server does not let the account found the
    /// organization; `Network` when an answer did not arrive; `NotSignedIn`
    /// without a session the server accepts; and `Verification` when the
    /// server holds another organization under the identifier.
    pub fn finish_founding(&self) -> Result<OrgInfo, MobileError> {
        let mut inner = self.lock_inner();
        let founding = inner
            .state
            .founding
            .as_ref()
            .ok_or(FoundingRefusal::NoFounding)?;
        inner.own_founding(founding)?;
        let (org, genesis) = (founding.org, founding.genesis.clone());
        let log = founding.log()?;
        let pin = log.genesis_hash();
        match inner.client.fetch_log(org, None, Some(pin)) {
            Ok(held) => return Ok(inner.adopt(held)),
            Err(error) if error.is(ErrorCode::UnknownOrg) => {}
            Err(error) => return inner.checked(Err(error)),
        }
        if log.state().last_time > inner.client.now().saturating_add(GENESIS_LEEWAY) {
            inner.state.founding = None;
            return Err(FoundingRefusal::ClockSetBack.into());
        }
        if let Some(founding) = &mut inner.state.founding {
            founding.unsent = false;
        }
        let refused = match inner.client.found_org(&genesis) {
            Ok(()) => return Ok(inner.adopt(log)),
            Err(error @ Error::Transport(_)) => return inner.checked(Err(error)),
            Err(error) => error,
        };
        // A server that stored the genesis before refuses it in other ways
        // than `conflict`: at the account's limit of organizations, or once
        // its founding grant is gone. Only the log tells.
        match inner.client.fetch_log(org, None, Some(pin)) {
            Ok(held) => return Ok(inner.adopt(held)),
            Err(error @ Error::Verification(_)) => return inner.checked(Err(error)),
            Err(error) if error.is(ErrorCode::UnknownOrg) && refuses_founding(&refused) => {
                inner.state.founding = None;
            }
            Err(_) => {}
        }
        inner.checked(Err(refused))
    }

    /// What the server says about the signed-in account founding an
    /// organization: whether it may now, and where its request to the
    /// operator stands on servers that take requests.
    ///
    /// # Errors
    ///
    /// `NotSignedIn` without a session the server accepts.
    pub fn founding(&self) -> Result<Founding, MobileError> {
        let mut inner = self.lock_inner();
        let me = inner.client.me();
        let me = inner.checked(me)?;
        Ok(Founding::from(&me))
    }

    /// Asks the operator to let the signed-in account found organizations,
    /// with an optional short note, and answers where the request stands.
    /// A request that waits already, or an account granted founding since,
    /// answers its state rather than an error, so asking twice is harmless.
    ///
    /// # Errors
    ///
    /// `Founding` with `NoteTooLong` or `NoteControlCharacter` for a note
    /// the server would refuse, before anything is sent, and with
    /// `NoRequests` from a server that takes no requests.
    pub fn request_founding(
        &self,
        note: Option<String>,
    ) -> Result<FoundingRequestState, MobileError> {
        let note = api::founding_note(note.as_deref()).map_err(FoundingRefusal::from)?;
        let mut inner = self.lock_inner();
        match inner.client.request_founding(note.as_deref()) {
            Ok(status) => Ok(status.into()),
            Err(pasejo_client::Error::Api {
                code: Some(ErrorCode::Conflict),
                ..
            }) => {
                let me = inner.client.me();
                let founding = Founding::from(&inner.checked(me)?);
                founding
                    .request
                    .ok_or_else(|| FoundingRefusal::NoRequests.into())
            }
            // A server without the route answers 404 with no error body.
            Err(pasejo_client::Error::Api { status: 404, .. }) => {
                Err(FoundingRefusal::NoRequests.into())
            }
            Err(error) => inner.checked(Err(error)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_coded_lasting_refusal_ends_a_founding() {
        let api = |code: Option<ErrorCode>, status| Error::Api {
            status,
            code,
            message: String::new(),
            current_version: None,
            policy: None,
        };
        let coded = |code: ErrorCode| api(Some(code), code.status());
        for code in [
            ErrorCode::Forbidden,
            ErrorCode::PlanLimit,
            ErrorCode::Conflict,
            ErrorCode::Policy,
            ErrorCode::Rejected,
            ErrorCode::BadRequest,
        ] {
            assert!(refuses_founding(&coded(code)), "{code:?}");
        }
        for error in [
            coded(ErrorCode::Unauthorized),
            coded(ErrorCode::InvalidProof),
            coded(ErrorCode::RateLimited),
            coded(ErrorCode::Unavailable),
            coded(ErrorCode::Internal),
            api(None, 403),
            api(None, 502),
            Error::Transport("reset".into()),
            Error::Verification("no JSON".into()),
            Error::NoSession,
        ] {
            assert!(!refuses_founding(&error), "{error}");
        }
    }
}
