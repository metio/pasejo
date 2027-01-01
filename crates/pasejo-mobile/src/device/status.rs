// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What an app shows about its server and organization without asking the
//! server.

use pasejo_protocol::device::org_fingerprint;

use super::{Device, Inner};

/// What this device holds about its server, its session and its
/// organization.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ServerStatus {
    /// The server's address.
    pub server: String,
    /// This device's identifier.
    pub device: String,
    /// The fingerprint an approver compares before approving this device.
    pub fingerprint: String,
    /// The end of the stored session in the server's time, in milliseconds
    /// since the Unix epoch, also once it has passed, and `None` without a
    /// stored session. A time in the future does not prove an open session,
    /// because the server can end it earlier.
    pub session_ends: Option<u64>,
    /// The organization this device pinned.
    pub organization: Option<OrgStatus>,
}

/// The organization a device pinned.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct OrgStatus {
    /// The organization's identifier, as [`Device::join`] takes it.
    pub org: String,
    /// What the organization's log says. `None` until this device read the
    /// log, and while the log it holds does not replay in this release or
    /// is not the one it pinned.
    pub verified: Option<VerifiedOrg>,
}

/// What a log checked against the pinned genesis and organization says.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedOrg {
    pub name: String,
    /// The organization's fingerprint, as admins show it to people who join.
    pub fingerprint: String,
    /// Whether the last log this device holds lists it as active. `false`
    /// covers a device that waits for approval as well as a revoked one.
    ///
    /// After a revocation the server refuses the next fetch as
    /// `NotSignedIn`, which drops the session and keeps the log, so this
    /// stays `true` until somebody signs in again and a refresh succeeds.
    /// A person removed from the organization gets no log any more, so it
    /// then stays `true` for good; [`Device::enrollment`] asks the server.
    pub active: bool,
}

impl Inner {
    fn status(&self) -> ServerStatus {
        let organization = self.org().ok().map(|(org, _)| OrgStatus {
            org: org.to_string(),
            verified: self.held_log().map(|log| VerifiedOrg {
                name: log.state().name.clone(),
                fingerprint: org_fingerprint(&log.genesis_hash()),
                active: log.state().active_device(self.state.device).is_some(),
            }),
        });
        ServerStatus {
            server: self.state.server.clone(),
            device: self.state.device.to_string(),
            fingerprint: self.client.device.fingerprint(),
            session_ends: self.state.session.as_ref().map(|session| session.expires),
            organization,
        }
    }
}

#[uniffi::export]
impl Device {
    /// What this device holds about its server, its session and its
    /// organization. It sends nothing and changes nothing.
    ///
    /// Apps call it off the main thread: it waits for the device's lock,
    /// which a running request holds for up to 30 seconds and an unlock for
    /// several requests, and without a log in memory, as after a restore,
    /// it checks every signature of the stored log.
    #[must_use]
    pub fn status(&self) -> ServerStatus {
        self.lock_inner().status()
    }
}
