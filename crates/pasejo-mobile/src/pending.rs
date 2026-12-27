// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The pending devices of the phone's own person: naming them, reading the
//! link a new device shows as a QR code, and refusing one nobody
//! recognizes. Approving one is [`crate::OrgChange::ApproveDevice`].

use pasejo_protocol::device::ApprovalLink as Link;

use crate::admin::{AdminRefusal, PendingDevice, pending_device};
use crate::device::{Device, parse_id};
use crate::error::MobileError;

/// What the QR code of a new device carries.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ApprovalLink {
    pub org: String,
    pub device: String,
    pub fingerprint: String,
}

/// Reads the text of a new device's QR code. The app shows the device it
/// names and passes the whole text as the fingerprint of
/// [`crate::OrgChange::ApproveDevice`], which compares it.
///
/// # Errors
///
/// `Admin` with `InvalidApprovalLink` for any other text.
#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
pub fn parse_approval_link(text: String) -> Result<ApprovalLink, MobileError> {
    let link: Link = text
        .trim()
        .parse()
        .map_err(|_| AdminRefusal::InvalidApprovalLink)?;
    Ok(ApprovalLink {
        org: link.org.to_string(),
        device: link.device.to_string(),
        fingerprint: link.fingerprint,
    })
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// The other devices of this phone's person that wait for approval,
    /// from the freshly verified log. Empty while the phone itself is not
    /// active.
    ///
    /// # Errors
    ///
    /// Fails like [`Device::admin_view`].
    pub fn own_pending_devices(&self) -> Result<Vec<PendingDevice>, MobileError> {
        self.administer(|client, log, _, _| {
            let state = log.state();
            let enrollments = client.enrollments(state.org)?;
            let now = client.now();
            Ok(
                pasejo_admin::view::own_pending(state, client.device.id, &enrollments)
                    .iter()
                    .map(|enrollment| pending_device(state, enrollment, now))
                    .collect(),
            )
        })
    }

    /// Refuses the pending device `device`, so nobody approves it: one of
    /// this phone's person, or any as an admin or approver.
    ///
    /// # Errors
    ///
    /// `Admin` with `NotPending` when no such device waits, `Refused` when
    /// it belongs to somebody else, and like [`Device::admin_view`].
    pub fn refuse_device(&self, device: String) -> Result<(), MobileError> {
        let id = parse_id(&device)?;
        self.administer(|client, log, _, _| client.refuse_enrollment(log.state().org, id))
            .map_err(|error| match error {
                MobileError::NotFound => AdminRefusal::NotPending { device }.into(),
                error => error,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_whole_approval_link_parses() {
        let (org, device, print) = ("0a".repeat(16), "0b".repeat(16), "0c".repeat(20));
        let text = format!("pasejo-approve:1:{org}:{device}:{print}");
        assert_eq!(
            parse_approval_link(format!(" {text}\n")),
            Ok(ApprovalLink {
                org,
                device,
                fingerprint: print
            })
        );
        for other in ["", "https://example.com", &text[..text.len() - 1]] {
            assert_eq!(
                parse_approval_link(other.to_owned()),
                Err(AdminRefusal::InvalidApprovalLink.into())
            );
        }
    }
}
