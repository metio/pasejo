// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Whether a store's recipients resist a quantum computer.
//!
//! New stores take post-quantum recipients only, unless the person asks for
//! a classic store explicitly; a command that writes an existing classic
//! store says once that whoever breaks a classic key can decrypt it.

use std::sync::atomic::{AtomicBool, Ordering};

use pasejo_admin::{ClassicExposure, classic_exposure};
use pasejo_protocol::device::{DeviceKind, post_quantum};
use pasejo_protocol::log::OrgState;
use pasejo_store::recipient::{Protection, protection};

use crate::cli::i18n;
use crate::models::password_store::Recipient;
use crate::recipients::read::abbreviate;

/// The first recipient a quantum computer could break, or `None` when every
/// recipient is post-quantum or a plugin recipient whose protection only its
/// plugin knows.
#[must_use]
pub fn first_classic(recipients: &[Recipient]) -> Option<&Recipient> {
    recipients
        .iter()
        .find(|recipient| protection(&recipient.public_key) == Some(Protection::Classic))
}

/// The name of a recipient for a message, or its abbreviated key.
#[must_use]
pub fn label(recipient: &Recipient) -> String {
    if recipient.name.is_empty() {
        abbreviate(&recipient.public_key)
    } else {
        recipient.name.clone()
    }
}

/// Set once the warning was printed, so a command that writes a store more
/// than once warns once.
static WARNED: AtomicBool = AtomicBool::new(false);

/// Warns, at most once per process, that the store `store_name` is
/// encrypted to a classic recipient and how to move it to post-quantum
/// recipients.
pub fn warn_if_classic(store_name: &str, recipients: &[Recipient]) {
    if let Some(classic) = first_classic(recipients)
        && !WARNED.swap(true, Ordering::Relaxed)
    {
        i18n::store_has_classic_recipients(store_name, &label(classic));
    }
}

/// Warns, at most once per process and together with
/// [`warn_if_classic`], that the remote store `store_name` still has a
/// wrapping of its keys that a classic key opens, and how to purge them.
pub fn warn_if_remote_classic(store_name: &str, classic: bool) {
    if classic && !WARNED.swap(true, Ordering::Relaxed) {
        i18n::remote_store_has_classic_wrappings(store_name);
    }
}

/// Refuses the classic device or recovery recipient `recipient` unless the
/// person accepted classic keys with `--allow-classic`; `refusal` words the
/// refusal for the command.
///
/// # Errors
///
/// Fails when `recipient` is classic and `allow_classic` is not set.
pub fn require_post_quantum(
    recipient: &str,
    allow_classic: bool,
    refusal: fn(&str) -> String,
) -> anyhow::Result<()> {
    if allow_classic || post_quantum(DeviceKind::Age, recipient) {
        Ok(())
    } else {
        anyhow::bail!(refusal(&abbreviate(recipient)))
    }
}

/// Warns the admin who changed the organization `org` at most once per
/// process, together with [`warn_if_classic`], what in it still relies on
/// classic keys and how to move it to post-quantum keys.
pub fn warn_if_org_classic(org: &str, state: &OrgState) {
    let Some(exposure) = classic_exposure(state) else {
        return;
    };
    if WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    match exposure {
        ClassicExposure::Keys { count } => i18n::remote_org_classic_keys(org, &count.to_string()),
        ClassicExposure::Admitted => i18n::remote_org_admits_classic_keys(org),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn recipient(public_key: &str, name: &str) -> Recipient {
        Recipient {
            public_key: public_key.to_owned(),
            name: name.to_owned(),
        }
    }

    #[test]
    fn classic_keys_are_found_and_post_quantum_ones_are_not() {
        #[allow(deprecated)] // the classic key under test
        let classic = age::x25519::Identity::generate().to_public().to_string();
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        assert!(first_classic(&[recipient(&post_quantum, "")]).is_none());
        assert_eq!(
            first_classic(&[recipient(&post_quantum, ""), recipient(&classic, "laptop")])
                .map(|found| found.name.as_str()),
            Some("laptop")
        );
    }

    #[test]
    fn a_recipient_is_named_or_abbreviated() {
        let post_quantum = age::pq::Identity::generate().to_public().to_string();
        assert_eq!(label(&recipient(&post_quantum, "phone")), "phone");
        assert!(label(&recipient(&post_quantum, "")).len() < 40);
    }
}
