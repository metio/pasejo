// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The notice that another device of the same person waits for approval.
//!
//! Commands that verify an organization's log anyway look for such devices
//! now and then and name them on standard error, so the person approves a
//! device of their own or learns that somebody else signed in as them. The
//! check never writes to standard output and never fails a command.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use pasejo_protocol::api::{ClientKind, Enrollment};
use pasejo_protocol::log::{Approval, OrgLog};
use pasejo_protocol::{Id, Millis};

use crate::cli::i18n;
use crate::commands::audit::rfc3339;
use crate::models::configuration::ServerRegistration;
use crate::remote::connect::Remote;
use crate::remote::device::DeviceFiles;
use crate::remote::errors::Localize;

/// How long one check holds for an organization, in milliseconds.
pub const PENDING_NOTICE_INTERVAL: Millis = 15 * 60 * 1000;

/// How many devices one notice names; the rest are counted.
const NAMED_DEVICES: usize = 3;

static ENABLED: AtomicBool = AtomicBool::new(false);

/// Lets this process announce pending devices. Off by default, so a
/// process that speaks a protocol never does.
pub fn enable() {
    ENABLED.store(true, Ordering::Relaxed);
}

/// Whether a program of `kind` signed in to `server` announces pending
/// devices: the CLI does for a person, once [`enable`] ran.
pub fn enabled(server: &ServerRegistration, kind: ClientKind) -> bool {
    ENABLED.load(Ordering::Relaxed) && kind == ClientKind::Cli && !server.is_machine()
}

/// Names the pending devices of this device's user in the organization of
/// `log`, unless a check ran within [`PENDING_NOTICE_INTERVAL`].
pub fn announce(remote: &Remote, log: &OrgLog) {
    match own_pending(remote, log) {
        Ok(pending) => print(log, &pending),
        Err(error) => i18n::remote_own_devices_unchecked(&format!("{error:#}")),
    }
}

fn own_pending(remote: &Remote, log: &OrgLog) -> Result<Vec<Enrollment>> {
    let device = remote.client.device.id;
    let org = log.state().org;
    // Only an active device approves or refuses another one.
    if log.state().active_device(device).is_none()
        || !take_turn(&remote.files, org, remote.client.now())?
    {
        return Ok(Vec::new());
    }
    let enrollments = remote.client.enrollments(org).localized()?;
    Ok(pasejo_admin::view::own_pending(
        log.state(),
        device,
        &enrollments,
    ))
}

/// Whether a check of `org` is due at `now`, which this records before the
/// check runs, so that a failing server is not asked again by every
/// command.
fn take_turn(files: &DeviceFiles, org: Id, now: Millis) -> Result<bool> {
    let mut checks = files.notice_checks();
    if !due(&checks, org, now) {
        return Ok(false);
    }
    checks.insert(org, now);
    files.save_notice_checks(&checks)?;
    Ok(true)
}

/// A last check in the future, left by a clock that was set back, counts
/// as none.
fn due(checks: &BTreeMap<Id, Millis>, org: Id, now: Millis) -> bool {
    checks
        .get(&org)
        .and_then(|last| now.checked_sub(*last))
        .is_none_or(|passed| passed >= PENDING_NOTICE_INTERVAL)
}

fn print(log: &OrgLog, pending: &[Enrollment]) {
    let state = log.state();
    // The commands name the organization by its identifier: a person may have
    // registered several, even under one name.
    let org = state.org.to_string();
    let automatic = state.settings.device_approval == Approval::Automatic;
    for enrollment in pending.iter().take(NAMED_DEVICES) {
        let device = &enrollment.device;
        let requested = rfc3339(enrollment.requested);
        let notice = if automatic {
            i18n::remote_own_device_pending_automatic
        } else {
            i18n::remote_own_device_pending
        };
        notice(
            &device.label,
            &state.name,
            &org,
            &requested,
            &device.approval_code(),
            &device.id.to_string(),
        );
    }
    let more = pending.len().saturating_sub(NAMED_DEVICES);
    if more > 0 {
        i18n::remote_own_devices_more(&more.to_string(), &state.name, &org);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_check_is_due_once_per_interval_and_organization() {
        let temp = assert_fs::TempDir::new().unwrap();
        let files = DeviceFiles::at(temp.path().join("device"));
        let (org, other) = (Id([1; 16]), Id([2; 16]));
        let start = 1_800_000_000_000;
        assert!(take_turn(&files, org, start).unwrap());
        assert!(!take_turn(&files, org, start).unwrap());
        assert!(!take_turn(&files, org, start + PENDING_NOTICE_INTERVAL - 1).unwrap());
        assert!(take_turn(&files, other, start).unwrap());
        assert!(take_turn(&files, org, start + PENDING_NOTICE_INTERVAL).unwrap());
        assert!(
            take_turn(&files, org, start).unwrap(),
            "the clock was set back"
        );
    }

    #[test]
    fn an_unreadable_record_of_checks_counts_as_none() {
        let temp = assert_fs::TempDir::new().unwrap();
        let dir = temp.path().join("device");
        let files = DeviceFiles::at(dir.clone());
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("notices.json"), "{ not json").unwrap();
        assert!(take_turn(&files, Id([1; 16]), 5).unwrap());
        assert!(!take_turn(&files, Id([1; 16]), 6).unwrap());
    }

    #[test]
    fn machines_and_other_programs_never_announce() {
        let person = ServerRegistration::default();
        let machine = ServerRegistration {
            workload_token: Some("token".into()),
            ..ServerRegistration::default()
        };
        assert!(!enabled(&person, ClientKind::Cli), "off until enabled");
        enable();
        assert!(enabled(&person, ClientKind::Cli));
        assert!(!enabled(&person, ClientKind::BrowserHost));
        assert!(!enabled(&machine, ClientKind::Cli));
    }
}
