// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What the attestation of a device waiting for approval proves about its
//! keys, worded for the person who approves it.

use pasejo_protocol::attestation::evidence::{
    AttestedKeys, BootReport, BootStanding, InvalidReason, Report,
};
use pasejo_protocol::attestation::requirement::Requirement;
use pasejo_protocol::attestation::{Anchors, SecurityLevel};
use pasejo_protocol::device::DeviceRecord;
use pasejo_protocol::log::OrgLog;

use crate::cli::i18n;

/// Prints what the attestation of `device` proves at this moment, each line
/// behind `indent`.
pub fn print(log: &OrgLog, device: &DeviceRecord, indent: &str) {
    let report = of(log, device, crate::remote::attestation::now());
    for line in lines(&report) {
        println!("{indent}{line}");
    }
}

/// The report on `device` at `now` (seconds since the Unix epoch), against
/// the bundled anchors and the boot keys the organization lists.
fn of(log: &OrgLog, device: &DeviceRecord, now: u64) -> Report {
    Report::of(
        device,
        &Requirement::of_organization(log.state()),
        &Anchors::bundled(),
        now,
    )
}

fn lines(report: &Report) -> Vec<String> {
    let mut lines = vec![i18n::remote_attestation(evidence(report))];
    if let Report::Phone { boots, .. } = report {
        if boots.len() > 1 {
            lines.push(i18n::remote_attestation_boots_differ());
        }
        lines.extend(boots.iter().map(boot_line));
        lines.push(i18n::remote_attestation_limit());
    }
    lines
}

const fn evidence(report: &Report) -> &'static str {
    match report {
        Report::None => "none",
        Report::Exempt => "exempt",
        Report::Invalid { reason } => match reason {
            InvalidReason::Expired => "expired",
            InvalidReason::Revoked => "revoked",
            InvalidReason::UnknownRoot => "unknown-root",
            InvalidReason::Broken => "broken",
        },
        Report::Foreign => "foreign",
        Report::Unbound => "unbound",
        Report::Phone { security, .. } => match security {
            SecurityLevel::Software => "software",
            SecurityLevel::TrustedEnvironment => "trusted-environment",
            SecurityLevel::StrongBox => "strong-box",
        },
        Report::Yubikey => "yubikey",
    }
}

fn boot_line(boot: &BootReport) -> String {
    let keys = match boot.keys {
        AttestedKeys::Both => "both",
        AttestedKeys::Signing => "signing",
        AttestedKeys::Agreement => "agreement",
    };
    let standing = match boot.standing {
        BootStanding::Manufacturer => "manufacturer",
        BootStanding::Listed => "listed",
        BootStanding::Unlisted => "unlisted",
        BootStanding::Untrusted if boot.locked == Some(true) => "unverified",
        BootStanding::Untrusted => "unlocked",
        BootStanding::Unreported => "unreported",
    };
    i18n::remote_attestation_boot(keys, standing, boot.boot_key.as_deref().unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use pasejo_protocol::attestation::BootState;

    use super::*;

    fn boot(
        keys: AttestedKeys,
        standing: BootStanding,
        root: Option<(BootState, bool)>,
    ) -> BootReport {
        BootReport {
            keys,
            standing,
            state: root.map(|(state, _)| state),
            locked: root.map(|(_, locked)| locked),
            boot_key: root.map(|_| "09".repeat(32)),
        }
    }

    fn phone(security: SecurityLevel, boots: Vec<BootReport>) -> String {
        i18n::init_for_tests();
        lines(&Report::Phone { security, boots }).join("\n")
    }

    #[test]
    fn every_report_without_a_phone_is_one_distinct_line() {
        i18n::init_for_tests();
        let reports = [
            Report::None,
            Report::Exempt,
            Report::Invalid {
                reason: InvalidReason::Expired,
            },
            Report::Invalid {
                reason: InvalidReason::Revoked,
            },
            Report::Invalid {
                reason: InvalidReason::UnknownRoot,
            },
            Report::Invalid {
                reason: InvalidReason::Broken,
            },
            Report::Foreign,
            Report::Unbound,
            Report::Yubikey,
        ];
        let texts: std::collections::BTreeSet<String> = reports
            .iter()
            .map(|report| {
                let lines = lines(report);
                assert_eq!(lines.len(), 1, "{lines:?}");
                lines[0].clone()
            })
            .collect();
        assert_eq!(texts.len(), reports.len(), "{texts:?}");
        assert!(texts.iter().any(|text| text.contains("YubiKey")));
        assert!(
            lines(&reports[2])[0].contains("not verified"),
            "{:?}",
            lines(&reports[2])
        );
    }

    #[test]
    fn a_boot_is_named_with_its_key_and_its_standing() {
        let key = "09".repeat(32);
        for (standing, root, expected) in [
            (
                BootStanding::Manufacturer,
                (BootState::Verified, true),
                "signed by the manufacturer",
            ),
            (
                BootStanding::Listed,
                (BootState::SelfSigned, true),
                "The organization lists its boot key",
            ),
            (
                BootStanding::Unlisted,
                (BootState::SelfSigned, true),
                "The organization does not list its boot key",
            ),
            (
                BootStanding::Untrusted,
                (BootState::SelfSigned, false),
                "the bootloader is unlocked",
            ),
            (
                BootStanding::Untrusted,
                (BootState::Failed, true),
                "did not pass its verification",
            ),
        ] {
            let text = phone(
                SecurityLevel::TrustedEnvironment,
                vec![boot(AttestedKeys::Both, standing, Some(root))],
            );
            assert!(text.contains(expected), "{text}");
            assert!(text.contains(&key), "{text}");
            assert!(text.contains("not what runs on it now"), "{text}");
            assert!(!text.contains("two phones"), "{text}");
        }
    }

    #[test]
    fn an_unreported_boot_never_reads_as_unlocked() {
        let text = phone(
            SecurityLevel::Software,
            vec![boot(AttestedKeys::Both, BootStanding::Unreported, None)],
        );
        assert!(text.contains("reports no boot"), "{text}");
        assert!(!text.contains("unlocked"), "{text}");
        assert!(text.contains("generated in software"), "{text}");
    }

    #[test]
    fn different_boots_are_named_per_key_with_a_warning() {
        let text = phone(
            SecurityLevel::StrongBox,
            vec![
                boot(
                    AttestedKeys::Signing,
                    BootStanding::Manufacturer,
                    Some((BootState::Verified, true)),
                ),
                boot(
                    AttestedKeys::Agreement,
                    BootStanding::Untrusted,
                    Some((BootState::Unverified, false)),
                ),
            ],
        );
        for part in [
            "two phones",
            "reported by the signing key: the bootloader is locked",
            "reported by the X25519 key: the bootloader is unlocked",
        ] {
            assert!(text.contains(part), "{text}");
        }
    }
}
