// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Localized messages for what the client reports. The server's own text
//! and the client's diagnostics stay in the error chain below them.

use pasejo_admin::Refusal;
use pasejo_client::Error;
use pasejo_protocol::Rejection;
use pasejo_protocol::api::ErrorCode;
use pasejo_protocol::device::digest_text;

use crate::cli::i18n;

/// The localized message for `error`.
pub fn message(error: &Error) -> String {
    match error {
        Error::Api {
            code: Some(ErrorCode::Policy),
            policy,
            ..
        } => i18n::error_remote_policy(policy.as_deref().unwrap_or("?")),
        Error::Api {
            code: Some(code), ..
        } => match code {
            ErrorCode::Unauthorized | ErrorCode::InvalidProof | ErrorCode::ExpiredToken => {
                i18n::error_remote_session_rejected()
            }
            ErrorCode::Forbidden | ErrorCode::ClassicPasskey => i18n::error_remote_forbidden(),
            ErrorCode::PendingDevice => i18n::error_remote_pending_device(),
            ErrorCode::NotFound | ErrorCode::UnknownOrg | ErrorCode::UnknownStore => {
                i18n::error_remote_not_found()
            }
            ErrorCode::Conflict => i18n::error_remote_conflict(),
            ErrorCode::Rejected => i18n::error_remote_rejected(),
            ErrorCode::RateLimited | ErrorCode::Locked => i18n::error_remote_rate_limited(),
            ErrorCode::TooLarge => i18n::error_remote_too_large(),
            ErrorCode::PlanLimit => i18n::error_remote_plan_limit(),
            ErrorCode::PlanLapsed => i18n::error_remote_plan_lapsed(),
            ErrorCode::PlanLapsedLimit => i18n::error_remote_plan_lapsed_limit(),
            ErrorCode::PlanDisabled => i18n::error_remote_plan_disabled(),
            ErrorCode::AccessDenied => i18n::error_remote_login_denied(),
            ErrorCode::BadRequest | ErrorCode::AuthorizationPending | ErrorCode::SlowDown => {
                i18n::error_remote_bad_request()
            }
            ErrorCode::Unavailable | ErrorCode::Internal | ErrorCode::Policy => {
                i18n::error_remote_server_failed()
            }
        },
        Error::PurgePending(_) => i18n::error_remote_conflict(),
        Error::ConcurrentChange(name) => i18n::error_remote_concurrent_change(name),
        Error::FileStore(refusal) => i18n::error_file_store(refusal),
        Error::Api { code: None, .. } => i18n::error_remote_server_failed(),
        Error::Transport(_) => i18n::error_remote_unreachable(),
        Error::Verification(_) | Error::Audit(_) | Error::Protocol(_) => {
            i18n::error_remote_verification_failed()
        }
        Error::NoSession => i18n::error_remote_no_session(),
        // The CLI's own renewal fails with a localized error.
        Error::Renewal(reason) => reason.to_string(),
        Error::Unavailable(pasejo_client::Unavailable::PasskeysRefused(name)) => {
            i18n::error_passkeys_refused(name)
        }
        Error::Unavailable(pasejo_client::Unavailable::InvalidPasskey(name, reason)) => {
            crate::commands::passkeys::invalid(name, reason)
        }
        Error::Unavailable(pasejo_client::Unavailable::ClassicWrapping)
        | Error::Refused(pasejo_protocol::Rejection::ClassicRecipient) => {
            i18n::error_remote_classic_recipient()
        }
        Error::Unavailable(pasejo_client::Unavailable::RotatingDevice(_)) => {
            i18n::error_remote_rotating_device()
        }
        Error::Unavailable(pasejo_client::Unavailable::RecoveryRecipient(_)) => {
            i18n::error_remote_recovery_recipient()
        }
        Error::Unavailable(_) => i18n::error_remote_unavailable(),
        Error::ServerOutdated => i18n::error_remote_server_outdated(),
        Error::Outdated(_) => i18n::error_remote_outdated(),
        Error::NeedsSecondAdmin => i18n::error_remote_needs_second_admin(),
        Error::Refused(Rejection::UnlistedDevice(digest))
        | Error::Declined(Refusal::UnlistedDevice(digest)) => {
            i18n::error_remote_device_not_listed(&digest_text(digest))
        }
        Error::Refused(Rejection::WorkloadRole) => i18n::error_remote_workload_role(),
        Error::Refused(Rejection::UntrustedDomain(domain)) => {
            i18n::error_remote_untrusted_domain(domain.as_str())
        }
        Error::Refused(Rejection::SpiffeIdInUse) => i18n::error_remote_spiffe_id_in_use(),
        Error::Declined(Refusal::InvalidTrustDomain(typed)) => {
            i18n::error_remote_invalid_trust_domain(typed)
        }
        Error::Declined(Refusal::InvalidSpiffeId(typed)) => {
            i18n::error_remote_invalid_spiffe_id(typed)
        }
        Error::Declined(Refusal::ListedDevice(digest)) => {
            i18n::error_remote_device_listed(&digest_text(digest))
        }
        Error::Declined(Refusal::RevokedDevice(digest)) => {
            i18n::error_remote_device_digest_revoked(&digest_text(digest))
        }
        Error::Declined(Refusal::NotWorkload(_)) => i18n::error_remote_not_workload(),
        Error::Declined(Refusal::UnknownFingerprint(typed)) => {
            i18n::error_remote_unknown_fingerprint(typed)
        }
        Error::Refused(_) | Error::Declined(_) => i18n::error_remote_rejected(),
    }
}

/// Why a device was left out of a store's keys, as
/// [`i18n::remote_device_left_out`] words it.
pub const fn left_out_reason(error: &Error) -> &'static str {
    match error {
        Error::Unavailable(pasejo_client::Unavailable::AgePlugin(_)) => "plugin",
        Error::Unavailable(pasejo_client::Unavailable::ClassicWrapping) => "classic",
        _ => "unusable",
    }
}

/// Turns client results into `anyhow` results carrying a localized
/// message above the client's error.
pub trait Localize<T> {
    /// # Errors
    ///
    /// Passes on the client's error with a localized context.
    fn localized(self) -> anyhow::Result<T>;
}

impl<T> Localize<T> for pasejo_client::Result<T> {
    fn localized(self) -> anyhow::Result<T> {
        self.map_err(localize)
    }
}

/// `error` below its localized message.
pub fn localize(error: Error) -> anyhow::Error {
    match error {
        // A failed renewal is an error of the CLI, which worded it.
        Error::Renewal(reason) => anyhow::Error::from_boxed(reason),
        error => {
            let message = message(&error);
            anyhow::Error::new(error).context(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_maps_to_a_localized_message() {
        i18n::init_for_tests();
        let api = |code| Error::Api {
            status: 400,
            code,
            message: "detail".into(),
            current_version: None,
            policy: None,
        };
        let errors = [
            api(Some(ErrorCode::Forbidden)),
            api(Some(ErrorCode::Conflict)),
            api(None),
            Error::Transport("down".into()),
            Error::Verification("bad".into()),
            Error::Audit(pasejo_protocol::audit::Failure {
                kind: pasejo_protocol::audit::FailureKind::Chain,
                message: "audit chain is broken".into(),
            }),
            Error::NoSession,
            Error::Renewal("no token".into()),
            Error::Unavailable(pasejo_client::Unavailable::StoreWithoutKeys),
            Error::NeedsSecondAdmin,
            Error::Outdated("org.future".into()),
            Error::Refused(pasejo_protocol::Rejection::SecondAdminRequired),
            Error::Unavailable(pasejo_client::Unavailable::PasskeysRefused("x".into())),
            Error::Unavailable(pasejo_client::Unavailable::InvalidPasskey(
                "x".into(),
                pasejo_protocol::passkey::PasskeyError::Key,
            )),
            Error::Refused(pasejo_protocol::Rejection::ClassicRecipient),
            Error::Unavailable(pasejo_client::Unavailable::ClassicWrapping),
            Error::Declined(pasejo_admin::Refusal::Unchanged),
            Error::PurgePending("older entries".into()),
            Error::Refused(Rejection::WorkloadRole),
            Error::ConcurrentChange("db".into()),
            pasejo_client::files::Refusal::NotAStore.into(),
            Error::ServerOutdated,
            Error::Unavailable(pasejo_client::Unavailable::RotatingDevice("x".into())),
            Error::Unavailable(pasejo_client::Unavailable::RecoveryRecipient("x".into())),
        ];
        for error in errors {
            let text = message(&error);
            assert!(!text.contains("No localization"), "{text}");
        }
        for (error, english) in [
            (Error::ServerOutdated, "upgrade pasejo-server"),
            (
                Error::Unavailable(pasejo_client::Unavailable::RotatingDevice("x".into())),
                "pasejo server keys",
            ),
            (
                Error::Unavailable(pasejo_client::Unavailable::RecoveryRecipient("x".into())),
                "pasejo org recovery set",
            ),
        ] {
            assert!(message(&error).contains(english), "{}", message(&error));
        }
        for (missing, reason) in [
            (pasejo_client::Unavailable::AgePlugin("x".into()), "plugin"),
            (pasejo_client::Unavailable::ClassicWrapping, "classic"),
            (
                pasejo_client::Unavailable::UnsupportedRecipient("x".into()),
                "unusable",
            ),
        ] {
            assert_eq!(left_out_reason(&missing.into()), reason);
        }
        let refused = Error::Api {
            status: 403,
            code: Some(ErrorCode::Policy),
            message: "detail".into(),
            current_version: None,
            policy: Some("export_allowed".into()),
        };
        assert!(
            message(&refused).contains("export_allowed"),
            "{}",
            message(&refused)
        );
        for (code, english) in [
            (ErrorCode::PlanLimit, "plan allows no more"),
            (ErrorCode::PlanLapsed, "subscription lapsed"),
            (ErrorCode::PlanDisabled, "is disabled"),
            (ErrorCode::PlanLapsedLimit, "used up"),
        ] {
            let error = Error::Api {
                status: 402,
                code: Some(code),
                message: "detail".into(),
                current_version: None,
                policy: None,
            };
            assert!(message(&error).contains(english), "{}", message(&error));
        }
        let digest = pasejo_protocol::Hash::of(b"device");
        for error in [
            Error::Refused(Rejection::UnlistedDevice(digest)),
            Error::Declined(Refusal::UnlistedDevice(digest)),
        ] {
            let text = message(&error);
            assert!(text.contains(&digest_text(&digest)), "{text}");
        }
        for (error, english) in [
            (
                Error::Refused(Rejection::UntrustedDomain("example.org".parse().unwrap())),
                "org workload trust example.org",
            ),
            (Error::Refused(Rejection::SpiffeIdInUse), "another machine"),
            (
                Error::Declined(Refusal::InvalidTrustDomain("Example".into())),
                "'Example'",
            ),
            (
                Error::Declined(Refusal::InvalidSpiffeId("example".into())),
                "'example'",
            ),
            (
                Error::Declined(Refusal::ListedDevice(digest)),
                digest_text(&digest).as_str(),
            ),
            (
                Error::Declined(Refusal::RevokedDevice(digest)),
                "was revoked",
            ),
            (
                Error::Declined(Refusal::NotWorkload(pasejo_protocol::Id([1; 16]))),
                "not recorded as a machine",
            ),
            (
                Error::Declined(Refusal::UnknownFingerprint("abcd".into())),
                "'abcd'",
            ),
        ] {
            assert!(message(&error).contains(english), "{}", message(&error));
        }
        let worded = anyhow::anyhow!("cause").context("worded");
        let renewal = Err::<(), _>(Error::Renewal(worded.into()))
            .localized()
            .unwrap_err();
        assert_eq!(format!("{renewal:#}"), "worded: cause");
        let chained = Err::<(), _>(Error::Verification("index hash".into()))
            .localized()
            .unwrap_err();
        assert!(format!("{chained:#}").contains("index hash"));
    }
}
