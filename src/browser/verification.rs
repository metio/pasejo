// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! User verification for passkey operations of the browser host.
//!
//! The host sets the UV flag only after the operating system verified the
//! person for this one operation, in a dialog that belongs to the system:
//! `LocalAuthentication` on macOS, Windows Hello on Windows and a polkit
//! authentication agent on Linux. Nothing else counts as verification: the
//! extension's word, a pinentry dialog and an unlocked identity do not.

use std::fmt::Debug;
use std::sync::Mutex;

use serde::Deserialize;

/// The relying party's `userVerification` value, as the extension passes
/// it on. A request that names none asks for no verification, which is how
/// a host without verification has always answered.
#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Requirement {
    Required,
    Preferred,
    #[default]
    Discouraged,
}

/// What the operating system answered for one verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Verified,
    /// The person, or the system, dismissed the dialog.
    Cancelled,
    /// The person did not pass: a wrong password, an unknown finger, or
    /// too many attempts.
    Failed,
    /// No verification is possible here: no verifier is configured, the
    /// system would grant the request without asking, or the dialog could
    /// not be shown.
    Unavailable,
}

/// Why a passkey operation that needed verification did not get it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Unavailable,
    Cancelled,
    Failed,
}

/// A source of user verification. The host holds one for its lifetime;
/// tests pass a fake.
pub trait UserVerifier: Debug + Send + Sync {
    /// Whether [`Self::verify`] can ask the person on this machine now.
    fn available(&self) -> bool;

    /// Asks the person to verify for the operation `reason` describes and
    /// waits for the answer.
    fn verify(&self, reason: &str) -> Outcome;
}

/// The operating system's verifier.
#[derive(Debug, Default)]
pub struct Platform;

impl UserVerifier for Platform {
    fn available(&self) -> bool {
        platform::available()
    }

    fn verify(&self, reason: &str) -> Outcome {
        platform::verify(reason)
    }
}

/// One dialog at a time: a second request waits until the person answered
/// the first, so two dialogs never stack and neither answer can be taken
/// for the other.
static DIALOG: Mutex<()> = Mutex::new(());

/// Runs the verification `requirement` asks for and answers whether the
/// operation may set the UV flag. `Required` refuses without a verifier;
/// `Preferred` verifies when a verifier is available and goes on without
/// UV otherwise; `Discouraged` asks nothing. A dismissed or failed dialog
/// refuses whatever the requirement.
pub fn verify(
    requirement: Requirement,
    verifier: Option<&dyn UserVerifier>,
    reason: impl FnOnce() -> String,
) -> Result<bool, Refusal> {
    if requirement == Requirement::Discouraged {
        return Ok(false);
    }
    let Some(verifier) = verifier.filter(|verifier| verifier.available()) else {
        return match requirement {
            Requirement::Required => Err(Refusal::Unavailable),
            Requirement::Preferred | Requirement::Discouraged => Ok(false),
        };
    };
    let outcome = {
        let _dialog = DIALOG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        verifier.verify(&reason())
    };
    match outcome {
        Outcome::Verified => Ok(true),
        Outcome::Cancelled => Err(Refusal::Cancelled),
        Outcome::Failed => Err(Refusal::Failed),
        Outcome::Unavailable => match requirement {
            Requirement::Required => Err(Refusal::Unavailable),
            Requirement::Preferred | Requirement::Discouraged => Ok(false),
        },
    }
}

/// The outcome of a `LocalAuthentication` error code (`LAError`).
/// `UserFallback` cannot occur under the device-owner policy, which falls
/// back to the password itself, and counts as a dismissal like the other
/// cancellations; codes this release does not know count as a failure.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
const fn local_authentication_outcome(code: isize) -> Outcome {
    match code {
        // UserCancel, UserFallback, SystemCancel, AppCancel
        -2 | -3 | -4 | -9 => Outcome::Cancelled,
        // PasscodeNotSet, BiometryNotAvailable, BiometryNotEnrolled,
        // InvalidContext, BiometryNotPaired, BiometryDisconnected,
        // InvalidDimensions, CompanionNotAvailable, NotInteractive
        -5 | -6 | -7 | -10 | -12 | -13 | -14 | -11 | -1004 => Outcome::Unavailable,
        // AuthenticationFailed, BiometryLockout and anything else
        _ => Outcome::Failed,
    }
}

/// The outcome of a `UserConsentVerificationResult`.
#[cfg_attr(not(windows), allow(dead_code))]
const fn windows_hello_outcome(result: i32) -> Outcome {
    match result {
        0 => Outcome::Verified,
        6 => Outcome::Cancelled,
        // DeviceNotPresent, NotConfiguredForUser, DisabledByPolicy
        1..=3 => Outcome::Unavailable,
        // DeviceBusy, RetriesExhausted and anything else
        _ => Outcome::Failed,
    }
}

/// The polkit action the host checks. Its defaults must be `auth_self`:
/// polkit then asks the session's user to authenticate on every check.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const POLKIT_ACTION: &str = "wtf.metio.pasejo.verify-user";

/// The start time of a process in clock ticks since boot, field 22 of
/// `/proc/<pid>/stat`, which polkit needs to tell a process from a later one
/// with the same pid. The command name in field 2 may contain spaces and
/// parentheses, so the fields are counted after its last `)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn start_time_of(stat: &str) -> Option<u64> {
    let (_, after_name) = stat.rsplit_once(')')?;
    after_name.split_whitespace().nth(19)?.parse().ok()
}

/// The outcome of polkit's answer to an interactive check: authorized, or
/// the details polkit gives for a refusal. An authentication dialog the
/// person dismissed carries `polkit.dismissed`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn polkit_outcome(
    authorized: bool,
    details: &std::collections::HashMap<String, String>,
) -> Outcome {
    if authorized {
        Outcome::Verified
    } else if details
        .get("polkit.dismissed")
        .is_some_and(|value| value == "true")
    {
        Outcome::Cancelled
    } else {
        Outcome::Failed
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use std::sync::mpsc;

    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSError, NSString};
    use objc2_local_authentication::{LAContext, LAPolicy};

    use super::{Outcome, local_authentication_outcome};

    /// Touch ID, a paired watch, or the account password: the policy falls
    /// back to the password on Macs without biometry.
    const POLICY: LAPolicy = LAPolicy::DeviceOwnerAuthentication;

    pub fn available() -> bool {
        // SAFETY: a fresh context, used on this thread only, and a policy
        // value LocalAuthentication defines.
        unsafe { LAContext::new().canEvaluatePolicy_error(POLICY) }.is_ok()
    }

    pub fn verify(reason: &str) -> Outcome {
        let (sender, receiver) = mpsc::channel();
        let reply = RcBlock::new(move |success: Bool, error: *mut NSError| {
            let outcome = if success.as_bool() {
                Outcome::Verified
            } else {
                // SAFETY: LocalAuthentication passes a valid error or null
                // and keeps it alive for the duration of the reply.
                unsafe { error.as_ref() }.map_or(Outcome::Failed, |error| {
                    local_authentication_outcome(error.code())
                })
            };
            let _ = sender.send(outcome);
        });
        let context = unsafe { LAContext::new() };
        // SAFETY: the reason is a valid string, and the reply block owns
        // everything it captures; LocalAuthentication calls it exactly once
        // on a queue of its own, which the receiver below waits for.
        unsafe {
            context.evaluatePolicy_localizedReason_reply(
                POLICY,
                &NSString::from_str(reason),
                &reply,
            );
        }
        receiver.recv().unwrap_or(Outcome::Failed)
    }
}

#[cfg(windows)]
mod platform {
    use windows::Security::Credentials::UI::{
        UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::core::HSTRING;

    use super::{Outcome, windows_hello_outcome};

    pub fn available() -> bool {
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|operation| operation.join())
            .is_ok_and(|availability| availability == UserConsentVerifierAvailability::Available)
    }

    pub fn verify(reason: &str) -> Outcome {
        UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(reason))
            .and_then(|operation| operation.join())
            .map_or(Outcome::Unavailable, |result| {
                windows_hello_outcome(result.0)
            })
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;

    use zbus::{Connection, Proxy, Variant};

    use super::{Outcome, POLKIT_ACTION, polkit_outcome, start_time_of};

    /// `AllowUserInteraction` of polkit's `CheckAuthorizationFlags`.
    const ALLOW_USER_INTERACTION: u32 = 1;

    /// polkit's `ActionDescription`: identifier, description, message,
    /// vendor name and URL, icon, the three implicit authorizations and
    /// the annotations.
    type ActionDescription = (
        String,
        String,
        String,
        String,
        String,
        String,
        u32,
        u32,
        u32,
        HashMap<String, String>,
    );

    async fn authority(connection: &Connection) -> zbus::Result<Proxy<'_>> {
        Proxy::new(
            connection,
            "org.freedesktop.PolicyKit1",
            "/org/freedesktop/PolicyKit1/Authority",
            "org.freedesktop.PolicyKit1.Authority",
        )
        .await
    }

    async fn listed() -> zbus::Result<bool> {
        let connection = Connection::system().await?;
        let actions: Vec<ActionDescription> = authority(&connection)
            .await?
            .call("EnumerateActions", &("",))
            .await?;
        Ok(actions.iter().any(|action| action.0 == POLKIT_ACTION))
    }

    /// The host calls this and [`verify`] from plain worker threads, never
    /// from a task, so `zbus::block_on` does not nest.
    pub fn available() -> bool {
        zbus::block_on(listed()).unwrap_or(false)
    }

    async fn check(
        authority: &Proxy<'_>,
        flags: u32,
    ) -> zbus::Result<(bool, bool, HashMap<String, String>)> {
        let start_time = std::fs::read_to_string("/proc/self/stat")
            .ok()
            .as_deref()
            .and_then(start_time_of)
            .ok_or_else(|| zbus::Error::Failure("no start time".to_owned()))?;
        let mut details: HashMap<&str, Variant<'_>> = HashMap::new();
        details.insert("pid", Variant::from(std::process::id()));
        details.insert("start-time", Variant::from(start_time));
        let subject = ("unix-process", details);
        authority
            .call(
                "CheckAuthorization",
                &(
                    subject,
                    POLKIT_ACTION,
                    HashMap::<&str, &str>::new(),
                    flags,
                    "",
                ),
            )
            .await
    }

    /// Checks without interaction first: an action the system grants
    /// without asking (a local rule saying `yes`, or a retained
    /// authorization) proves nothing about the person, so it counts as no
    /// verifier. Only an action that needs a challenge is then checked with
    /// interaction, so an authorization means the person authenticated.
    pub fn verify(_reason: &str) -> Outcome {
        let asked = async {
            let connection = Connection::system().await?;
            let authority = authority(&connection).await?;
            let (authorized, challenge, _) = check(&authority, 0).await?;
            if authorized || !challenge {
                return Ok(Outcome::Unavailable);
            }
            let (authorized, _, details) = check(&authority, ALLOW_USER_INTERACTION).await?;
            zbus::Result::Ok(polkit_outcome(authorized, &details))
        };
        zbus::block_on(asked).unwrap_or(Outcome::Unavailable)
    }
}

#[cfg(not(any(target_os = "macos", windows, target_os = "linux")))]
mod platform {
    use super::Outcome;

    pub const fn available() -> bool {
        false
    }

    pub const fn verify(_reason: &str) -> Outcome {
        Outcome::Unavailable
    }
}

/// A verifier that answers what it is told, for the host's tests.
#[cfg(test)]
pub mod fake {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::{Outcome, UserVerifier};

    #[derive(Debug)]
    pub struct Fake {
        pub available: bool,
        pub outcome: Outcome,
        pub asked: AtomicUsize,
    }

    impl Fake {
        pub const fn new(available: bool, outcome: Outcome) -> Self {
            Self {
                available,
                outcome,
                asked: AtomicUsize::new(0),
            }
        }
    }

    impl UserVerifier for Fake {
        fn available(&self) -> bool {
            self.available
        }

        fn verify(&self, _reason: &str) -> Outcome {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.outcome
        }
    }

    impl Fake {
        pub fn asked(&self) -> usize {
            self.asked.load(Ordering::SeqCst)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    use super::fake::Fake;
    use super::*;

    fn run(requirement: Requirement, verifier: &Fake) -> Result<bool, Refusal> {
        verify(requirement, Some(verifier), || "reason".to_owned())
    }

    #[test]
    fn a_requirement_defaults_to_discouraged() {
        #[derive(Deserialize)]
        struct Request {
            #[serde(default)]
            user_verification: Requirement,
        }
        let parsed: Request = serde_json::from_str("{}").unwrap();
        assert_eq!(parsed.user_verification, Requirement::Discouraged);
        let parsed: Request = serde_json::from_str(r#"{"user_verification": "required"}"#).unwrap();
        assert_eq!(parsed.user_verification, Requirement::Required);
        assert!(serde_json::from_str::<Request>(r#"{"user_verification": "always"}"#).is_err());
    }

    #[test]
    fn a_verified_person_sets_uv_when_verification_is_required_or_preferred() {
        for requirement in [Requirement::Required, Requirement::Preferred] {
            let verifier = Fake::new(true, Outcome::Verified);
            assert_eq!(run(requirement, &verifier), Ok(true));
            assert_eq!(verifier.asked.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn discouraged_verification_asks_nothing() {
        let verifier = Fake::new(true, Outcome::Verified);
        assert_eq!(run(Requirement::Discouraged, &verifier), Ok(false));
        assert_eq!(verifier.asked.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_cancelled_or_failed_dialog_refuses_whatever_the_requirement() {
        for requirement in [Requirement::Required, Requirement::Preferred] {
            let verifier = Fake::new(true, Outcome::Cancelled);
            assert_eq!(run(requirement, &verifier), Err(Refusal::Cancelled));
            let verifier = Fake::new(true, Outcome::Failed);
            assert_eq!(run(requirement, &verifier), Err(Refusal::Failed));
        }
    }

    #[test]
    fn required_verification_without_a_verifier_is_refused() {
        let verifier = Fake::new(false, Outcome::Verified);
        assert_eq!(
            run(Requirement::Required, &verifier),
            Err(Refusal::Unavailable)
        );
        assert_eq!(verifier.asked.load(Ordering::SeqCst), 0);
        assert_eq!(
            verify(Requirement::Required, None, || unreachable!()),
            Err(Refusal::Unavailable)
        );
        let verifier = Fake::new(true, Outcome::Unavailable);
        assert_eq!(
            run(Requirement::Required, &verifier),
            Err(Refusal::Unavailable)
        );
    }

    #[test]
    fn preferred_verification_without_a_verifier_goes_on_without_uv() {
        let verifier = Fake::new(false, Outcome::Verified);
        assert_eq!(run(Requirement::Preferred, &verifier), Ok(false));
        assert_eq!(
            verify(Requirement::Preferred, None, || unreachable!()),
            Ok(false)
        );
        let verifier = Fake::new(true, Outcome::Unavailable);
        assert_eq!(run(Requirement::Preferred, &verifier), Ok(false));
    }

    #[test]
    fn local_authentication_codes_map_to_outcomes() {
        assert_eq!(local_authentication_outcome(-2), Outcome::Cancelled);
        assert_eq!(local_authentication_outcome(-4), Outcome::Cancelled);
        assert_eq!(local_authentication_outcome(-9), Outcome::Cancelled);
        assert_eq!(local_authentication_outcome(-1), Outcome::Failed);
        assert_eq!(local_authentication_outcome(-8), Outcome::Failed);
        assert_eq!(local_authentication_outcome(-5), Outcome::Unavailable);
        assert_eq!(local_authentication_outcome(-1004), Outcome::Unavailable);
        assert_eq!(local_authentication_outcome(-999), Outcome::Failed);
    }

    #[test]
    fn windows_hello_results_map_to_outcomes() {
        assert_eq!(windows_hello_outcome(0), Outcome::Verified);
        assert_eq!(windows_hello_outcome(6), Outcome::Cancelled);
        assert_eq!(windows_hello_outcome(2), Outcome::Unavailable);
        assert_eq!(windows_hello_outcome(5), Outcome::Failed);
        assert_eq!(windows_hello_outcome(4), Outcome::Failed);
        assert_eq!(windows_hello_outcome(42), Outcome::Failed);
    }

    #[test]
    fn the_start_time_is_field_22_counted_after_the_command_name() {
        let stat = "4242 (we(ird) name) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 \
                    987654 1000 50 18446744073709551615";
        assert_eq!(start_time_of(stat), Some(987_654));
        assert_eq!(start_time_of("4242 (short) S 1"), None);
        assert_eq!(start_time_of("no name"), None);
    }

    #[test]
    fn polkit_answers_map_to_outcomes() {
        let mut details = HashMap::new();
        assert_eq!(polkit_outcome(true, &details), Outcome::Verified);
        assert_eq!(polkit_outcome(false, &details), Outcome::Failed);
        details.insert("polkit.dismissed".to_owned(), "true".to_owned());
        assert_eq!(polkit_outcome(false, &details), Outcome::Cancelled);
    }
}
