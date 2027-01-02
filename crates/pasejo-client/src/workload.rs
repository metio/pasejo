// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Workload tokens printed by a command.
//!
//! A machine that obtains its workload token from a program (an OAuth
//! client-credentials grant, a CI provider's OIDC endpoint, `gcloud auth
//! print-identity-token`) names that program and its arguments. The program
//! runs without a shell, with stdin closed and stderr passed through, and
//! the token is its trimmed standard output.

use std::io::Read;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

/// How long a token command may run before it is killed.
pub const DEFAULT_TOKEN_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// The most output a token command may print; anything beyond is ignored.
const MAX_OUTPUT: u64 = 1024 * 1024;

/// The environment variable that tells a token command which audience the
/// token must carry.
pub const AUDIENCE_VARIABLE: &str = "PASEJO_WORKLOAD_AUDIENCE";

const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Why a token command gave no token.
#[derive(Debug, thiserror::Error)]
pub enum TokenCommandError {
    /// The command names no program.
    #[error("the workload token command is empty")]
    NoProgram,
    /// The program could not be started.
    #[error("cannot start the workload token command {program}: {source}")]
    Spawn {
        program: String,
        source: std::io::Error,
    },
    /// The program exited unsuccessfully.
    #[error("the workload token command {program} failed with {status}")]
    Failed { program: String, status: ExitStatus },
    /// The program ran longer than allowed and was killed.
    #[error("the workload token command {program} did not finish within {} seconds", timeout.as_secs())]
    TimedOut { program: String, timeout: Duration },
    /// The program printed nothing but whitespace.
    #[error("the workload token command {program} printed no token")]
    Empty { program: String },
    /// The program printed something that is not UTF-8.
    #[error("the workload token command {program} printed something that is not text")]
    NotText { program: String },
}

impl TokenCommandError {
    /// The program the command names, empty for [`Self::NoProgram`].
    #[must_use]
    pub fn program(&self) -> &str {
        match self {
            Self::NoProgram => "",
            Self::Spawn { program, .. }
            | Self::Failed { program, .. }
            | Self::TimedOut { program, .. }
            | Self::Empty { program }
            | Self::NotText { program } => program,
        }
    }
}

/// Runs `command` (the program, then its arguments) and returns the token
/// it prints, killing it after `timeout`.
///
/// The command reads `audience` from [`AUDIENCE_VARIABLE`]. Without one the
/// variable is unset, so a value this process inherited never names the
/// audience of another sign-in.
///
/// # Errors
///
/// Fails when the command names no program, the program cannot be started,
/// exits unsuccessfully, outlives `timeout`, or prints no text.
pub fn run_token_command(
    command: &[String],
    audience: Option<&str>,
    timeout: Duration,
) -> Result<Zeroizing<String>, TokenCommandError> {
    let (program, arguments) = command.split_first().ok_or(TokenCommandError::NoProgram)?;
    let mut process = Command::new(program);
    match audience {
        Some(audience) => process.env(AUDIENCE_VARIABLE, audience),
        None => process.env_remove(AUDIENCE_VARIABLE),
    };
    let mut child = process
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|source| TokenCommandError::Spawn {
            program: program.clone(),
            source,
        })?;
    let deadline = Instant::now() + timeout;
    let (sender, receiver) = mpsc::channel();
    if let Some(stdout) = child.stdout.take() {
        thread::spawn(move || {
            let mut output = Zeroizing::new(Vec::new());
            let result = stdout.take(MAX_OUTPUT).read_to_end(&mut output);
            let _ = sender.send(result.map(|_| output));
        });
    }
    let timed_out = || TokenCommandError::TimedOut {
        program: program.clone(),
        timeout,
    };
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL_INTERVAL),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(timed_out());
            }
            Err(source) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(TokenCommandError::Spawn {
                    program: program.clone(),
                    source,
                });
            }
        }
    };
    if !status.success() {
        return Err(TokenCommandError::Failed {
            program: program.clone(),
            status,
        });
    }
    // A process the program left behind may hold its stdout open, so the
    // output is awaited only until the deadline.
    let output = receiver
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .map_err(|_| timed_out())?
        .map_err(|source| TokenCommandError::Spawn {
            program: program.clone(),
            source,
        })?;
    let text = std::str::from_utf8(&output).map_err(|_| TokenCommandError::NotText {
        program: program.clone(),
    })?;
    let token = text.trim();
    if token.is_empty() {
        return Err(TokenCommandError::Empty {
            program: program.clone(),
        });
    }
    Ok(Zeroizing::new(token.to_owned()))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn sh(script: &str) -> Vec<String> {
        vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
    }

    #[test]
    fn the_token_is_the_trimmed_output() {
        let token = run_token_command(
            &sh("printf '  abc.def \\n'"),
            None,
            DEFAULT_TOKEN_COMMAND_TIMEOUT,
        )
        .unwrap();
        assert_eq!(token.as_str(), "abc.def");
    }

    #[test]
    fn arguments_reach_the_program_without_a_shell() {
        let command = ["printf", "%s", "a b;c"].map(str::to_owned);
        let token = run_token_command(&command, None, DEFAULT_TOKEN_COMMAND_TIMEOUT).unwrap();
        assert_eq!(token.as_str(), "a b;c");
    }

    #[test]
    fn the_command_sees_the_audience_of_its_sign_in() {
        let print = sh(&format!("printf %s \"${{{AUDIENCE_VARIABLE}-unset}}\""));
        for (audience, seen) in [
            (
                Some("https://pasejo.example#key"),
                "https://pasejo.example#key",
            ),
            (None, "unset"),
        ] {
            let token = run_token_command(&print, audience, DEFAULT_TOKEN_COMMAND_TIMEOUT).unwrap();
            assert_eq!(token.as_str(), seen);
        }
    }

    #[test]
    fn an_empty_command_names_no_program() {
        assert!(matches!(
            run_token_command(&[], None, DEFAULT_TOKEN_COMMAND_TIMEOUT),
            Err(TokenCommandError::NoProgram)
        ));
    }

    #[test]
    fn a_missing_program_cannot_start() {
        let command = ["/nonexistent/pasejo-token".to_owned()];
        assert!(matches!(
            run_token_command(&command, None, DEFAULT_TOKEN_COMMAND_TIMEOUT),
            Err(TokenCommandError::Spawn { .. })
        ));
    }

    #[test]
    fn a_failing_program_gives_no_token() {
        assert!(matches!(
            run_token_command(&sh("echo token; exit 3"), None, DEFAULT_TOKEN_COMMAND_TIMEOUT),
            Err(TokenCommandError::Failed { status, .. }) if status.code() == Some(3)
        ));
    }

    #[test]
    fn whitespace_is_no_token() {
        assert!(matches!(
            run_token_command(&sh("printf ' \\n'"), None, DEFAULT_TOKEN_COMMAND_TIMEOUT),
            Err(TokenCommandError::Empty { .. })
        ));
    }

    #[test]
    fn binary_output_is_no_token() {
        assert!(matches!(
            run_token_command(
                &sh("printf '\\377\\376'"),
                None,
                DEFAULT_TOKEN_COMMAND_TIMEOUT
            ),
            Err(TokenCommandError::NotText { .. })
        ));
    }

    #[test]
    fn a_slow_program_is_killed() {
        let started = Instant::now();
        assert!(matches!(
            run_token_command(&sh("sleep 30"), None, Duration::from_millis(200)),
            Err(TokenCommandError::TimedOut { .. })
        ));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_process_left_holding_the_output_runs_into_the_deadline() {
        let started = Instant::now();
        assert!(matches!(
            run_token_command(
                &sh("sleep 30 & echo token"),
                None,
                Duration::from_millis(300)
            ),
            Err(TokenCommandError::TimedOut { .. })
        ));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
