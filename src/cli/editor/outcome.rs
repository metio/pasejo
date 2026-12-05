// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What an editor session's end means for the secret.

use std::process::ExitStatus;

use zeroize::Zeroizing;

/// How the editor process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Success,
    Code(i32),
    /// Only Unix reports a signal; Windows always has an exit code.
    #[cfg_attr(not(unix), allow(dead_code))]
    Signal(i32),
    /// Neither an exit code nor a signal, which no supported platform reports.
    Unknown,
}

impl Exit {
    pub fn of(status: ExitStatus) -> Self {
        if status.success() {
            return Self::Success;
        }
        if let Some(code) = status.code() {
            return Self::Code(code);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(signal) = status.signal() {
                return Self::Signal(signal);
            }
        }
        Self::Unknown
    }
}

/// Why an edit leaves the secret unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// pasejo received Ctrl-C, SIGTERM or SIGHUP while the editor was open.
    Interrupted,
    ExitCode(i32),
    Signal(i32),
    UnknownExit,
    /// The file is gone after the editor exited.
    FileMissing,
    /// The path no longer names a regular file: a symlink, a directory or a
    /// file swapped in while it was being opened.
    FileReplaced,
    NotUtf8,
    Empty,
}

/// The edited text, or the news that it matches what the editor was given.
#[derive(Debug, PartialEq, Eq)]
pub enum Edit {
    Unchanged,
    Changed(Zeroizing<String>),
}

/// Decides from the editor's exit whether its file is read at all. A signal
/// to pasejo counts more than the editor's exit, because the person asked to
/// stop.
pub const fn judge(exit: Exit, interrupted: bool) -> Result<(), Refusal> {
    if interrupted {
        return Err(Refusal::Interrupted);
    }
    match exit {
        Exit::Success => Ok(()),
        Exit::Code(code) => Err(Refusal::ExitCode(code)),
        Exit::Signal(signal) => Err(Refusal::Signal(signal)),
        Exit::Unknown => Err(Refusal::UnknownExit),
    }
}

/// Turns the bytes the editor saved into the edited text. Trailing line
/// breaks are removed. When `initial` holds no CRLF line ending, every CRLF
/// the editor wrote becomes LF, so an editor that converts line endings does
/// not change every line of the secret; a lone CR stays. An empty result is
/// refused, and a result equal to `initial` without its trailing line breaks
/// is [`Edit::Unchanged`].
pub fn finish(initial: &str, bytes: &[u8]) -> Result<Edit, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::NotUtf8)?;
    let text = trim_line_breaks(text);
    let edited = if !initial.contains("\r\n") && text.contains("\r\n") {
        crlf_to_lf(text)
    } else {
        Zeroizing::new(text.to_owned())
    };
    if edited.is_empty() {
        return Err(Refusal::Empty);
    }
    if edited.as_str() == trim_line_breaks(initial) {
        return Ok(Edit::Unchanged);
    }
    Ok(Edit::Changed(edited))
}

fn trim_line_breaks(text: &str) -> &str {
    text.trim_end_matches(['\n', '\r'])
}

/// Replaces every CRLF with LF. The buffer is sized up front, so no partial
/// copy of the secret is left behind in a reallocated block.
fn crlf_to_lf(text: &str) -> Zeroizing<String> {
    let mut converted = Zeroizing::new(String::with_capacity(text.len()));
    for (index, line) in text.split("\r\n").enumerate() {
        if index > 0 {
            converted.push('\n');
        }
        converted.push_str(line);
    }
    converted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn changed(text: &str) -> Edit {
        Edit::Changed(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn a_successful_exit_reads_the_file() {
        assert_eq!(judge(Exit::Success, false), Ok(()));
    }

    #[test]
    fn a_failed_exit_refuses_with_its_cause() {
        assert_eq!(judge(Exit::Code(1), false), Err(Refusal::ExitCode(1)));
        assert_eq!(judge(Exit::Code(127), false), Err(Refusal::ExitCode(127)));
        assert_eq!(judge(Exit::Signal(9), false), Err(Refusal::Signal(9)));
        assert_eq!(judge(Exit::Unknown, false), Err(Refusal::UnknownExit));
    }

    #[test]
    fn an_interruption_wins_over_any_exit() {
        for exit in [Exit::Success, Exit::Code(1), Exit::Signal(2), Exit::Unknown] {
            assert_eq!(judge(exit, true), Err(Refusal::Interrupted), "{exit:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn exit_statuses_map_to_codes_and_signals() {
        use std::os::unix::process::ExitStatusExt;

        assert_eq!(Exit::of(ExitStatus::from_raw(0)), Exit::Success);
        assert_eq!(Exit::of(ExitStatus::from_raw(3 << 8)), Exit::Code(3));
        assert_eq!(Exit::of(ExitStatus::from_raw(9)), Exit::Signal(9));
        assert_eq!(Exit::of(ExitStatus::from_raw(15)), Exit::Signal(15));
    }

    #[test]
    fn trailing_line_breaks_are_removed() {
        assert_eq!(finish("old", b"new\n"), Ok(changed("new")));
        assert_eq!(finish("old", b"new\r\n\r\n\n"), Ok(changed("new")));
        assert_eq!(finish("old", b"new\r"), Ok(changed("new")));
    }

    #[test]
    fn interior_lines_and_whitespace_are_kept() {
        assert_eq!(
            finish("old", b"  pass word \nuser: me\n\nnotes\t\n"),
            Ok(changed("  pass word \nuser: me\n\nnotes\t"))
        );
    }

    #[test]
    fn crlf_becomes_lf_when_the_initial_text_had_none() {
        assert_eq!(finish("a\nb", b"a\r\nb\r\nc\r\n"), Ok(changed("a\nb\nc")));
        assert_eq!(finish("", b"x\r\ny"), Ok(changed("x\ny")));
    }

    #[test]
    fn crlf_is_kept_when_the_initial_text_used_it() {
        assert_eq!(finish("a\r\nb", b"a\r\nc\r\n"), Ok(changed("a\r\nc")));
    }

    #[test]
    fn a_lone_carriage_return_is_kept() {
        assert_eq!(finish("a", b"b\rc"), Ok(changed("b\rc")));
    }

    #[test]
    fn invalid_utf8_is_refused() {
        assert_eq!(finish("a", &[0xff, 0xfe]), Err(Refusal::NotUtf8));
        assert_eq!(finish("a", b"ok\xc3"), Err(Refusal::NotUtf8));
    }

    #[test]
    fn an_empty_result_is_refused() {
        for bytes in [&b""[..], b"\n", b"\r\n\r\n", b"\n\n\n"] {
            assert_eq!(finish("old", bytes), Err(Refusal::Empty), "{bytes:?}");
            assert_eq!(finish("", bytes), Err(Refusal::Empty), "{bytes:?}");
        }
    }

    #[test]
    fn whitespace_only_is_not_empty() {
        assert_eq!(finish("old", b" \n"), Ok(changed(" ")));
    }

    #[test]
    fn the_initial_text_saved_back_is_unchanged() {
        assert_eq!(
            finish("pw\nuser: me", b"pw\nuser: me\n"),
            Ok(Edit::Unchanged)
        );
        assert_eq!(finish("pw\n", b"pw"), Ok(Edit::Unchanged));
        assert_eq!(finish("pw", b"pw\r\n"), Ok(Edit::Unchanged));
    }

    #[test]
    fn non_ascii_text_survives() {
        assert_eq!(
            finish("x", "pässwörd 🔑\n".as_bytes()),
            Ok(changed("pässwörd 🔑"))
        );
    }
}
