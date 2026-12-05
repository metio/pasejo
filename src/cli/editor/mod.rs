// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Opens a secret in the user's editor.
//!
//! Each concern lives in its own unit fed by explicit inputs: [`command`]
//! turns `$VISUAL` / `$EDITOR` into an invocation, [`location`] lists the
//! directories the file may live in, [`workspace`] owns the file and wipes
//! it, and [`outcome`] decides what the editor's exit and saved bytes mean.
//! `edit_with` composes them, and `spawn` is the only place that starts the
//! editor process.

mod command;
mod location;
mod outcome;
mod workspace;

use std::env;
use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

use anyhow::Context;
use command::{EditorCommand, Invocation, Platform};
pub use outcome::Edit;
use outcome::{Exit, Refusal};
use workspace::{ReadFailure, Workspace};

use crate::cli::{i18n, interrupt};

const SHARED_MEMORY_DIR: &str = "/dev/shm";

/// Opens `initial` in `$VISUAL` / `$EDITOR` and returns the edited text
/// without trailing line breaks, or [`Edit::Unchanged`] when the editor saved
/// it back as it was. The files the editor worked on are overwritten with
/// zeros and removed before this returns, whether the edit succeeded or not.
pub fn edit(initial: &str) -> anyhow::Result<Edit> {
    edit_with(initial, &Settings::from_environment())
}

/// Everything an edit reads from its surroundings.
#[derive(Debug)]
struct Settings {
    visual: Option<OsString>,
    editor: Option<OsString>,
    runtime_dir: Option<OsString>,
    shared_memory: Option<PathBuf>,
    temp_dir: PathBuf,
    /// The directory pasejo was started in, if it still exists.
    caller_directory: Option<PathBuf>,
    platform: Platform,
    /// Whether Ctrl-C, SIGTERM and SIGHUP are caught while the editor runs.
    /// Unit tests leave them alone, since the handler is process-wide.
    shield_signals: bool,
}

impl Settings {
    fn from_environment() -> Self {
        Self {
            visual: env::var_os("VISUAL"),
            editor: env::var_os("EDITOR"),
            runtime_dir: env::var_os("XDG_RUNTIME_DIR"),
            shared_memory: (!cfg!(windows)).then(|| PathBuf::from(SHARED_MEMORY_DIR)),
            temp_dir: env::temp_dir(),
            caller_directory: env::current_dir().ok(),
            platform: Platform::current(),
            shield_signals: true,
        }
    }
}

fn edit_with(initial: &str, settings: &Settings) -> anyhow::Result<Edit> {
    let command = EditorCommand::resolve(
        settings.visual.clone(),
        settings.editor.clone(),
        settings.platform,
        settings.caller_directory.as_deref(),
        Path::is_file,
    );
    let candidates = location::candidates(
        settings.runtime_dir.clone(),
        settings.shared_memory.as_deref(),
        settings.temp_dir.clone(),
    );
    let workspace = Workspace::create(&candidates, initial)?;
    if workspace.is_temporary() {
        i18n::editor_file_in_temp_dir(workspace.directory());
    }
    let invocation = command.invocation(workspace.file(), workspace.directory());
    let (status, interrupted) = if settings.shield_signals {
        shielded(|| spawn(&invocation))
    } else {
        (spawn(&invocation), false)
    };
    let status = status.with_context(|| i18n::error_editor_launch_failed(command.name()))?;
    let refuse = |refusal| anyhow::anyhow!(refusal_message(refusal, command.name()));
    outcome::judge(Exit::of(status), interrupted).map_err(refuse)?;
    let bytes = workspace.read().map_err(|failure| match failure {
        ReadFailure::Refused(refusal) => refuse(refusal),
        ReadFailure::Io(error) => {
            anyhow::Error::new(error).context(i18n::error_editor_file_read_failed(workspace.file()))
        }
    })?;
    outcome::finish(initial, &bytes).map_err(refuse)
}

/// Runs `run` with Ctrl-C, SIGTERM and SIGHUP caught, and reports whether one
/// of them arrived. The editor shares the terminal's process group, so it
/// receives the same signals and handles them itself; pasejo stays alive to
/// wipe the files and leave the secret unchanged. The handler stays
/// installed for the rest of the process, as `ctrlc` cannot remove it.
fn shielded(run: impl FnOnce() -> io::Result<ExitStatus>) -> (io::Result<ExitStatus>, bool) {
    if let Err(error) = interrupt::install() {
        i18n::editor_ctrlc_handler_install_failed(&error);
    }
    interrupt::reset();
    let status = run();
    (status, interrupt::interrupted())
}

/// Starts the editor and waits for it. The editor inherits pasejo's terminal
/// and environment; the file is only ever passed as an argument.
fn spawn(invocation: &Invocation) -> io::Result<ExitStatus> {
    Command::new(&invocation.program)
        .args(&invocation.arguments)
        .current_dir(&invocation.working_directory)
        .status()
}

fn refusal_message(refusal: Refusal, editor: &str) -> String {
    match refusal {
        Refusal::Interrupted => i18n::error_editor_interrupted(editor),
        Refusal::ExitCode(code) => i18n::error_editor_exited_with_status(editor, &code.to_string()),
        Refusal::Signal(signal) => i18n::error_editor_killed_by_signal(editor, &signal.to_string()),
        Refusal::UnknownExit => i18n::error_editor_exited_unsuccessfully(editor),
        Refusal::FileMissing => i18n::error_editor_file_missing(),
        Refusal::FileReplaced => i18n::error_editor_file_replaced(),
        Refusal::NotUtf8 => i18n::error_editor_file_not_utf8(),
        Refusal::Empty => i18n::error_editor_secret_empty(),
    }
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// A sandbox with a runtime directory for the editor's workspace, a
    /// directory for fake editors and a place where they leave notes.
    struct Sandbox {
        root: PathBuf,
    }

    impl Sandbox {
        fn new() -> Self {
            crate::cli::i18n::init_for_tests();
            let root = env::temp_dir().join(format!("pasejo-editor-{}", uuid::Uuid::now_v7()));
            for directory in ["runtime", "bin", "notes"] {
                fs::create_dir_all(root.join(directory)).unwrap();
            }
            Self { root }
        }

        fn runtime(&self) -> PathBuf {
            self.root.join("runtime")
        }

        fn note(&self, name: &str) -> PathBuf {
            self.root.join("notes").join(name)
        }

        fn read_note(&self, name: &str) -> String {
            fs::read_to_string(self.note(name)).unwrap()
        }

        /// Writes an executable `/bin/sh` script named `name`; its body sees
        /// the file as `$1` and the notes directory as `$NOTES`.
        fn editor(&self, name: &str, body: &str) -> PathBuf {
            let path = self.root.join("bin").join(name);
            write_executable(
                &path,
                &format!(
                    "#!/bin/sh\nNOTES='{}'\n{body}\n",
                    self.root.join("notes").display()
                ),
            );
            path
        }

        fn settings(&self, editor: impl Into<OsString>) -> Settings {
            Settings {
                visual: None,
                editor: Some(editor.into()),
                runtime_dir: Some(self.runtime().into_os_string()),
                shared_memory: None,
                temp_dir: self.root.join("temp"),
                caller_directory: Some(self.root.clone()),
                platform: Platform::Unix,
                shield_signals: false,
            }
        }

        fn edit(&self, editor: impl Into<OsString>, initial: &str) -> anyhow::Result<Edit> {
            edit_with(initial, &self.settings(editor))
        }

        fn runtime_is_empty(&self) -> bool {
            fs::read_dir(self.runtime()).unwrap().next().is_none()
        }
    }

    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// Writes an executable script through a child process. A file this
    /// process held open for writing could still be open in a child that
    /// another test forked and has not yet exec'd, and executing it then
    /// fails with `ETXTBSY`.
    fn write_executable(path: &Path, content: &str) {
        use std::io::Write;
        use std::process::Stdio;

        let mut child = Command::new("/bin/sh")
            .args(["-c", "cat > \"$1\" && chmod 755 \"$1\"", "sh"])
            .arg(path)
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(content.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success());
    }

    fn changed(text: &str) -> Edit {
        Edit::Changed(zeroize::Zeroizing::new(text.to_owned()))
    }

    fn error_text(result: anyhow::Result<Edit>) -> String {
        match result {
            Ok(edit) => panic!("the edit should fail, but returned {edit:?}"),
            Err(error) => format!("{error:#}"),
        }
    }

    #[test]
    fn an_editor_writing_in_place_returns_the_new_text() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "printf 'new\\nuser: me\\n' > \"$1\"");
        assert_eq!(sandbox.edit(&editor, "old")?, changed("new\nuser: me"));
        assert!(sandbox.runtime_is_empty());
        Ok(())
    }

    #[test]
    fn the_editor_sees_the_initial_text() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "cat \"$1\" > \"$NOTES/seen\"; echo x > \"$1\"");
        sandbox.edit(&editor, "pw\nline two")?;
        assert_eq!(sandbox.read_note("seen"), "pw\nline two");
        Ok(())
    }

    #[test]
    fn the_editor_starts_in_the_private_directory_of_its_file() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor(
            "ed",
            "pwd -P > \"$NOTES/cwd\"; dirname \"$1\" > \"$NOTES/dir\"; echo x > \"$1\"",
        );
        sandbox.edit(&editor, "old")?;
        let cwd = PathBuf::from(sandbox.read_note("cwd").trim_end());
        let dir = PathBuf::from(sandbox.read_note("dir").trim_end());
        assert_eq!(dir.parent(), Some(sandbox.runtime().as_path()));
        assert_eq!(
            cwd,
            fs::canonicalize(sandbox.runtime())?.join(dir.file_name().unwrap())
        );
        Ok(())
    }

    #[test]
    fn the_editor_starts_when_the_callers_directory_is_gone() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "/bin/pwd -P >/dev/null || exit 101\necho x > \"$1\"");
        let mut settings = sandbox.settings(&editor);
        settings.caller_directory = None;
        assert_eq!(edit_with("old", &settings)?, changed("x"));
        Ok(())
    }

    #[test]
    fn a_rename_save_returns_the_new_text_and_wipes_both_files() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor(
            "ed",
            "ln \"$1\" \"$NOTES/original\"\n\
             printf 'renamed\\n' > \"$1.tmp\"\n\
             mv \"$1.tmp\" \"$1\"\n\
             ln \"$1\" \"$NOTES/saved\"",
        );
        assert_eq!(sandbox.edit(&editor, "original")?, changed("renamed"));
        assert_eq!(fs::read(sandbox.note("original"))?, vec![0; 8]);
        assert_eq!(fs::read(sandbox.note("saved"))?, vec![0; 8]);
        assert!(sandbox.runtime_is_empty());
        Ok(())
    }

    #[test]
    fn swap_and_backup_files_are_wiped_too() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor(
            "ed",
            "d=$(dirname \"$1\")\n\
             cp \"$1\" \"$d/.secret.txt.swp\"; ln \"$d/.secret.txt.swp\" \"$NOTES/swap\"\n\
             cp \"$1\" \"$d/secret.txt~\"\n\
             echo new > \"$1\"",
        );
        sandbox.edit(&editor, "secret")?;
        assert_eq!(fs::read(sandbox.note("swap"))?, vec![0; 6]);
        assert!(sandbox.runtime_is_empty());
        Ok(())
    }

    #[test]
    fn an_editor_deleting_the_file_leaves_the_secret_unchanged() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "ln \"$1\" \"$NOTES/original\"; rm \"$1\"");
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("removed the file"), "{message}");
        assert_eq!(fs::read(sandbox.note("original"))?, vec![0; 6]);
        assert!(sandbox.runtime_is_empty());
        Ok(())
    }

    #[test]
    fn an_editor_replacing_the_file_with_a_symlink_is_refused() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let target = sandbox.note("target");
        fs::write(&target, "unrelated file")?;
        let editor = sandbox.editor(
            "ed",
            &format!("rm \"$1\"; ln -s '{}' \"$1\"", target.display()),
        );
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("not a regular file"), "{message}");
        assert_eq!(fs::read(&target)?, b"unrelated file");
        assert!(sandbox.runtime_is_empty());
        Ok(())
    }

    #[test]
    fn an_editor_replacing_the_file_with_a_directory_is_refused() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "rm \"$1\"; mkdir \"$1\"; touch \"$1/inner\"");
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("not a regular file"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn an_editor_leaving_the_file_empty_is_refused() {
        let sandbox = Sandbox::new();
        for body in [": > \"$1\"", "printf '\\n\\n' > \"$1\""] {
            let editor = sandbox.editor("ed", body);
            let message = error_text(sandbox.edit(&editor, "secret"));
            assert!(message.contains("is empty"), "{body}: {message}");
        }
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn an_editor_saving_without_changes_reports_unchanged() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        assert_eq!(sandbox.edit("true", "secret\nline")?, Edit::Unchanged);
        let editor = sandbox.editor("ed", "printf 'secret\\n' > \"$1\"");
        assert_eq!(sandbox.edit(&editor, "secret")?, Edit::Unchanged);
        Ok(())
    }

    #[test]
    fn an_editor_writing_invalid_utf8_is_refused() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "printf '\\377\\376' > \"$1\"");
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("not valid UTF-8"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn crlf_line_endings_become_lf() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "printf 'a\\r\\nb\\r\\n' > \"$1\"");
        assert_eq!(sandbox.edit(&editor, "x\ny")?, changed("a\nb"));
        Ok(())
    }

    #[test]
    fn a_non_zero_exit_leaves_the_secret_unchanged_and_names_the_status() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "echo changed > \"$1\"; exit 3");
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("exited with status 3"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn an_editor_killed_by_a_signal_leaves_the_secret_unchanged() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "echo changed > \"$1\"; kill -KILL $$");
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("ended by signal 9"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn a_missing_editor_cannot_be_started() {
        let sandbox = Sandbox::new();
        let message = error_text(sandbox.edit(sandbox.root.join("bin/missing"), "secret"));
        assert!(message.contains("Could not start the editor"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn a_non_executable_editor_cannot_be_started() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "echo x > \"$1\"");
        fs::set_permissions(&editor, fs::Permissions::from_mode(0o644)).unwrap();
        let message = error_text(sandbox.edit(&editor, "secret"));
        assert!(message.contains("Could not start the editor"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn a_missing_editor_inside_a_shell_command_names_status_127() {
        let sandbox = Sandbox::new();
        let value = format!("{} --wait", sandbox.root.join("bin/missing").display());
        let message = error_text(sandbox.edit(value, "secret"));
        assert!(message.contains("exited with status 127"), "{message}");
        assert!(sandbox.runtime_is_empty());
    }

    #[test]
    fn an_editor_command_with_arguments_receives_them_before_the_file() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor(
            "ed",
            "printf '%s\\n' \"$@\" > \"$NOTES/args\"\n\
             for last; do :; done\n\
             echo new > \"$last\"",
        );
        let value = format!("{} --wait -t", editor.display());
        assert_eq!(sandbox.edit(value, "old")?, changed("new"));
        let args = sandbox.read_note("args");
        let args: Vec<&str> = args.lines().collect();
        assert_eq!(args.len(), 3, "{args:?}");
        assert_eq!(&args[..2], ["--wait", "-t"]);
        assert!(args[2].ends_with("/secret.txt"), "{args:?}");
        Ok(())
    }

    #[test]
    fn an_editor_path_with_spaces_runs_without_quoting() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let directory = sandbox.root.join("my editors");
        fs::create_dir(&directory)?;
        let editor = directory.join("the editor");
        write_executable(&editor, "#!/bin/sh\necho spaced > \"$1\"\n");
        assert_eq!(sandbox.edit(&editor, "old")?, changed("spaced"));
        Ok(())
    }

    #[test]
    fn a_quoted_editor_path_with_spaces_and_arguments_runs_through_the_shell() -> anyhow::Result<()>
    {
        let sandbox = Sandbox::new();
        let directory = sandbox.root.join("my editors");
        fs::create_dir(&directory)?;
        let editor = directory.join("the editor");
        write_executable(
            &editor,
            "#!/bin/sh\n[ \"$1\" = --flag ] || exit 9\necho quoted > \"$2\"\n",
        );
        let value = format!("'{}' --flag", editor.display());
        assert_eq!(sandbox.edit(value, "old")?, changed("quoted"));
        Ok(())
    }

    #[test]
    fn a_relative_editor_path_resolves_against_the_callers_directory() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        sandbox.editor("ed", "echo relative > \"$1\"");
        assert_eq!(sandbox.edit("./bin/ed", "old")?, changed("relative"));
        Ok(())
    }

    #[test]
    fn visual_wins_over_editor() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let visual = sandbox.editor("vis", "echo visual > \"$1\"");
        let mut settings = sandbox.settings("false");
        settings.visual = Some(visual.into_os_string());
        assert_eq!(edit_with("old", &settings)?, changed("visual"));
        Ok(())
    }

    #[test]
    fn the_file_path_is_not_interpreted_by_the_shell() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let runtime = sandbox.root.join("run $(touch pwned) `touch pwned2`");
        fs::create_dir(&runtime)?;
        let editor = sandbox.editor("ed", "for last; do :; done\necho safe > \"$last\"");
        let mut settings = sandbox.settings(format!("{} --x", editor.display()));
        settings.runtime_dir = Some(runtime.clone().into_os_string());
        assert_eq!(edit_with("old", &settings)?, changed("safe"));
        assert!(!sandbox.root.join("pwned").exists());
        assert!(!sandbox.root.join("pwned2").exists());
        assert!(fs::read_dir(&runtime)?.next().is_none());
        Ok(())
    }

    #[test]
    fn a_broken_runtime_dir_falls_back_to_the_temp_dir_and_cleans_up() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "dirname \"$1\" > \"$NOTES/dir\"; echo x > \"$1\"");
        let temp = sandbox.root.join("temp");
        fs::create_dir(&temp)?;
        let mut settings = sandbox.settings(&editor);
        settings.runtime_dir = Some(sandbox.root.join("missing").into_os_string());
        assert_eq!(edit_with("old", &settings)?, changed("x"));
        assert_eq!(
            PathBuf::from(sandbox.read_note("dir").trim_end()).parent(),
            Some(temp.as_path())
        );
        assert!(fs::read_dir(&temp)?.next().is_none());
        Ok(())
    }

    #[test]
    fn no_usable_directory_fails_before_the_editor_starts() {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "touch \"$NOTES/started\"");
        let mut settings = sandbox.settings(&editor);
        settings.runtime_dir = None;
        settings.temp_dir = sandbox.root.join("missing");
        let message = error_text(edit_with("old", &settings));
        assert!(
            message.contains("Could not create a temporary file"),
            "{message}"
        );
        assert!(!sandbox.note("started").exists());
    }

    #[test]
    fn the_editor_gets_no_variable_naming_the_file() -> anyhow::Result<()> {
        let sandbox = Sandbox::new();
        let editor = sandbox.editor("ed", "env > \"$NOTES/env\"; echo x > \"$1\"");
        sandbox.edit(&editor, "old")?;
        let environment = sandbox.read_note("env");
        assert!(
            !environment.contains("secret.txt"),
            "the environment names the file: {environment}"
        );
        Ok(())
    }
}
