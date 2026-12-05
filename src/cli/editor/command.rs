// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Turns `$VISUAL` / `$EDITOR` into the program and arguments to run.
//!
//! The rules follow git's, so a value that works for `git commit` works here:
//! a value without shell metacharacters names the program, and any other
//! value is a command line that `/bin/sh` runs with the file appended as
//! `"$@"`, which is how `code --wait` or `emacsclient -t` work. The file name
//! is always passed as a separate argument and never becomes part of the
//! command line. A value that names an existing file is run as that program
//! even when it contains spaces. Windows has no `/bin/sh`, so there the value
//! is split on whitespace, with double quotes grouping a program path that
//! contains spaces.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

/// Characters that make git hand an editor value to the shell.
const SHELL_METACHARACTERS: &[char] = &[
    '|', '&', ';', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', ' ', '\t', '\n', '*', '?', '[',
    '#', '~', '=', '%',
];

const SHELL: &str = "/bin/sh";

/// The kind of system an editor command is built for. Both kinds are always
/// compiled, so the rules of each are tested on every platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    Unix,
    Windows,
}

impl Platform {
    pub const fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else {
            Self::Unix
        }
    }

    const fn default_editor(self) -> &'static str {
        match self {
            Self::Unix => "nano",
            Self::Windows => "notepad",
        }
    }
}

/// The editor chosen from the environment.
#[derive(Debug, PartialEq, Eq)]
pub struct EditorCommand {
    /// The value the editor was chosen by, for messages.
    name: String,
    launch: Launch,
}

#[derive(Debug, PartialEq, Eq)]
enum Launch {
    /// A program that receives the file after its fixed arguments.
    Program {
        program: OsString,
        arguments: Vec<OsString>,
    },
    /// A command line for `/bin/sh -c`, which receives the file as `"$@"`.
    Shell(OsString),
}

/// What runs the editor: one program, its arguments with the file last, and
/// the directory it starts in.
#[derive(Debug, PartialEq, Eq)]
pub struct Invocation {
    pub program: OsString,
    pub arguments: Vec<OsString>,
    pub working_directory: PathBuf,
}

impl EditorCommand {
    /// Chooses the editor: a non-blank `$VISUAL` wins over a non-blank
    /// `$EDITOR`, and the platform default applies when neither is set.
    /// `caller_directory` is the directory pasejo was started in, if it still
    /// exists; a relative program path is resolved against it, because the
    /// editor itself starts elsewhere. `is_file` reports whether a path names
    /// an existing file.
    pub fn resolve(
        visual: Option<OsString>,
        editor: Option<OsString>,
        platform: Platform,
        caller_directory: Option<&Path>,
        is_file: impl Fn(&Path) -> bool,
    ) -> Self {
        let value = [visual, editor]
            .into_iter()
            .flatten()
            .find(|value| !value.to_string_lossy().trim().is_empty())
            .unwrap_or_else(|| OsString::from(platform.default_editor()));
        let name = value.to_string_lossy().into_owned();
        let program = |program: &OsStr, arguments: Vec<OsString>| Launch::Program {
            program: resolve_relative(program, caller_directory),
            arguments,
        };
        let names_file =
            is_path(&value) && is_file(Path::new(&resolve_relative(&value, caller_directory)));
        let launch = if names_file {
            program(&value, Vec::new())
        } else {
            match platform {
                Platform::Unix if name.contains(SHELL_METACHARACTERS) => Launch::Shell(value),
                Platform::Unix => program(&value, Vec::new()),
                Platform::Windows => match split_windows(&name) {
                    Some(mut words) if value.to_str().is_some() && !words.is_empty() => {
                        let first = words.remove(0);
                        program(
                            OsStr::new(&first),
                            words.into_iter().map(OsString::from).collect(),
                        )
                    }
                    _ => program(&value, Vec::new()),
                },
            }
        };
        Self { name, launch }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Builds what runs the editor on `file`, starting in
    /// `working_directory`.
    pub fn invocation(&self, file: &Path, working_directory: &Path) -> Invocation {
        let (program, mut arguments) = match &self.launch {
            Launch::Program { program, arguments } => (program.clone(), arguments.clone()),
            Launch::Shell(command_line) => {
                let mut script = command_line.clone();
                script.push(" \"$@\"");
                (
                    OsString::from(SHELL),
                    vec![OsString::from("-c"), script, command_line.clone()],
                )
            }
        };
        arguments.push(file.as_os_str().to_owned());
        Invocation {
            program,
            arguments,
            working_directory: working_directory.to_path_buf(),
        }
    }
}

/// Whether `program` is a path rather than a bare name that the `PATH`
/// lookup resolves.
fn is_path(program: &OsStr) -> bool {
    let path = Path::new(program);
    path.is_absolute()
        || path
            .parent()
            .is_some_and(|parent| !parent.as_os_str().is_empty())
}

/// Joins a relative program path such as `./bin/editor` to the caller's
/// directory. A bare name is left for the `PATH` lookup, and a relative path
/// stays as it is when the caller's directory is gone.
fn resolve_relative(program: &OsStr, caller_directory: Option<&Path>) -> OsString {
    let path = Path::new(program);
    match caller_directory {
        Some(directory) if path.is_relative() && is_path(program) => {
            directory.join(path).into_os_string()
        }
        _ => program.to_owned(),
    }
}

/// Splits a Windows command line on whitespace, with double quotes grouping
/// words that contain spaces. Backslashes stay literal, since they separate
/// path components there. Returns `None` for an unbalanced quote.
fn split_windows(value: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    for character in value.chars() {
        match character {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_with(String::new);
            }
            character if character.is_whitespace() && !quoted => {
                words.extend(word.take());
            }
            character => word.get_or_insert_with(String::new).push(character),
        }
    }
    if quoted {
        return None;
    }
    words.extend(word);
    Some(words)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn no_files(_: &Path) -> bool {
        false
    }

    fn resolve(value: &str, platform: Platform) -> EditorCommand {
        EditorCommand::resolve(None, Some(value.into()), platform, None, no_files)
    }

    fn program(program: &str, arguments: &[&str]) -> Launch {
        Launch::Program {
            program: program.into(),
            arguments: arguments.iter().map(OsString::from).collect(),
        }
    }

    #[test]
    fn visual_wins_over_editor() {
        let command = EditorCommand::resolve(
            Some("vis".into()),
            Some("ed".into()),
            Platform::Unix,
            None,
            no_files,
        );
        assert_eq!(command.launch, program("vis", &[]));
        assert_eq!(command.name(), "vis");
    }

    #[test]
    fn blank_visual_leaves_editor_in_charge() {
        for blank in ["", " ", "\t\n"] {
            let command = EditorCommand::resolve(
                Some(blank.into()),
                Some("ed".into()),
                Platform::Unix,
                None,
                no_files,
            );
            assert_eq!(command.launch, program("ed", &[]), "{blank:?}");
        }
    }

    #[test]
    fn platform_default_applies_without_a_usable_variable() {
        for (visual, editor) in [
            (None, None),
            (Some(OsString::new()), None),
            (None, Some(OsString::from("  "))),
            (Some(OsString::new()), Some(OsString::new())),
        ] {
            assert_eq!(
                EditorCommand::resolve(
                    visual.clone(),
                    editor.clone(),
                    Platform::Unix,
                    None,
                    no_files
                )
                .launch,
                program("nano", &[])
            );
            assert_eq!(
                EditorCommand::resolve(visual, editor, Platform::Windows, None, no_files).launch,
                program("notepad", &[])
            );
        }
    }

    #[test]
    fn plain_names_and_paths_run_directly() {
        for value in [
            "vim",
            "hx",
            "/usr/bin/vim",
            "/opt/helix-25.07/hx",
            "nvim.appimage",
        ] {
            assert_eq!(
                resolve(value, Platform::Unix).launch,
                program(value, &[]),
                "{value}"
            );
        }
    }

    #[test]
    fn values_with_arguments_run_through_the_shell_on_unix() {
        for value in [
            "code --wait",
            "emacsclient -t",
            "vim -u NONE",
            "\"/opt/my editor/ed\" -n",
            "$HOME/bin/ed",
            "~/bin/ed",
            "env TERM=xterm vim",
        ] {
            assert_eq!(
                resolve(value, Platform::Unix).launch,
                Launch::Shell(value.into()),
                "{value}"
            );
        }
    }

    #[test]
    fn a_value_naming_an_existing_file_runs_directly_despite_spaces() {
        let command = EditorCommand::resolve(
            None,
            Some("/opt/my editor/ed".into()),
            Platform::Unix,
            None,
            |path| path == Path::new("/opt/my editor/ed"),
        );
        assert_eq!(command.launch, program("/opt/my editor/ed", &[]));
    }

    #[test]
    fn relative_program_paths_resolve_against_the_callers_directory() {
        let caller = Path::new("/home/user/project");
        let command = EditorCommand::resolve(
            None,
            Some("./bin/ed".into()),
            Platform::Unix,
            Some(caller),
            no_files,
        );
        assert_eq!(
            command.launch,
            program(caller.join("./bin/ed").to_str().unwrap(), &[])
        );

        let command = EditorCommand::resolve(
            None,
            Some("bin/ed".into()),
            Platform::Unix,
            Some(caller),
            no_files,
        );
        assert_eq!(
            command.launch,
            program(caller.join("bin/ed").to_str().unwrap(), &[])
        );
    }

    #[test]
    fn bare_names_are_left_to_the_path_lookup() {
        let command = EditorCommand::resolve(
            None,
            Some("vim".into()),
            Platform::Unix,
            Some(Path::new("/home/user")),
            no_files,
        );
        assert_eq!(command.launch, program("vim", &[]));
    }

    #[test]
    fn relative_program_paths_stay_relative_when_the_callers_directory_is_gone() {
        let command =
            EditorCommand::resolve(None, Some("./ed".into()), Platform::Unix, None, no_files);
        assert_eq!(command.launch, program("./ed", &[]));
    }

    #[test]
    fn an_existing_relative_file_is_checked_against_the_callers_directory() {
        let command = EditorCommand::resolve(
            None,
            Some("my editor".into()),
            Platform::Unix,
            Some(Path::new("/work")),
            |path| path == Path::new("my editor") || path == Path::new("/work").join("my editor"),
        );
        // A bare name is left to the `PATH` lookup, which a file in some
        // directory says nothing about, so it runs through the shell like
        // any other value with a space.
        assert_eq!(command.launch, Launch::Shell("my editor".into()));

        let command = EditorCommand::resolve(
            None,
            Some("./my editor".into()),
            Platform::Unix,
            Some(Path::new("/work")),
            |path| path == Path::new("/work").join("./my editor"),
        );
        assert_eq!(
            command.launch,
            program(
                Path::new("/work").join("./my editor").to_str().unwrap(),
                &[]
            )
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_values_run_directly_on_unix() {
        use std::os::unix::ffi::OsStringExt;

        let value = OsString::from_vec(b"/opt/\xffed".to_vec());
        let command =
            EditorCommand::resolve(None, Some(value.clone()), Platform::Unix, None, no_files);
        assert_eq!(
            command.launch,
            Launch::Program {
                program: value,
                arguments: Vec::new()
            }
        );
    }

    #[test]
    fn windows_values_split_on_whitespace_with_quotes() {
        assert_eq!(
            resolve("code --wait", Platform::Windows).launch,
            program("code", &["--wait"])
        );
        assert_eq!(
            resolve(
                r#""C:\Program Files\Notepad++\notepad++.exe" -multiInst -nosession"#,
                Platform::Windows
            )
            .launch,
            program(
                r"C:\Program Files\Notepad++\notepad++.exe",
                &["-multiInst", "-nosession"]
            )
        );
        assert_eq!(
            resolve(r"C:\Windows\notepad.exe", Platform::Windows).launch,
            program(r"C:\Windows\notepad.exe", &[])
        );
    }

    #[test]
    fn windows_values_with_an_unbalanced_quote_run_as_given() {
        assert_eq!(
            resolve("\"C:\\editor.exe -n", Platform::Windows).launch,
            program("\"C:\\editor.exe -n", &[])
        );
    }

    #[test]
    fn split_windows_handles_quotes_and_runs_of_whitespace() {
        assert_eq!(
            split_windows("  a   b\t\"c d\" \"\" e\"f g\"h "),
            Some(vec![
                "a".into(),
                "b".into(),
                "c d".into(),
                String::new(),
                "ef gh".into()
            ])
        );
        assert_eq!(split_windows("\"open"), None);
        assert_eq!(split_windows(""), Some(Vec::new()));
    }

    #[test]
    fn a_direct_invocation_passes_the_file_as_the_last_argument() {
        let invocation = resolve("vim", Platform::Unix).invocation(
            Path::new("/run/user/1000/p/secret.txt"),
            Path::new("/run/user/1000/p"),
        );
        assert_eq!(
            invocation,
            Invocation {
                program: "vim".into(),
                arguments: vec!["/run/user/1000/p/secret.txt".into()],
                working_directory: "/run/user/1000/p".into(),
            }
        );
    }

    #[test]
    fn a_split_invocation_keeps_the_fixed_arguments_before_the_file() {
        let invocation = resolve("code --wait", Platform::Windows)
            .invocation(Path::new("C:/tmp/p/secret.txt"), Path::new("C:/tmp/p"));
        assert_eq!(invocation.program, OsString::from("code"));
        assert_eq!(
            invocation.arguments,
            vec![OsString::from("--wait"), "C:/tmp/p/secret.txt".into()]
        );
    }

    #[test]
    fn a_shell_invocation_never_puts_the_file_into_the_command_line() {
        let file = Path::new("/tmp/x/$(rm -rf ~)/secret.txt");
        let invocation =
            resolve("code --wait", Platform::Unix).invocation(file, Path::new("/tmp/x"));
        assert_eq!(invocation.program, OsString::from("/bin/sh"));
        assert_eq!(
            invocation.arguments,
            vec![
                OsString::from("-c"),
                "code --wait \"$@\"".into(),
                "code --wait".into(),
                file.as_os_str().to_owned(),
            ]
        );
    }
}
