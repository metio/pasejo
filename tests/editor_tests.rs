// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Runs the built binary through `secret edit` and `secret add --multiline`
//! with fake editors, one per way an editor session can end.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use assert_cmd::Command as AssertCommand;
use common::{StoreScaffold, pasejo, write_executable};
use predicates::prelude::*;

/// A store holding `alice` = `original` plus directories for the editor's
/// workspace, fake editors and the notes they leave.
struct World {
    scaffold: StoreScaffold,
}

impl World {
    fn new() -> Self {
        let scaffold = StoreScaffold::new()
            .store("test")
            .identity()
            .recipient()
            .secret("alice", "original\nuser: alice");
        for directory in ["runtime", "bin", "notes"] {
            fs::create_dir_all(scaffold.path().join(directory)).unwrap();
        }
        Self { scaffold }
    }

    fn runtime(&self) -> PathBuf {
        self.scaffold.path().join("runtime")
    }

    fn note(&self, name: &str) -> PathBuf {
        self.scaffold.path().join("notes").join(name)
    }

    /// Writes an executable `/bin/sh` script; its body sees the file as `$1`
    /// and the notes directory as `$NOTES`.
    fn editor(&self, name: &str, body: &str) -> PathBuf {
        let path = self.scaffold.path().join("bin").join(name);
        write_executable(
            &path,
            &format!("#!/bin/sh\nNOTES='{}'\n{body}\n", self.note("").display()),
        );
        path
    }

    /// `pasejo <args>` with `editor` as `$EDITOR` and the private runtime
    /// directory as `$XDG_RUNTIME_DIR`.
    fn with_editor(&self, editor: impl AsRef<std::ffi::OsStr>, args: &[&str]) -> AssertCommand {
        let mut command = pasejo(&self.scaffold.config);
        command
            .args(args)
            .env("EDITOR", editor)
            .env_remove("VISUAL")
            .env("XDG_RUNTIME_DIR", self.runtime());
        command
    }

    fn edit(&self, editor: impl AsRef<std::ffi::OsStr>) -> AssertCommand {
        self.with_editor(editor, &["secret", "edit", "alice"])
    }

    fn show(&self) -> String {
        let output = pasejo(&self.scaffold.config)
            .args(["secret", "show", "alice"])
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    }

    fn assert_unchanged(&self) {
        assert_eq!(self.show(), "original\nuser: alice\n");
    }

    fn assert_runtime_empty(&self) {
        let left: Vec<_> = fs::read_dir(self.runtime()).unwrap().collect();
        assert!(left.is_empty(), "left in the runtime dir: {left:?}");
    }

    fn store_bytes(&self) -> Vec<u8> {
        fs::read(self.scaffold.store_path()).unwrap()
    }
}

#[test]
fn secret_edit_works_from_a_deleted_working_directory() {
    let world = World::new();
    // Like helix, this editor refuses to start without a working directory.
    let editor = world.editor(
        "cwd-sensitive",
        "/bin/pwd -P >/dev/null 2>&1 || {\n\
         \x20 echo \"Couldn't determine current working directory\" >&2\n\
         \x20 exit 101\n\
         }\n\
         printf 'from a deleted directory\\n' > \"$1\"",
    );
    let gone = world.scaffold.path().join("gone");
    fs::create_dir(&gone).unwrap();
    let output = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("cd \"$1\" && rmdir \"$1\" && exec \"$2\" secret edit alice")
        .arg("sh")
        .arg(&gone)
        .arg(assert_cmd::cargo::cargo_bin("pasejo"))
        .env("PASEJO_CONFIG", &world.scaffold.config)
        .env(
            "PASEJO_DATA_DIR",
            std::path::Path::new(&&world.scaffold.config)
                .parent()
                .unwrap()
                .join("data"),
        )
        .env_remove("LANGUAGE")
        .env("LANG", "en")
        .env("LC_ALL", "en")
        .env("EDITOR", &editor)
        .env_remove("VISUAL")
        .env("XDG_RUNTIME_DIR", world.runtime())
        .output()
        .unwrap();
    assert!(!gone.exists());
    assert!(
        output.status.success(),
        "secret edit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(world.show(), "from a deleted directory\n");
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_stores_what_the_editor_saved_and_wipes_the_workspace() {
    let world = World::new();
    let editor = world.editor(
        "ed",
        "cat \"$1\" > \"$NOTES/seen\"\n\
         ln \"$1\" \"$NOTES/link\"\n\
         printf 'edited\\nurl: https://example.com\\n\\n' > \"$1\"",
    );
    world
        .edit(&editor)
        .assert()
        .success()
        .stderr(predicate::str::contains("Edited secret at 'alice'"));
    assert_eq!(world.show(), "edited\nurl: https://example.com\n");
    assert_eq!(
        fs::read_to_string(world.note("seen")).unwrap(),
        "original\nuser: alice"
    );
    let leftover = fs::read(world.note("link")).unwrap();
    assert!(!leftover.is_empty() && leftover.iter().all(|byte| *byte == 0));
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_wipes_the_original_when_the_editor_saves_by_renaming() {
    let world = World::new();
    let editor = world.editor(
        "ed",
        "ln \"$1\" \"$NOTES/original\"\n\
         printf 'renamed' > \"$1.new\"\n\
         mv \"$1.new\" \"$1\"",
    );
    world.edit(&editor).assert().success();
    assert_eq!(world.show(), "renamed\n");
    assert_eq!(
        fs::read(world.note("original")).unwrap(),
        vec![0; "original\nuser: alice".len()]
    );
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_runs_an_editor_variable_with_arguments() {
    let world = World::new();
    let editor = world.editor(
        "ed",
        "[ \"$1\" = --wait ] && [ \"$2\" = -t ] || exit 9\n\
         printf 'with arguments' > \"$3\"",
    );
    world
        .edit(format!("{} --wait -t", editor.display()))
        .assert()
        .success();
    assert_eq!(world.show(), "with arguments\n");
}

#[test]
fn secret_edit_runs_an_editor_whose_path_contains_spaces() {
    let world = World::new();
    let directory = world.scaffold.path().join("my editors");
    fs::create_dir(&directory).unwrap();
    let editor = directory.join("the editor");
    write_executable(&editor, "#!/bin/sh\nprintf 'spaced' > \"$1\"\n");
    world.edit(&editor).assert().success();
    assert_eq!(world.show(), "spaced\n");
}

#[test]
fn secret_edit_prefers_visual_over_editor() {
    let world = World::new();
    let visual = world.editor("vis", "printf 'visual' > \"$1\"");
    world
        .edit("false")
        .env("VISUAL", &visual)
        .assert()
        .success();
    assert_eq!(world.show(), "visual\n");
}

#[test]
fn secret_edit_without_changes_leaves_the_store_file_alone() {
    let world = World::new();
    let before = world.store_bytes();
    world
        .edit("true")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Secret at 'alice' was not changed",
        ));
    assert_eq!(world.store_bytes(), before);
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_refuses_an_empty_secret() {
    let world = World::new();
    let editor = world.editor("ed", ": > \"$1\"");
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains("The edited secret is empty"));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_names_the_exit_status_of_a_failing_editor() {
    let world = World::new();
    let editor = world.editor("ed", "printf 'discarded' > \"$1\"; exit 3");
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains("exited with status 3"));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_names_the_signal_that_ended_the_editor() {
    let world = World::new();
    let editor = world.editor("ed", "printf 'discarded' > \"$1\"; kill -TERM $$");
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains("was ended by signal 15"));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_survives_ctrl_c_and_leaves_the_secret_unchanged() {
    let world = World::new();
    // The signal reaches pasejo, the editor's parent, while the editor is
    // open; the editor then saves and exits as if nothing happened.
    let editor = world.editor(
        "ed",
        "ln \"$1\" \"$NOTES/link\"\n\
         kill -INT $PPID\n\
         sleep 1\n\
         printf 'discarded' > \"$1\"",
    );
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "pasejo was interrupted while the editor",
        ));
    world.assert_unchanged();
    let leftover = fs::read(world.note("link")).unwrap();
    assert!(!leftover.is_empty() && leftover.iter().all(|byte| *byte == 0));
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_refuses_a_file_the_editor_deleted() {
    let world = World::new();
    let editor = world.editor("ed", "rm \"$1\"");
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "removed the file holding the secret",
        ));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_never_reads_through_a_symlink() {
    let world = World::new();
    let target = world.note("other-file");
    fs::write(&target, "not the secret").unwrap();
    let editor = world.editor(
        "ed",
        &format!("rm \"$1\"; ln -s '{}' \"$1\"", target.display()),
    );
    world
        .edit(&editor)
        .assert()
        .failure()
        .stderr(predicate::str::contains("not a regular file"));
    world.assert_unchanged();
    assert_eq!(fs::read(&target).unwrap(), b"not the secret");
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_reports_an_editor_that_cannot_start() {
    let world = World::new();
    let missing = world.scaffold.path().join("bin/missing");
    world
        .edit(&missing)
        .assert()
        .failure()
        .stderr(predicate::str::contains("Could not start the editor"));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_falls_back_when_the_runtime_dir_is_unusable() {
    let world = World::new();
    let not_a_directory = world.scaffold.path().join("runtime-file");
    fs::write(&not_a_directory, "").unwrap();
    let editor = world.editor("ed", "printf 'fallback' > \"$1\"");
    world
        .edit(&editor)
        .env("XDG_RUNTIME_DIR", &not_a_directory)
        .assert()
        .success();
    assert_eq!(world.show(), "fallback\n");
}

#[test]
fn secret_edit_keeps_line_endings_consistent() {
    let world = World::new();
    let editor = world.editor("ed", "printf 'crlf\\r\\nuser: alice\\r\\n' > \"$1\"");
    world.edit(&editor).assert().success();
    assert_eq!(world.show(), "crlf\nuser: alice\n");
}

#[test]
fn secret_add_multiline_refuses_an_empty_secret() -> anyhow::Result<()> {
    let world = World::new();
    let editor = world.editor("ed", ": > \"$1\"");
    let mut command = std::process::Command::new(assert_cmd::cargo::cargo_bin("pasejo"));
    command
        .args(["secret", "add", "--multiline", "bob"])
        .env("PASEJO_CONFIG", &world.scaffold.config)
        .env(
            "PASEJO_DATA_DIR",
            std::path::Path::new(&&world.scaffold.config)
                .parent()
                .unwrap()
                .join("data"),
        )
        .env_remove("LANGUAGE")
        .env("LANG", "en")
        .env("LC_ALL", "en")
        .env("EDITOR", &editor)
        .env_remove("VISUAL")
        .env("XDG_RUNTIME_DIR", world.runtime());
    let mut session = rexpect::session::spawn_command(command, Some(10_000))?;
    session.exp_string("The edited secret is empty")?;
    session.exp_eof()?;
    pasejo(&world.scaffold.config)
        .args(["secret", "show", "bob"])
        .assert()
        .failure();
    world.assert_runtime_empty();
    Ok(())
}

/// Every refusal of an edit reaches the user in their language.
#[test]
fn secret_edit_refusals_are_translated() {
    let world = World::new();
    let cases: [(&str, &str, &str); 7] = [
        ("empty", ": > \"$1\"", "Das bearbeitete Geheimnis ist leer"),
        ("status", "exit 4", "wurde mit Status 4 beendet"),
        ("signal", "kill -TERM $$", "wurde durch Signal 15 beendet"),
        (
            "deleted",
            "rm \"$1\"",
            "hat die Datei mit dem Geheimnis entfernt",
        ),
        (
            "replaced",
            "rm \"$1\"; mkdir \"$1\"",
            "keine reguläre Datei ist",
        ),
        ("utf8", "printf '\\377' > \"$1\"", "kein gültiges UTF-8"),
        (
            "interrupted",
            "kill -INT $PPID; sleep 1; printf x > \"$1\"",
            "pasejo wurde unterbrochen",
        ),
    ];
    for (name, body, german) in cases {
        let editor = world.editor(name, body);
        world
            .edit(&editor)
            .env("LANG", "de")
            .env("LC_ALL", "de")
            .assert()
            .failure()
            .stderr(predicate::str::contains(german));
    }
    world
        .edit("true")
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .assert()
        .success()
        .stderr(predicate::str::contains(
            "Geheimnis bei 'alice' wurde nicht geändert",
        ));
    world.assert_unchanged();
    world.assert_runtime_empty();
}

#[test]
fn secret_edit_reads_the_file_regardless_of_the_callers_directory() {
    let world = World::new();
    let editor = world.editor("ed", "printf 'elsewhere' > \"$1\"");
    world
        .edit(&editor)
        .current_dir(Path::new("/"))
        .assert()
        .success();
    assert_eq!(world.show(), "elsewhere\n");
}
