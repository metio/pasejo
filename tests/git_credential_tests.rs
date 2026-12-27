// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo git-credential` against real stores, driven the way git drives a
//! helper: a request on stdin, the answer on stdout. The stores hold
//! multi-line secrets, which only `secret add`'s piped stdin can create, so
//! these cases live here rather than in trycmd.

mod common;

use assert_cmd::assert::Assert;
use common::{StoreScaffold, TEST_PUBLIC_KEY, pasejo};
use predicates::prelude::*;

const ALICE: &str = "hunter2\nusername: alice\nurl: https://git.example.com";
const BOB: &str = "swordfish\nusername: bob\nurl: https://git.example.com";
const REQUEST: &str = "capability[]=authtype\nprotocol=https\nhost=git.example.com\n\n";
const ALICE_ANSWER: &str = "username=alice\npassword=hunter2\n\n";

fn scaffold() -> StoreScaffold {
    StoreScaffold::new()
        .store("primary")
        .identity()
        .recipient()
        .secret("git/alice", ALICE)
}

fn ask(scaffold: &StoreScaffold, operation: &str, request: &str) -> Assert {
    pasejo(&scaffold.config)
        .env("PASEJO_DATA_DIR", scaffold.path().join("data"))
        .args(["git-credential", operation])
        .write_stdin(request.to_owned())
        .assert()
        .success()
}

/// Registers a second store named `other` holding `value` as `git/other`.
fn add_other_store(scaffold: &StoreScaffold, value: &str) {
    pasejo(&scaffold.config)
        .args(["store", "add", "--name", "other", "--path"])
        .arg(scaffold.path().join("other-store"))
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["identity", "add", "--store", "other", "--file"])
        .arg(scaffold.path().join("identity"))
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args([
            "recipient",
            "add",
            "--allow-classic",
            "--store",
            "other",
            "--public-key",
            TEST_PUBLIC_KEY,
        ])
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["secret", "add", "--store", "other", "git/other"])
        .write_stdin(value.to_owned())
        .assert()
        .success();
}

#[test]
fn get_answers_with_the_secret_naming_the_host() {
    let scaffold = scaffold();
    ask(&scaffold, "get", REQUEST)
        .stdout(ALICE_ANSWER)
        .stderr("");
}

#[test]
fn get_answers_nothing_for_another_host_or_scheme() {
    let scaffold = scaffold();
    for request in [
        "protocol=https\nhost=example.com\n",
        "protocol=https\nhost=other.git.example.com\n",
        "protocol=http\nhost=git.example.com\n",
        "protocol=smtp\nhost=git.example.com\n",
        "protocol=https\n",
        "not a request\n",
    ] {
        ask(&scaffold, "get", request).stdout("").stderr("");
    }
}

#[test]
fn the_username_git_sends_selects_the_secret() {
    let scaffold = scaffold().secret("git/bob", BOB);
    ask(
        &scaffold,
        "get",
        "protocol=https\nhost=git.example.com\nusername=bob\n",
    )
    .stdout("username=bob\npassword=swordfish\n\n");
    ask(
        &scaffold,
        "get",
        "protocol=https\nhost=git.example.com\nusername=carol\n",
    )
    .stdout("");
}

#[test]
fn several_matches_are_named_on_stderr_and_not_answered() {
    let scaffold = scaffold().secret("git/bob", BOB);
    ask(&scaffold, "get", REQUEST).stdout("").stderr(
        predicate::str::contains("Several secrets in store 'primary' match 'git.example.com'")
            .and(predicate::str::contains("git/alice, git/bob"))
            .and(predicate::str::contains("hunter2").not()),
    );
    pasejo(&scaffold.config)
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .args(["git-credential", "get"])
        .write_stdin(REQUEST)
        .assert()
        .success()
        .stdout("")
        .stderr(predicate::str::contains(
            "Mehrere Geheimnisse in Speicher 'primary' passen zu 'git.example.com'",
        ));
}

#[test]
fn a_secret_asking_for_confirmation_is_not_answered() {
    let scaffold = StoreScaffold::new()
        .store("primary")
        .identity()
        .recipient()
        .secret("git/alice", &format!("{ALICE}\npasejo-confirm: always"));
    ask(&scaffold, "get", REQUEST)
        .stdout("")
        .stderr(predicate::str::contains("asks for a confirmation"));
}

#[test]
fn only_the_selected_store_answers() {
    let scaffold = scaffold();
    add_other_store(&scaffold, "elsewhere\nurl: https://other.example\n");
    let request = "protocol=https\nhost=other.example\n";
    ask(&scaffold, "get", request).stdout("").stderr("");
    pasejo(&scaffold.config)
        .args(["git-credential", "--store", "other", "get"])
        .write_stdin(request)
        .assert()
        .success()
        .stdout("password=elsewhere\n\n");
}

#[test]
fn a_store_that_does_not_open_is_reported_and_not_answered() {
    let scaffold = scaffold();
    std::fs::write(scaffold.store_path(), "not an age file").unwrap();
    ask(&scaffold, "get", REQUEST)
        .stdout("")
        .stderr(predicate::str::contains(
            "Could not answer git from store 'primary'",
        ));
}

#[test]
fn other_operations_change_nothing() {
    let scaffold = scaffold();
    let before = std::fs::read(scaffold.store_path()).unwrap();
    for operation in ["store", "erase", "capability"] {
        ask(
            &scaffold,
            operation,
            "protocol=https\nhost=git.example.com\nusername=alice\npassword=wrong\n",
        )
        .stdout("")
        .stderr("");
    }
    assert_eq!(std::fs::read(scaffold.store_path()).unwrap(), before);
}

/// Makes the pull hook of the primary store ask `git-credential` for
/// `store`, writing the answer to `answer`, and returns that path.
#[cfg(unix)]
fn ask_from_the_pull_hook(scaffold: &StoreScaffold, store: &str) -> std::path::PathBuf {
    let answer = scaffold.path().join("answer");
    let hook = scaffold.path().join("hook.sh");
    common::write_executable(
        &hook,
        &format!(
            "#!/bin/sh\nprintf 'protocol=https\\nhost=git.example.com\\n' | \
             '{}' git-credential --store {store} get > '{}'\n",
            assert_cmd::cargo::cargo_bin("pasejo").display(),
            answer.display()
        ),
    );
    pasejo(&scaffold.config)
        .args(["hook", "set", "--store", "primary", "--pull"])
        .arg(&hook)
        .assert()
        .success();
    answer
}

#[cfg(unix)]
#[test]
fn a_pull_hook_asking_for_its_own_store_gets_no_answer_at_once() {
    let scaffold = scaffold();
    let answer = ask_from_the_pull_hook(&scaffold, "primary");
    let start = std::time::Instant::now();
    ask(&scaffold, "get", REQUEST).stdout(ALICE_ANSWER);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(4),
        "the hook waited for the lock its caller holds"
    );
    assert_eq!(std::fs::read_to_string(answer).unwrap(), "");
}

#[cfg(unix)]
#[test]
fn a_pull_hook_gets_the_credential_of_another_store() {
    let scaffold = scaffold();
    add_other_store(&scaffold, BOB);
    let answer = ask_from_the_pull_hook(&scaffold, "other");
    ask(&scaffold, "get", REQUEST).stdout(ALICE_ANSWER);
    assert_eq!(
        std::fs::read_to_string(answer).unwrap(),
        "username=bob\npassword=swordfish\n\n"
    );
}

/// Whether git runs here. CI always has it, so the tests needing it cannot
/// be skipped there.
#[cfg(unix)]
fn has_git() -> bool {
    let found = std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success());
    assert!(found || std::env::var_os("CI").is_none(), "CI needs git");
    found
}

/// Runs git in `directory`, on the repository found there.
#[cfg(unix)]
fn git(directory: &std::path::Path, args: &[&str]) -> std::process::Output {
    std::process::Command::new("git")
        .current_dir(directory)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(args)
        .output()
        .unwrap()
}

/// Git exports `GIT_DIR` to its credential helper; the hooks have to work on
/// the repository of the store all the same.
#[cfg(unix)]
#[test]
fn hooks_act_on_the_repository_of_the_store_when_git_names_another() {
    if !has_git() {
        return;
    }
    let scaffold = scaffold();
    let store_directory = scaffold.store_path().parent().unwrap().to_path_buf();
    let caller = assert_fs::TempDir::new().unwrap();
    for directory in [store_directory.as_path(), caller.path()] {
        assert!(git(directory, &["init", "--quiet"]).status.success());
    }
    pasejo(&scaffold.config)
        .args(["hook", "set", "--store", "primary"])
        .args(["--pull", "git config pasejo.pull ran"])
        .args(["--push", "git config pasejo.push ran"])
        .assert()
        .success();

    let git_dir = caller.path().join(".git");
    let from_git = || {
        let mut command = pasejo(&scaffold.config);
        command
            .env("PASEJO_DATA_DIR", scaffold.path().join("data"))
            .env("PASEJO_DISABLE_HOOK_THROTTLING", "true")
            .env("GIT_DIR", &git_dir)
            .env("GIT_WORK_TREE", caller.path());
        command
    };
    from_git()
        .args(["git-credential", "get"])
        .write_stdin(REQUEST)
        .assert()
        .success()
        .stdout(ALICE_ANSWER);
    from_git()
        .args(["secret", "add", "git/bob"])
        .write_stdin(BOB)
        .assert()
        .success();

    for key in ["pasejo.pull", "pasejo.push"] {
        let read = |directory| git(directory, &["config", "--local", key]).stdout;
        assert_eq!(read(&store_directory), b"ran\n", "{key} in the store");
        assert_eq!(read(caller.path()), b"", "{key} in the caller");
    }
}

/// Runs git itself, which needs a POSIX shell for a `!` helper.
#[cfg(unix)]
#[test]
fn git_fills_a_credential_through_the_helper() {
    if !has_git() {
        return;
    }
    let scaffold = scaffold();
    let helper = format!(
        "credential.helper=!'{}' git-credential --store primary",
        assert_cmd::cargo::cargo_bin("pasejo").display()
    );
    assert_cmd::Command::new("git")
        .current_dir(scaffold.path())
        .env("PASEJO_CONFIG", &scaffold.config)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .args(["-c", "credential.helper=", "-c", &helper])
        .args(["credential", "fill"])
        .write_stdin("protocol=https\nhost=git.example.com\n\n")
        .assert()
        .success()
        .stdout(
            predicate::str::contains("username=alice\n")
                .and(predicate::str::contains("password=hunter2\n")),
        );
}
