// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo docker-credential` against real stores, driven the way Docker and
//! Podman drive a helper: a server URL on stdin, the answer or a one-line
//! message on stdout. No container client runs here.

mod common;

use std::collections::BTreeMap;

use assert_cmd::assert::Assert;
use common::{StoreScaffold, pasejo};
use predicates::prelude::*;

const NOT_FOUND: &str = "credentials not found in native keychain\n";
const REFUSED: &str = "pasejo did not release a registry login; the reason is on standard error.\n";
const ALICE: &str = "hunter2\nusername: alice\npasejo-registry: registry.example.com:5000";

fn empty() -> StoreScaffold {
    StoreScaffold::new().store("primary").identity().recipient()
}

fn scaffold() -> StoreScaffold {
    empty().secret("ci/alice", ALICE)
}

fn ask(scaffold: &StoreScaffold, operation: &str, input: &str) -> Assert {
    pasejo(&scaffold.config)
        .args(["docker-credential", operation])
        .write_stdin(input.to_owned())
        .assert()
}

fn answer(server_url: &str, username: &str, secret: &str) -> String {
    format!(
        "{{\"ServerURL\":\"{server_url}\",\"Username\":\"{username}\",\"Secret\":\"{secret}\"}}\n"
    )
}

#[test]
fn every_listed_registry_is_answered_under_its_listed_key() {
    let scaffold = scaffold()
        .secret(
            "hub",
            "swordfish\nlogin: bob\npasejo-registry: docker.io\npasejo-registry: index.docker.io",
        )
        .secret(
            "v6",
            "six\nusername: carol\npasejo-registry: [2001:db8::1]:5000",
        );
    let list = ask(&scaffold, "list", "unused").success().stderr("");
    let listed: BTreeMap<String, String> =
        serde_json::from_slice(&list.get_output().stdout).unwrap();
    let expected = [
        ("[2001:db8::1]:5000", "carol", "six"),
        ("https://index.docker.io/v1/", "bob", "swordfish"),
        ("registry.example.com:5000", "alice", "hunter2"),
    ];
    assert_eq!(listed.len(), expected.len(), "{listed:?}");
    for (server_url, username, secret) in expected {
        assert_eq!(listed[server_url], username);
        ask(&scaffold, "get", server_url)
            .success()
            .stdout(answer(server_url, username, secret))
            .stderr("");
    }
}

#[test]
fn get_repeats_the_server_url_as_the_client_wrote_it() {
    let scaffold = scaffold();
    let server_url = "https://Registry.example.com:5000/v2/";
    ask(&scaffold, "get", &format!("{server_url}\n"))
        .success()
        .stdout(answer(server_url, "alice", "hunter2"));
}

#[test]
fn a_registry_no_secret_names_is_not_found() {
    let scaffold = scaffold()
        .secret(
            "hub",
            "swordfish\nusername: bob\npasejo-registry: docker.io",
        )
        .secret(
            "web.example.com",
            "web\nusername: dave\nurl: https://web.example.com",
        );
    for server_url in [
        "registry.example.com",
        "registry.example.com:6000",
        "example.com:5000",
        "http://registry.example.com:5000",
        "web.example.com",
        "https://index.docker.io/v1/access-token",
        "https://index.docker.io/v1/refresh-token",
        "not a registry",
    ] {
        ask(&scaffold, "get", server_url)
            .code(1)
            .stdout(NOT_FOUND)
            .stderr("");
    }
}

#[test]
fn a_request_without_a_server_url_is_refused() {
    ask(&scaffold(), "get", "\n")
        .code(1)
        .stdout("no credentials server URL\n")
        .stderr("");
}

#[test]
fn several_secrets_are_named_on_stderr_only() {
    let scaffold = scaffold().secret("ci/bob", &ALICE.replace("alice", "bob"));
    ask(&scaffold, "get", "registry.example.com:5000")
        .code(1)
        .stdout(REFUSED)
        .stderr(
            predicate::str::contains(
                "Several secrets in store 'primary' name registry 'registry.example.com:5000'",
            )
            .and(predicate::str::contains("ci/alice, ci/bob"))
            .and(predicate::str::contains("hunter2").not()),
        );
    pasejo(&scaffold.config)
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .args(["docker-credential", "get"])
        .write_stdin("registry.example.com:5000")
        .assert()
        .code(1)
        .stdout(
            "pasejo hat keine Registry-Anmeldedaten herausgegeben; der Grund steht in \
             der Standardfehlerausgabe.\n",
        )
        .stderr(predicate::str::contains(
            "Mehrere Geheimnisse in Speicher 'primary' nennen die Registry",
        ));
    ask(&scaffold, "list", "").success().stdout("{}\n");
}

#[test]
fn a_secret_asking_for_confirmation_or_without_a_username_is_refused() {
    let scaffold = empty()
        .secret("asks", &format!("{ALICE}\npasejo-confirm: always"))
        .secret("nobody", "hunter2\npasejo-registry: ghcr.io");
    ask(&scaffold, "get", "registry.example.com:5000")
        .code(1)
        .stdout(REFUSED)
        .stderr(predicate::str::contains(
            "Secret 'asks' in store 'primary' asks for a confirmation",
        ));
    ask(&scaffold, "get", "ghcr.io")
        .code(1)
        .stdout("no credentials username\n")
        .stderr(predicate::str::contains(
            "Secret 'nobody' in store 'primary' names a registry and no username",
        ));
}

#[test]
fn a_store_that_does_not_open_is_refused_without_its_path_on_stdout() {
    let scaffold = scaffold();
    std::fs::write(scaffold.store_path(), "not an age file").unwrap();
    for operation in ["get", "list"] {
        ask(&scaffold, operation, "registry.example.com:5000")
            .code(1)
            .stdout(REFUSED)
            .stderr(predicate::str::contains(
                "Could not answer the registry login request from store 'primary'",
            ));
    }
}

/// The store file is replaced by an older version of itself, which this
/// device did not write.
#[test]
fn a_store_that_moved_back_is_refused() {
    let scaffold = scaffold();
    let older = std::fs::read(scaffold.store_path()).unwrap();
    let scaffold = scaffold.secret("other", "value");
    std::fs::write(scaffold.store_path(), older).unwrap();
    ask(&scaffold, "get", "registry.example.com:5000")
        .code(1)
        .stdout(REFUSED)
        .stderr(predicate::str::contains("store ack"));
}

#[test]
fn store_and_erase_change_nothing() {
    let scaffold = scaffold();
    let before = std::fs::read(scaffold.store_path()).unwrap();
    for (operation, input) in [
        (
            "store",
            r#"{"ServerURL":"registry.example.com:5000","Username":"alice","Secret":"new"}"#,
        ),
        ("erase", "registry.example.com:5000"),
    ] {
        let message =
            "pasejo saves and removes no registry logins. Edit the secret with pasejo instead.\n";
        ask(&scaffold, operation, input)
            .code(1)
            .stdout(message)
            .stderr(message);
    }
    assert_eq!(std::fs::read(scaffold.store_path()).unwrap(), before);
}

#[cfg(unix)]
mod unix {
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::time::{Duration, Instant};

    use assert_cmd::cargo::cargo_bin;

    use super::*;
    use crate::common::data_dir;
    use crate::common::plugin::{FAKE_PLUGIN, PLUGIN_IDENTITY, reencrypt_for_plugin};

    const TIMEOUT: Duration = Duration::from_secs(20);

    /// The wrapper script of the command's documentation, for the built
    /// binary.
    fn documented_wrapper() -> String {
        let page = std::fs::read_to_string("docs/commands/pasejo-cmd-docker-credential.md")
            .unwrap()
            .replace("\r\n", "\n");
        let start = page.find("#!/bin/sh\n").unwrap();
        let length = page[start..].find("```").unwrap();
        let script = &page[start..start + length];
        assert!(script.contains("/path/to/pasejo "), "{script}");
        script.replace(
            "/path/to/pasejo",
            &format!("'{}'", cargo_bin("pasejo").display()),
        )
    }

    #[test]
    fn the_documented_wrapper_answers_from_the_path() {
        let scaffold = scaffold();
        let bin = scaffold.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        common::write_executable(&bin.join("docker-credential-pasejo"), &documented_wrapper());
        assert_cmd::Command::new("/bin/sh")
            .args(["-c", "docker-credential-pasejo get"])
            .env("PATH", &bin)
            .env("PASEJO_CONFIG", &scaffold.config)
            .env("PASEJO_DATA_DIR", data_dir(&scaffold.config))
            .write_stdin("registry.example.com:5000")
            .assert()
            .success()
            .stdout(answer("registry.example.com:5000", "alice", "hunter2"));
    }

    #[test]
    fn a_pull_hook_asking_for_its_own_store_is_refused_at_once() {
        let scaffold = scaffold();
        let reply = scaffold.path().join("reply");
        let reason = scaffold.path().join("reason");
        let hook = scaffold.path().join("hook.sh");
        common::write_executable(
            &hook,
            &format!(
                "#!/bin/sh\nprintf registry.example.com:5000 | '{}' docker-credential get > '{}' \
                 2> '{}'\nexit 0\n",
                cargo_bin("pasejo").display(),
                reply.display(),
                reason.display()
            ),
        );
        pasejo(&scaffold.config)
            .args(["hook", "set", "--store", "primary", "--pull"])
            .arg(&hook)
            .assert()
            .success();
        let start = Instant::now();
        ask(&scaffold, "get", "registry.example.com:5000")
            .success()
            .stdout(answer("registry.example.com:5000", "alice", "hunter2"));
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "the hook waited for the lock its caller holds"
        );
        assert_eq!(std::fs::read_to_string(reply).unwrap(), REFUSED);
        let reason = std::fs::read_to_string(reason).unwrap();
        assert!(
            reason.contains("A pull hook of store 'primary' asks for a registry login"),
            "{reason}"
        );
    }

    /// A store only the fake age plugin opens.
    fn plugin_scaffold() -> StoreScaffold {
        let scaffold = scaffold();
        let bin = scaffold.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        common::write_executable(&bin.join("age-plugin-pasejotest"), FAKE_PLUGIN);
        reencrypt_for_plugin(&scaffold.store_path());
        std::fs::write(
            scaffold.path().join("identity"),
            format!("{PLUGIN_IDENTITY}\n"),
        )
        .unwrap();
        scaffold
    }

    /// A running `get`, which is killed when a test fails before its end.
    struct Helper(Option<Child>);

    impl Helper {
        /// Starts a `get` whose plugin waits for the file `touch`.
        fn start(scaffold: &StoreScaffold, touch: &Path) -> Self {
            let mut child = Command::new(cargo_bin("pasejo"))
                .args(["docker-credential", "get"])
                .env("PATH", scaffold.path().join("bin"))
                .env("PASEJO_CONFIG", &scaffold.config)
                .env("PASEJO_DATA_DIR", data_dir(&scaffold.config))
                .env("PASEJO_TEST_PLUGIN_LOG", plugin_log(scaffold))
                .env("PASEJO_TEST_PLUGIN_TOUCH", touch)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(b"registry.example.com:5000")
                .unwrap();
            Self(Some(child))
        }

        fn has_ended(&mut self) -> bool {
            self.0.as_mut().unwrap().try_wait().unwrap().is_some()
        }

        fn finish(mut self) -> Output {
            wait_until(|| self.has_ended());
            self.0.take().unwrap().wait_with_output().unwrap()
        }
    }

    impl Drop for Helper {
        fn drop(&mut self) {
            if let Some(child) = &mut self.0 {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    fn plugin_log(scaffold: &StoreScaffold) -> PathBuf {
        scaffold.path().join("plugin.log")
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + TIMEOUT;
        while !condition() {
            assert!(Instant::now() < deadline, "condition not met in time");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_helper_waiting_for_a_touch_holds_no_lock_and_delays_no_other() {
        let scaffold = plugin_scaffold();
        let first_touch = scaffold.path().join("first-touch");
        let second_touch = scaffold.path().join("second-touch");
        std::fs::write(&second_touch, "").unwrap();

        let mut first = Helper::start(&scaffold, &first_touch);
        wait_until(|| plugin_log(&scaffold).exists());
        let lock = std::fs::File::open(scaffold.path().join("store.lock")).unwrap();
        lock.try_lock()
            .expect("a helper waiting for a touch holds the store lock");
        drop(lock);

        let expected = answer("registry.example.com:5000", "alice", "hunter2");
        let second = Helper::start(&scaffold, &second_touch).finish();
        assert_eq!(String::from_utf8_lossy(&second.stdout), expected);
        assert!(!first.has_ended(), "the first helper was never touched");

        std::fs::write(&first_touch, "").unwrap();
        let first = first.finish();
        assert_eq!(String::from_utf8_lossy(&first.stdout), expected);
    }
}
