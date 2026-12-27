// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `pasejo secret-service serve` on a private session bus per test, driven
//! by a zbus client and, where installed, by libsecret's `secret-tool`.
//!
//! Each test starts its own `dbus-daemon` without service directories, so
//! nothing is activated behind the test's back, and points the service's
//! system bus at a socket that does not exist, so logind is never watched.
//! Without `dbus-daemon` the tests skip, unless `CI` is set.

#![cfg(target_os = "linux")]

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command as StdCommand, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use assert_cmd::cargo::cargo_bin;
use assert_fs::TempDir;
use futures_lite::StreamExt;
use zbus::{
    Connection, MatchRule, MessageStream, ObjectPath, OwnedObjectPath, OwnedVariant, Variant,
};

mod common;
use common::bus::{Bus, TIMEOUT, tool_available};
use common::plugin::{
    FAKE_PLUGIN, PIN_BASE64, PLUGIN_IDENTITY, fake_pinentry, reencrypt_for_plugin, write_executable,
};
use common::{TEST_PRIVATE_KEY, TEST_PUBLIC_KEY, pasejo};

const SERVICE: &str = "org.freedesktop.secrets";
const ROOT: &str = "/org/freedesktop/secrets";
const DEFAULT_ALIAS: &str = "/org/freedesktop/secrets/aliases/default";
const SERVICE_IFACE: &str = "org.freedesktop.Secret.Service";
const COLLECTION_IFACE: &str = "org.freedesktop.Secret.Collection";
const ITEM_IFACE: &str = "org.freedesktop.Secret.Item";

type SecretStruct = (OwnedObjectPath, Vec<u8>, Vec<u8>, String);

/// A sandbox with a config, stores, a private bus and a `bin` directory
/// holding the fake age plugin, which is the service's whole `PATH`, so no
/// real pinentry is found unless a test names one.
struct World {
    temp: TempDir,
    config: PathBuf,
    bus: Bus,
}

impl World {
    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let config = temp.path().join("config.toml");
        let bin = temp.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        write_executable(&bin.join("age-plugin-pasejotest"), FAKE_PLUGIN);
        let bus = Bus::start(temp.path());
        Self { temp, config, bus }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.temp.path().join(name)
    }

    /// Registers store `name` holding `secrets`. With `plugin`, only the
    /// fake plugin identity decrypts the store afterwards.
    fn store(&self, name: &str, secrets: &[(&str, &str)], plugin: bool) {
        let store = self.path(&format!("{name}.store"));
        let identity = self.path(&format!("{name}.identity"));
        std::fs::write(&identity, TEST_PRIVATE_KEY).unwrap();
        pasejo(&self.config)
            .args(["store", "add", "--name", name, "--path"])
            .arg(&store)
            .assert()
            .success();
        pasejo(&self.config)
            .args(["identity", "add", "--store", name, "--file"])
            .arg(&identity)
            .assert()
            .success();
        pasejo(&self.config)
            .args([
                "recipient",
                "add",
                "--allow-classic",
                "--store",
                name,
                "--public-key",
                TEST_PUBLIC_KEY,
            ])
            .assert()
            .success();
        for (secret, value) in secrets {
            pasejo(&self.config)
                .args(["secret", "add", "--store", name, secret])
                .write_stdin(format!("{value}\n"))
                .assert()
                .success();
        }
        if plugin {
            reencrypt_for_plugin(&store);
            std::fs::write(&identity, format!("{PLUGIN_IDENTITY}\n")).unwrap();
        }
    }

    /// Appends the `[secret_service]` table.
    fn export(&self, table: &str) {
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&self.config)
            .unwrap();
        write!(file, "\n{table}\n").unwrap();
    }

    fn service_command(&self, extra_env: &[(&str, &Path)], args: &[&str]) -> StdCommand {
        let mut command = StdCommand::new(cargo_bin("pasejo"));
        command
            .args(["secret-service", "serve"])
            .args(args)
            .env_clear()
            .env("PATH", self.path("bin"))
            .env("HOME", self.temp.path())
            .env("PASEJO_CONFIG", &self.config)
            .env("PASEJO_DATA_DIR", self.temp.path())
            .env("PASEJO_DISABLE_HOOK_THROTTLING", "1")
            .env("LANG", "en")
            .env("LC_ALL", "en")
            .env("DBUS_SESSION_BUS_ADDRESS", &self.bus.address)
            .env(
                "DBUS_SYSTEM_BUS_ADDRESS",
                format!("unix:path={}", self.path("no-system-bus").display()),
            )
            .env("PASEJO_TEST_PLUGIN_LOG", self.path("plugin.log"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (key, value) in extra_env {
            command.env(key, value);
        }
        command
    }

    fn serve(&self, extra_env: &[(&str, &Path)]) -> Service {
        let child = self.service_command(extra_env, &[]).spawn().unwrap();
        let service = Service { child };
        let client = self.client();
        let deadline = Instant::now() + TIMEOUT;
        while !block_on(client.has_service()) {
            assert!(
                Instant::now() < deadline,
                "the service did not take its name"
            );
            thread::sleep(Duration::from_millis(50));
        }
        service
    }

    fn client(&self) -> Client {
        Client::connect(&self.bus.address)
    }

    fn plugin_runs(&self) -> usize {
        std::fs::read_to_string(self.path("plugin.log"))
            .map(|log| log.lines().count())
            .unwrap_or(0)
    }

    fn secret_tool(&self) -> StdCommand {
        let mut command = StdCommand::new("secret-tool");
        command
            .env("DBUS_SESSION_BUS_ADDRESS", &self.bus.address)
            .env_remove("DBUS_SYSTEM_BUS_ADDRESS");
        command
    }
}

struct Service {
    child: Child,
}

impl Service {
    /// Stops the service with SIGTERM and returns its standard error.
    fn stop(mut self) -> String {
        let _ = StdCommand::new("kill")
            .arg(self.child.id().to_string())
            .status();
        wait_with_timeout(&mut self.child);
        let mut stderr = String::new();
        if let Some(mut pipe) = self.child.stderr.take() {
            let _ = std::io::Read::read_to_string(&mut pipe, &mut stderr);
        }
        stderr
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_with_timeout(child: &mut Child) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if Instant::now() > deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    zbus::block_on(future)
}

/// A client of the service on the private bus.
struct Client {
    connection: Connection,
}

impl Client {
    fn connect(address: &str) -> Self {
        let connection = block_on(async {
            zbus::connection::Builder::address(address)
                .build()
                .await
                .unwrap()
        });
        Self { connection }
    }

    async fn has_service(&self) -> bool {
        let Ok(dbus) = zbus::fdo::DBusProxy::new(&self.connection).await else {
            return false;
        };
        dbus.name_has_owner(SERVICE.try_into().unwrap())
            .await
            .unwrap_or(false)
    }

    fn call<B, R>(&self, path: &str, interface: &str, method: &str, body: &B) -> zbus::Result<R>
    where
        B: serde::Serialize + zbus::DynamicType,
        R: for<'d> serde::Deserialize<'d> + zbus::Type,
    {
        block_on(async {
            let reply = self
                .connection
                .call_method(Some(SERVICE), path, Some(interface), method, body)
                .await?;
            reply.body().deserialize::<R>()
        })
    }

    fn property<R>(&self, path: &str, interface: &str, name: &str) -> R
    where
        R: TryFrom<OwnedVariant>,
        R::Error: std::fmt::Debug,
    {
        let value: OwnedVariant = self
            .call(
                path,
                "org.freedesktop.DBus.Properties",
                "Get",
                &(interface, name),
            )
            .unwrap();
        R::try_from(value).unwrap()
    }

    /// A property as it arrives, so a test can compare its signature.
    fn variant(&self, path: &str, interface: &str, name: &str) -> OwnedVariant {
        self.call(
            path,
            "org.freedesktop.DBus.Properties",
            "Get",
            &(interface, name),
        )
        .unwrap()
    }

    /// A property converted to `R`, after its signature was compared with
    /// `signature`.
    fn typed<R>(&self, path: &str, interface: &str, name: &str, signature: &str) -> R
    where
        R: TryFrom<OwnedVariant>,
        R::Error: std::fmt::Debug,
    {
        let value = self.variant(path, interface, name);
        assert_eq!(
            value.value_signature().to_string(),
            signature,
            "{interface}.{name}"
        );
        R::try_from(value).unwrap()
    }

    fn set(&self, path: &str, interface: &str, name: &str, value: Variant<'_>) {
        self.call::<_, ()>(
            path,
            "org.freedesktop.DBus.Properties",
            "Set",
            &(interface, name, value),
        )
        .unwrap();
    }

    fn open_plain_session(&self) -> OwnedObjectPath {
        let (_, session): (OwnedVariant, OwnedObjectPath) = self
            .call(
                ROOT,
                SERVICE_IFACE,
                "OpenSession",
                &("plain", Variant::from("")),
            )
            .unwrap();
        session
    }

    /// Unlocks `object` through the service's prompt and returns the
    /// prompt's `Completed` arguments, or `None` when no prompt was needed.
    fn unlock(&self, object: &str) -> Option<(bool, Vec<OwnedObjectPath>)> {
        let objects = vec![ObjectPath::try_from(object).unwrap()];
        let (_, prompt): (Vec<OwnedObjectPath>, OwnedObjectPath) = self
            .call(ROOT, SERVICE_IFACE, "Unlock", &(objects,))
            .unwrap();
        if prompt.as_str() == "/" {
            return None;
        }
        block_on(async {
            let rule = MatchRule::builder()
                .msg_type(zbus::message::Type::Signal)
                .path(prompt.as_str())
                .member("Completed")
                .build()
                .unwrap();
            let mut stream = MessageStream::for_match_rule(rule, &self.connection, None)
                .await
                .unwrap();
            self.connection
                .call_method(
                    Some(SERVICE),
                    prompt.as_str(),
                    Some("org.freedesktop.Secret.Prompt"),
                    "Prompt",
                    &("",),
                )
                .await
                .unwrap();
            let message = futures_lite::future::or(async { stream.next().await }, async {
                async_io::Timer::after(TIMEOUT).await;
                None
            })
            .await
            .expect("the prompt did not complete in time")
            .unwrap();
            let (dismissed, result): (bool, OwnedVariant) = message.body().deserialize().unwrap();
            let paths = Vec::<OwnedObjectPath>::try_from(result).unwrap_or_default();
            Some((dismissed, paths))
        })
    }

    fn search(&self, collection: &str, attributes: &[(&str, &str)]) -> Vec<OwnedObjectPath> {
        let query: HashMap<&str, &str> = attributes.iter().copied().collect();
        let (results,): (Vec<OwnedObjectPath>,) = self
            .call(collection, COLLECTION_IFACE, "SearchItems", &(query,))
            .map(|results: Vec<OwnedObjectPath>| (results,))
            .unwrap();
        results
    }

    fn secrets(
        &self,
        items: &[OwnedObjectPath],
        session: &OwnedObjectPath,
    ) -> HashMap<OwnedObjectPath, SecretStruct> {
        self.call(ROOT, SERVICE_IFACE, "GetSecrets", &(items, session))
            .unwrap()
    }

    fn create_item(
        &self,
        collection: &str,
        session: &OwnedObjectPath,
        label: &str,
        attributes: &[(&str, &str)],
        value: &[u8],
    ) -> zbus::Result<OwnedObjectPath> {
        let attributes: HashMap<&str, &str> = attributes.iter().copied().collect();
        let mut properties: HashMap<&str, Variant<'_>> = HashMap::new();
        properties.insert("org.freedesktop.Secret.Item.Label", Variant::from(label));
        properties.insert(
            "org.freedesktop.Secret.Item.Attributes",
            Variant::from(attributes),
        );
        let secret = (session, Vec::<u8>::new(), value.to_vec(), "text/plain");
        let (item, _): (OwnedObjectPath, OwnedObjectPath) = self.call(
            collection,
            COLLECTION_IFACE,
            "CreateItem",
            &(properties, secret, false),
        )?;
        Ok(item)
    }

    fn locked(&self, collection: &str) -> bool {
        self.property(collection, COLLECTION_IFACE, "Locked")
    }
}

fn desktop_table(extra: &str) -> String {
    format!(
        "[secret_service]\ndefault = \"desktop\"\n\n[[secret_service.collections]]\nstore = \"desktop\"\n{extra}"
    )
}

#[test]
fn a_plain_session_reads_a_hand_written_secret_after_a_prompted_unlock() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("mail", "hunter2")], false);
    world.export(&desktop_table(""));
    let service = world.serve(&[]);
    let client = world.client();
    assert!(client.locked(DEFAULT_ALIAS));
    let session = client.open_plain_session();
    let (dismissed, unlocked) = client.unlock(DEFAULT_ALIAS).unwrap();
    assert!(!dismissed);
    assert_eq!(unlocked.len(), 1);
    assert!(!client.locked(DEFAULT_ALIAS));
    let items = client.search(
        DEFAULT_ALIAS,
        &[("xdg:schema", "org.freedesktop.Secret.Generic")],
    );
    assert_eq!(items.len(), 1);
    let label: String = client.property(items[0].as_str(), "org.freedesktop.Secret.Item", "Label");
    assert_eq!(label, "mail");
    let secrets = client.secrets(&items, &session);
    assert_eq!(secrets[&items[0]].2, b"hunter2\n");
    service.stop();
    pasejo(&world.config)
        .args(["secret-service", "log"])
        .env("PASEJO_DATA_DIR", world.temp.path())
        .assert()
        .success()
        .stdout(predicates::str::contains("\tread\tdesktop\tmail\tmail\t"));
}

#[test]
fn items_created_over_dbus_land_in_the_store_file_with_their_attributes() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table("prefix = \"apps/\"\n"));
    let service = world.serve(&[]);
    let client = world.client();
    let session = client.open_plain_session();
    assert!(
        client
            .create_item(
                DEFAULT_ALIAS,
                &session,
                "Token",
                &[("application", "test")],
                b"s3cret"
            )
            .is_err(),
        "a locked collection refuses writes"
    );
    client.unlock(DEFAULT_ALIAS).unwrap();
    let item = client
        .create_item(
            DEFAULT_ALIAS,
            &session,
            "Token",
            &[("application", "test")],
            b"s3cret",
        )
        .unwrap();
    assert_eq!(
        client.search(DEFAULT_ALIAS, &[("application", "test")]),
        vec![item]
    );
    service.stop();
    let output = pasejo(&world.config)
        .args(["secret", "list", "--store", "desktop"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let names = String::from_utf8(output).unwrap();
    let name = names.trim();
    assert!(name.starts_with("apps/generic/token-"), "{name}");
    pasejo(&world.config)
        .args(["secret", "show", "--store", "desktop", name])
        .assert()
        .success()
        .stdout("s3cret\n");
}

#[test]
fn a_no_interaction_plugin_identity_unlocks_inline_without_any_prompt() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], true);
    world.export(&desktop_table(""));
    let _service = world.serve(&[]);
    let client = world.client();
    assert_eq!(world.plugin_runs(), 0);
    let items = client.search(DEFAULT_ALIAS, &[]);
    assert_eq!(items.len(), 1, "the search unlocked the collection inline");
    assert_eq!(world.plugin_runs(), 1);
    assert_eq!(client.search(DEFAULT_ALIAS, &[]).len(), 1);
    assert_eq!(
        world.plugin_runs(),
        1,
        "the unlocked store is served from memory"
    );
}

#[test]
fn unlock_at_start_opens_a_no_interaction_store_before_any_client_asks() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], true);
    world.export(&desktop_table(
        "unlock_at_start = true\nlock_after_seconds = 0\n",
    ));
    let _service = world.serve(&[]);
    let client = world.client();
    let deadline = Instant::now() + TIMEOUT;
    while client.locked(DEFAULT_ALIAS) {
        assert!(
            Instant::now() < deadline,
            "the collection did not unlock at start"
        );
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(world.plugin_runs(), 1);
}

#[test]
fn a_pin_asking_plugin_identity_goes_through_pinentry() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], true);
    world.export(&desktop_table(""));
    let pinentry_log = world.path("pinentry.log");
    let pinentry = fake_pinentry(world.temp.path(), &pinentry_log);
    let _service = world.serve(&[
        ("PASEJO_TEST_PLUGIN_PIN", Path::new(PIN_BASE64)),
        ("PINENTRY_PROGRAM", &pinentry),
    ]);
    let client = world.client();
    let (dismissed, unlocked) = client.unlock(DEFAULT_ALIAS).unwrap();
    assert!(!dismissed);
    assert_eq!(unlocked.len(), 1);
    let log = std::fs::read_to_string(&pinentry_log).unwrap();
    assert!(log.lines().any(|line| line == "GETPIN"), "{log}");
}

#[test]
fn a_pin_asking_plugin_identity_without_pinentry_leaves_the_collection_locked() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], true);
    world.export(&desktop_table(""));
    let _service = world.serve(&[("PASEJO_TEST_PLUGIN_PIN", Path::new(PIN_BASE64))]);
    let client = world.client();
    let (dismissed, unlocked) = client.unlock(DEFAULT_ALIAS).unwrap();
    assert!(dismissed);
    assert!(unlocked.is_empty());
    assert!(client.locked(DEFAULT_ALIAS));
    assert!(client.search(DEFAULT_ALIAS, &[]).is_empty());
    assert_eq!(
        world.plugin_runs(),
        2,
        "the prompt and the search each asked once"
    );
}

#[test]
fn an_idle_collection_locks_and_unlocks_again_silently() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], true);
    world.export(&desktop_table("lock_after_seconds = 1\n"));
    let _service = world.serve(&[]);
    let client = world.client();
    assert_eq!(client.search(DEFAULT_ALIAS, &[]).len(), 1);
    let deadline = Instant::now() + TIMEOUT;
    while !client.locked(DEFAULT_ALIAS) {
        assert!(
            Instant::now() < deadline,
            "the idle collection did not lock"
        );
        thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(client.search(DEFAULT_ALIAS, &[]).len(), 1);
    assert_eq!(world.plugin_runs(), 2);
}

#[test]
fn lock_locks_an_unlocked_collection() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[("token", "value")], false);
    world.export(&desktop_table(""));
    let _service = world.serve(&[]);
    let client = world.client();
    client.unlock(DEFAULT_ALIAS).unwrap();
    assert!(
        client.unlock(DEFAULT_ALIAS).is_none(),
        "an unlocked collection needs no prompt"
    );
    let objects = vec![ObjectPath::try_from(DEFAULT_ALIAS).unwrap()];
    let (locked, _): (Vec<OwnedObjectPath>, OwnedObjectPath) = client
        .call(ROOT, SERVICE_IFACE, "Lock", &(objects,))
        .unwrap();
    assert_eq!(locked.len(), 1);
    assert!(client.locked(DEFAULT_ALIAS));
}

#[test]
fn writes_over_dbus_and_from_the_cli_serialize_on_the_store_lock() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let _service = world.serve(&[]);
    let client = world.client();
    let session = client.open_plain_session();
    client.unlock(DEFAULT_ALIAS).unwrap();
    let rounds = 6;
    let config = world.config.clone();
    let cli = thread::spawn(move || {
        for round in 0..rounds {
            pasejo(&config)
                .args([
                    "secret",
                    "add",
                    "--store",
                    "desktop",
                    &format!("cli/{round}"),
                ])
                .write_stdin("value\n")
                .assert()
                .success();
        }
    });
    for round in 0..rounds {
        client
            .create_item(
                DEFAULT_ALIAS,
                &session,
                &format!("dbus {round}"),
                &[("round", &round.to_string())],
                b"value",
            )
            .unwrap();
    }
    cli.join().unwrap();
    let output = pasejo(&world.config)
        .args(["secret", "list", "--store", "desktop"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let names = String::from_utf8(output).unwrap();
    for round in 0..rounds {
        assert!(
            names.lines().any(|name| name == format!("cli/{round}")),
            "{names}"
        );
        assert!(
            names
                .lines()
                .any(|name| name.starts_with(&format!("generic/dbus-{round}-"))),
            "{names}"
        );
    }
    assert_eq!(client.search(DEFAULT_ALIAS, &[]).len(), rounds * 2);
}

#[test]
fn a_second_service_refuses_while_the_name_is_owned_unless_it_replaces() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let first = world.serve(&[]);
    let output = world.service_command(&[], &[]).output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Another process owns org.freedesktop.secrets"),
        "{stderr}"
    );
    let mut second = world.service_command(&[], &["--replace"]).spawn().unwrap();
    let mut first = first;
    let status = wait_with_timeout(&mut first.child).expect("the replaced service did not exit");
    assert!(!status.success());
    let mut stderr = String::new();
    std::io::Read::read_to_string(first.child.stderr.as_mut().unwrap(), &mut stderr).unwrap();
    assert!(
        stderr.contains("took org.freedesktop.secrets over"),
        "{stderr}"
    );
    let _ = second.kill();
    let _ = second.wait();
}

#[test]
fn replace_names_an_owner_that_does_not_allow_replacement() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let owner = world.client();
    block_on(async {
        owner
            .connection
            .request_name_with_flags(SERVICE, zbus::fdo::RequestNameFlags::DO_NOT_QUEUE)
            .await
            .unwrap();
    });
    let output = world.service_command(&[], &["--replace"]).output().unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("does not allow it to be taken over"),
        "{stderr}"
    );
    assert!(!stderr.contains("--replace"), "{stderr}");
    let output = world
        .service_command(&[], &["--replace"])
        .env("LANG", "de")
        .env("LC_ALL", "de")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("erlaubt keine Übernahme"), "{stderr}");
}

#[test]
fn aliases_resolve_and_new_collections_and_aliases_are_refused() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let _service = world.serve(&[]);
    let client = world.client();
    let default: OwnedObjectPath = client
        .call(ROOT, SERVICE_IFACE, "ReadAlias", &("default",))
        .unwrap();
    assert_eq!(
        default.as_str(),
        "/org/freedesktop/secrets/collection/desktop"
    );
    let unknown: OwnedObjectPath = client
        .call(ROOT, SERVICE_IFACE, "ReadAlias", &("work",))
        .unwrap();
    assert_eq!(unknown.as_str(), "/");
    let properties: HashMap<&str, Variant<'_>> = HashMap::new();
    let (created, _): (OwnedObjectPath, OwnedObjectPath) = client
        .call(
            ROOT,
            SERVICE_IFACE,
            "CreateCollection",
            &(&properties, "default"),
        )
        .unwrap();
    assert_eq!(created, default);
    let refused: zbus::Result<(OwnedObjectPath, OwnedObjectPath)> = client.call(
        ROOT,
        SERVICE_IFACE,
        "CreateCollection",
        &(&properties, "work"),
    );
    assert!(matches!(
        refused,
        Err(zbus::Error::FDO(error)) if matches!(*error, zbus::fdo::Error::NotSupported(_))
    ));
    let refused: zbus::Result<()> = client.call(
        ROOT,
        SERVICE_IFACE,
        "SetAlias",
        &(
            "default",
            ObjectPath::try_from("/org/freedesktop/secrets/collection/session").unwrap(),
        ),
    );
    assert!(refused.is_err());
    let session = client.open_plain_session();
    let item = client
        .create_item(
            "/org/freedesktop/secrets/aliases/session",
            &session,
            "Temp",
            &[("k", "v")],
            b"x",
        )
        .unwrap();
    assert!(
        item.as_str()
            .starts_with("/org/freedesktop/secrets/collection/session/")
    );
}

#[test]
fn item_and_collection_properties_keep_their_signatures_and_setters() {
    if !tool_available("dbus-daemon") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let _service = world.serve(&[]);
    let client = world.client();
    let session = client.open_plain_session();
    client.unlock(DEFAULT_ALIAS).unwrap();
    let item = client
        .create_item(
            DEFAULT_ALIAS,
            &session,
            "Token",
            &[("application", "test")],
            b"s3cret",
        )
        .unwrap();
    let path = item.as_str();

    let label: String = client.typed(path, ITEM_IFACE, "Label", "s");
    assert_eq!(label, "Token");
    let attributes: HashMap<String, String> = client.typed(path, ITEM_IFACE, "Attributes", "a{ss}");
    assert_eq!(
        attributes.get("application").map(String::as_str),
        Some("test")
    );
    let created: u64 = client.typed(path, ITEM_IFACE, "Created", "t");
    let modified: u64 = client.typed(path, ITEM_IFACE, "Modified", "t");
    assert!(created > 0 && modified >= created, "{created} {modified}");
    let locked: bool = client.typed(path, ITEM_IFACE, "Locked", "b");
    assert!(!locked);

    client.set(path, ITEM_IFACE, "Label", Variant::from("Renamed"));
    let renamed: HashMap<&str, &str> = HashMap::from([("application", "other"), ("tier", "one")]);
    client.set(path, ITEM_IFACE, "Attributes", Variant::from(renamed));
    let label: String = client.typed(path, ITEM_IFACE, "Label", "s");
    assert_eq!(label, "Renamed");
    let attributes: HashMap<String, String> = client.typed(path, ITEM_IFACE, "Attributes", "a{ss}");
    assert_eq!(
        attributes.get("application").map(String::as_str),
        Some("other")
    );
    assert_eq!(attributes.get("tier").map(String::as_str), Some("one"));
    assert_eq!(
        client.search(DEFAULT_ALIAS, &[("application", "other"), ("tier", "one")]),
        vec![item.clone()]
    );
    assert!(
        client
            .search(DEFAULT_ALIAS, &[("application", "test")])
            .is_empty()
    );

    let items: Vec<OwnedObjectPath> = client.typed(DEFAULT_ALIAS, COLLECTION_IFACE, "Items", "ao");
    assert_eq!(items, vec![item]);
    let label: String = client.typed(DEFAULT_ALIAS, COLLECTION_IFACE, "Label", "s");
    assert_eq!(label, "desktop");
    let created: u64 = client.typed(DEFAULT_ALIAS, COLLECTION_IFACE, "Created", "t");
    let modified: u64 = client.typed(DEFAULT_ALIAS, COLLECTION_IFACE, "Modified", "t");
    assert!(modified >= created, "{created} {modified}");
    let locked: bool = client.typed(DEFAULT_ALIAS, COLLECTION_IFACE, "Locked", "b");
    assert!(!locked);
    let collections: Vec<OwnedObjectPath> = client.typed(ROOT, SERVICE_IFACE, "Collections", "ao");
    assert!(
        collections
            .iter()
            .any(|path| path.as_str() == "/org/freedesktop/secrets/collection/desktop"),
        "{collections:?}"
    );
}

#[test]
fn secret_tool_stores_looks_up_and_clears_through_libsecret() {
    if !tool_available("dbus-daemon") || !tool_available("secret-tool") {
        return;
    }
    let world = World::new();
    world.store("desktop", &[], false);
    world.export(&desktop_table(""));
    let service = world.serve(&[]);
    let mut store = world
        .secret_tool()
        .args([
            "store",
            "--label=Example token",
            "service",
            "example",
            "user",
            "alice",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    store.stdin.take().unwrap().write_all(b"t0ken").unwrap();
    assert!(wait_with_timeout(&mut store).is_some_and(|status| status.success()));
    let lookup = world
        .secret_tool()
        .args(["lookup", "service", "example", "user", "alice"])
        .output()
        .unwrap();
    assert!(
        lookup.status.success(),
        "{}",
        String::from_utf8_lossy(&lookup.stderr)
    );
    assert_eq!(lookup.stdout, b"t0ken");
    // libsecret reads the label, the attributes and both times as
    // properties, and `secret-tool` may split what it prints between its
    // two streams.
    let search = world
        .secret_tool()
        .args(["search", "service", "example"])
        .output()
        .unwrap();
    let mut found = String::from_utf8_lossy(&search.stdout).into_owned();
    found.push_str(&String::from_utf8_lossy(&search.stderr));
    assert!(search.status.success(), "{found}");
    for line in [
        "label = Example token",
        "attribute.service = example",
        "attribute.user = alice",
    ] {
        assert!(found.lines().any(|found| found == line), "{found}");
    }
    for key in ["created = ", "modified = "] {
        let time = found
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or_else(|| panic!("{found}"));
        assert!(time.starts_with("20"), "{found}");
    }
    let clear = world
        .secret_tool()
        .args(["clear", "service", "example"])
        .status()
        .unwrap();
    assert!(clear.success());
    let lookup = world
        .secret_tool()
        .args(["lookup", "service", "example"])
        .output()
        .unwrap();
    assert!(lookup.stdout.is_empty());
    service.stop();
    let log = pasejo(&world.config)
        .args(["secret-service", "log"])
        .env("PASEJO_DATA_DIR", world.temp.path())
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let log = String::from_utf8(log).unwrap();
    for action in ["create", "read", "delete"] {
        assert!(log.contains(&format!("\t{action}\tdesktop\t")), "{log}");
    }
}
