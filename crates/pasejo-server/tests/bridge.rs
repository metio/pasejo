// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The Kubernetes bridge against a real server: enrollment through a
//! workload token, approval, reads by store label or identifier with lines
//! and fields, the status codes external-secrets-operator acts on, each
//! credential's store allow list, and the tenant label in the audit trail.
//! Client calls run in `block_in_place` so the server keeps serving on the
//! other runtime workers.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body as HttpBody, to_bytes};
use axum::extract::Request;
use axum::middleware::{Next, from_fn};
use common::faults::{Fault, Faults};
use common::svids::{DOMAIN, Issuer};
use common::{Harness, NewStore, Options};
use pasejo_bridge::access::Authorized;
use pasejo_bridge::bridge::{Bridge, Failure, Part};
use pasejo_bridge::config::Settings;
use pasejo_bridge::device::Device as BridgeDevice;
use pasejo_bridge::http::{AppState, router};
use pasejo_client::session::Poll;
use pasejo_client::store::Changes;
use pasejo_client::{Client, Clock, DeviceIdentity};
use pasejo_protocol::Id;
use pasejo_protocol::api::{ErrorCode, LogPage};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::log::{
    Body, MemberWorkload, OrgLog, PolicySetting, Principal, RoleChange, Settings as OrgSettings,
    SpiffeTrust, StoreRoleChange,
};
use pasejo_protocol::policy::{Policy, Scope};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_server::{audit, users};
use pasejo_server_core::storage::AccountStorage as _;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tempfile::TempDir;

fn authorized(settings: &Settings, token: &str, store: &str) -> Authorized {
    settings.credentials.authorize(Some(token), store).unwrap()
}

fn sync<T>(work: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(work)
}

struct Admin {
    client: Client,
    identity: age::x25519::Identity,
}

impl Admin {
    fn identities(&self) -> Vec<Box<dyn age::Identity>> {
        vec![Box::new(self.identity.clone())]
    }
}

fn clock(harness: &Harness) -> Clock {
    let clock = Arc::clone(&harness.state.clock);
    Arc::new(move || clock.now())
}

async fn admin(harness: &Harness) -> Admin {
    let identity = age::x25519::Identity::generate();
    let device = DeviceIdentity {
        id: Id::random(),
        signer: std::sync::Arc::new(CompositeKey::generate()),
        kind: DeviceKind::Age,
        recipient: identity.to_public().to_string(),
        label: "laptop".into(),
        protection: None,
        attestation: None,
    };
    let mut client = Client::new(
        &harness.url,
        device,
        clock(harness),
        Duration::from_secs(20),
    );
    let authorization = sync(|| client.start_login()).unwrap();
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let page = harness
        .follow_to_callback(&authorization.verification_uri_complete)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let approval = common::between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
    match sync(|| client.poll_login(&authorization)).unwrap() {
        Poll::Done(_) => {}
        other => panic!("{other:?}"),
    }
    Admin { client, identity }
}

/// Alice's organization with a store labelled `prod` holding two secrets
/// and one labelled `billing` holding one, and a bridge configured for it
/// but not approved yet. Tenant `team-a` may read `prod`, by label or
/// identifier; tenant `team-b` may read `prod`, `billing` and `staging`,
/// which does not exist.
struct World {
    harness: Harness,
    alice: Admin,
    log: OrgLog,
    store: Id,
    billing: Id,
    dir: TempDir,
    device_id: Id,
    settings_text: String,
    url: String,
    team_a: String,
    team_b: String,
}

async fn world() -> World {
    world_with(BridgeDevice::generate()).await
}

async fn world_with(device: BridgeDevice) -> World {
    world_on(Harness::start().await, device).await
}

/// Serves a bridge with `settings`, which takes its time from `harness`.
async fn serve(harness: &Harness, settings: Settings) -> String {
    let device = BridgeDevice::load(&settings.config.device_file).unwrap();
    let bridge = Bridge::with_clock(&settings, device, clock(harness));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = router(AppState {
        bridge: Arc::new(Mutex::new(bridge)),
        credentials: Arc::new(settings.credentials),
    });
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    url
}

async fn world_on(harness: Harness, device: BridgeDevice) -> World {
    let alice = admin(&harness).await;
    let org = Id::random();
    let mut log = sync(|| alice.client.create_org(org, "Acme", OrgSettings::default())).unwrap();
    let (ring, snapshot) = sync(|| alice.client.new_store(&mut log, "prod")).unwrap();
    let mut changes = Changes::default();
    changes.secrets.insert(
        "db".into(),
        Some("hunter2\nuser:   app\nhost: db.internal".into()),
    );
    changes.secrets.insert("api/key".into(), Some("k3y".into()));
    sync(|| alice.client.commit(&log, &ring, &snapshot, &changes)).unwrap();
    let (billing_ring, billing) = sync(|| alice.client.new_store(&mut log, "billing")).unwrap();
    let mut changes = Changes::default();
    changes
        .secrets
        .insert("invoices".into(), Some("b1ll".into()));
    sync(|| alice.client.commit(&log, &billing_ring, &billing, &changes)).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let device_id = device.id;
    device.create(&dir.path().join("device.json")).unwrap();
    std::fs::write(
        dir.path().join("token"),
        harness.workload_jwt("system:serviceaccount:ci:bridge", "pasejo-server", 600),
    )
    .unwrap();
    let (team_a, hash_a) = pasejo_bridge::credential();
    let (team_b, hash_b) = pasejo_bridge::credential();
    let settings_text = format!(
        "server = \"{}\"\norg = \"{org}\"\ngenesis = \"{}\"\ndevice_file = \"{}\"\nworkload_token_file = \"{}\"\nlabel = \"cluster-1\"\ntimeout_seconds = 5\n[[credentials]]\ntenant = \"team-a\"\ntoken_sha256 = \"{hash_a}\"\nstores = [\"prod\", \"{}\"]\n[[credentials]]\ntenant = \"team-b\"\ntoken_sha256 = \"{hash_b}\"\nstores = [\"prod\", \"billing\", \"staging\"]\n",
        harness.url,
        b64(&log.genesis_hash().0),
        dir.path().join("device.json").display(),
        dir.path().join("token").display(),
        snapshot.store,
    );
    let url = serve(&harness, Settings::parse(&settings_text).unwrap()).await;
    World {
        harness,
        alice,
        log,
        store: snapshot.store,
        billing: billing.store,
        dir,
        device_id,
        settings_text,
        url,
        team_a: team_a.to_string(),
        team_b: team_b.to_string(),
    }
}

impl World {
    async fn get(&self, path: &str, token: Option<&str>) -> (StatusCode, Value) {
        let mut request = self.harness.http.get(format!("{}{path}", self.url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some("no-store"),
            "{path}"
        );
        (status, response.json().await.unwrap())
    }

    async fn value(&self, path: &str) -> String {
        let (status, body) = self.get(path, Some(&self.team_a)).await;
        assert_eq!(status, StatusCode::OK, "{path}: {body}");
        body["value"].as_str().unwrap().to_owned()
    }

    /// Alice makes the bridge's machine user a member, approves its
    /// device, grants it `prod` and `billing` and wraps the keys for them.
    fn approve(&mut self) {
        let org = self.log.state().org;
        let enrollment = self
            .alice
            .client
            .enrollments(org)
            .unwrap()
            .into_iter()
            .find(|enrollment| enrollment.device.id == self.device_id)
            .expect("the bridge enrolled itself");
        assert_eq!(enrollment.device.label, "cluster-1");
        assert!(enrollment.user_email.is_empty());
        assert_eq!(enrollment.user_name, "ci");
        assert!(enrollment.user_machine);
        let machine = enrollment.device.user;
        self.alice
            .client
            .append_fresh(
                &mut self.log,
                Body::MemberRole {
                    user: machine,
                    role: RoleChange::Member,
                },
            )
            .unwrap();
        self.alice
            .client
            .append_fresh(
                &mut self.log,
                Body::DeviceAdd {
                    device: enrollment.device,
                },
            )
            .unwrap();
        self.grant(StoreRoleChange::Reader);
        self.grant_store(self.billing, StoreRoleChange::Reader);
    }

    fn machine(&self) -> Id {
        let org = self.log.state().org;
        self.alice
            .client
            .users(org)
            .unwrap()
            .into_iter()
            .find(|user| user.machine)
            .unwrap()
            .id
    }

    fn grant(&mut self, role: StoreRoleChange) {
        self.grant_store(self.store, role);
    }

    fn grant_store(&mut self, store: Id, role: StoreRoleChange) {
        let machine = self.machine();
        self.alice
            .client
            .grant(&mut self.log, store, Principal::User(machine), role, None)
            .unwrap();
        self.alice
            .client
            .run_actions(
                &mut self.log,
                &self.alice.identities(),
                &common::unpinned_server_key(),
                &Policy::default(),
                &common::FACTS,
            )
            .unwrap();
    }

    async fn tenant_reads(&self) -> Vec<String> {
        let org = self.log.state().org.to_string();
        audit::events(&self.harness.state, &org, 0, 10_000)
            .await
            .unwrap()
            .into_iter()
            .filter(|event| event.action == "object.read")
            .filter_map(|event| event.detail)
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridge_enrolls_waits_for_approval_and_then_serves_values() {
    let mut world = world().await;
    assert_eq!(world.get("/healthz", None).await.0, StatusCode::OK);

    // Credentials come first, whatever the device's state.
    let (status, body) = world.get("/v1/secrets/prod/db", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    let (status, _) = world
        .get("/v1/secrets/prod/db", Some("pasejo-bridge-wrong"))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // An unapproved device answers 503 and enrolls itself.
    let (status, body) = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(
        body["error"]
            .as_str()
            .unwrap()
            .contains("waits for approval"),
        "{body}"
    );
    let (status, _) = world.get("/readyz", None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    // Asking again keeps the single enrollment.
    let (status, _) = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let pending = sync(|| world.alice.client.enrollments(world.log.state().org)).unwrap();
    assert_eq!(pending.len(), 1);

    sync(|| world.approve());
    let (status, body) = world.get("/readyz", None).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    assert_eq!(
        world.value("/v1/secrets/prod/db").await,
        "hunter2\nuser:   app\nhost: db.internal"
    );
    assert_eq!(world.value("/v1/secrets/prod/db?line=1").await, "hunter2");
    assert_eq!(
        world.value("/v1/secrets/prod/db?line=-1").await,
        "host: db.internal"
    );
    assert_eq!(world.value("/v1/secrets/prod/db?field=user").await, "app");
    assert_eq!(world.value("/v1/secrets/prod/api/key").await, "k3y");
    assert_eq!(
        world
            .value(&format!("/v1/secrets/{}/db?field=host", world.store))
            .await,
        "db.internal"
    );

    let (status, _) = world
        .get("/v1/secrets/prod/db?field=password", Some(&world.team_a))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let (status, _) = world
        .get("/v1/secrets/prod/db?line=9", Some(&world.team_a))
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    for bad in [
        "line=0",
        "line=x",
        "line=1&field=user",
        "colour=red",
        "field=",
    ] {
        let (status, body) = world
            .get(&format!("/v1/secrets/prod/db?{bad}"), Some(&world.team_a))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }

    // Only a name absent from the verified index is gone.
    let (status, _) = world
        .get("/v1/secrets/prod/missing", Some(&world.team_a))
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A store a credential lists but no store is called stays unavailable.
    let (status, body) = world
        .get("/v1/secrets/staging/db", Some(&world.team_b))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body["error"].as_str().unwrap().contains("'staging'"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_read_is_audited_under_its_tenant() {
    let mut world = world().await;
    let _ = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    sync(|| world.approve());
    world.value("/v1/secrets/prod/db").await;
    let (status, _) = world
        .get("/v1/secrets/prod/api/key", Some(&world.team_b))
        .await;
    assert_eq!(status, StatusCode::OK);
    let reads = world.tenant_reads().await;
    assert_eq!(reads, vec!["tenant team-a", "tenant team-b"], "{reads:?}");
    // A name absent from the index never reaches the server.
    let _ = world
        .get("/v1/secrets/prod/missing", Some(&world.team_b))
        .await;
    assert_eq!(world.tenant_reads().await.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn losing_the_grant_makes_reads_unavailable_and_never_not_found() {
    let mut world = world().await;
    let _ = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    sync(|| world.approve());
    world.value("/v1/secrets/prod/db").await;
    sync(|| world.grant(StoreRoleChange::None));
    for path in [
        "/v1/secrets/prod/db",
        &format!("/v1/secrets/{}/db", world.store),
    ] {
        let (status, body) = world.get(path, Some(&world.team_a)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_server_or_unreadable_token_is_unavailable() {
    let world = world().await;
    let unreachable = world
        .settings_text
        .replace(&world.harness.url, "http://127.0.0.1:9");
    let settings = Settings::parse(&unreachable).unwrap();
    let read_prod = authorized(&settings, &world.team_a, "prod");
    let mut bridge = Bridge::new(
        &settings,
        BridgeDevice::load(&settings.config.device_file).unwrap(),
    );
    let failure = sync(|| bridge.read(&read_prod, "db", &Part::All)).unwrap_err();
    assert!(matches!(failure, Failure::Unavailable(_)), "{failure:?}");

    std::fs::remove_file(world.dir.path().join("token")).unwrap();
    let settings = Settings::parse(&world.settings_text).unwrap();
    let mut bridge = Bridge::new(
        &settings,
        BridgeDevice::load(&settings.config.device_file).unwrap(),
    );
    let Failure::Unavailable(message) =
        sync(|| bridge.read(&read_prod, "db", &Part::All)).unwrap_err()
    else {
        panic!("expected unavailable");
    };
    assert!(message.contains("workload token"), "{message}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_bridge_signs_in_with_a_token_command() {
    let mut world = world().await;
    let token = world.dir.path().join("token");
    let settings_text = world.settings_text.clone();
    let read_prod = authorized(
        &Settings::parse(&settings_text).unwrap(),
        &world.team_a,
        "prod",
    );
    let with_command = |command: &str| {
        let text = settings_text.replace(
            &format!("workload_token_file = \"{}\"", token.display()),
            &format!("workload_token_command = {command}"),
        );
        let settings = Settings::parse(&text).unwrap();
        assert!(settings.config.workload_token_file.is_none());
        Bridge::new(
            &settings,
            BridgeDevice::load(&settings.config.device_file).unwrap(),
        )
    };

    let mut bridge = with_command(&format!("[\"cat\", \"{}\"]", token.display()));
    let Failure::Unavailable(message) =
        sync(|| bridge.read(&read_prod, "db", &Part::All)).unwrap_err()
    else {
        panic!("expected unavailable");
    };
    assert!(message.contains("waits for approval"), "{message}");
    sync(|| world.approve());
    let value = sync(|| bridge.read(&read_prod, "db", &Part::All)).unwrap();
    assert!(!value.is_empty());

    let mut failing = with_command("[\"sh\", \"-c\", \"exit 3\"]");
    let Failure::Unavailable(message) =
        sync(|| failing.read(&read_prod, "db", &Part::All)).unwrap_err()
    else {
        panic!("expected unavailable");
    };
    assert!(
        message.contains("workload token command sh failed"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_machine_sessions_name_a_tenant_and_labels_are_checked() {
    let mut world = world().await;
    let _ = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    sync(|| world.approve());

    let org = world.log.state().org;
    let ring = sync(|| {
        world
            .alice
            .client
            .keys(&world.log, world.store, &world.alice.identities())
    })
    .unwrap();
    let snapshot = sync(|| world.alice.client.index(&world.log, &ring, None)).unwrap();
    let names = [(pasejo_client::store::Kind::Secret, "db".to_owned())];
    let person = sync(|| {
        world
            .alice
            .client
            .objects_for(&world.log, &ring, &snapshot, &names, Some("team-a"))
    })
    .unwrap_err();
    assert!(person.is(ErrorCode::BadRequest), "{person}");

    // The bridge's own device, signed in as the machine, with a malformed
    // label.
    let device = BridgeDevice::load(&world.dir.path().join("device.json")).unwrap();
    let mut machine = Client::new(
        &world.harness.url,
        device.identity("cluster-1"),
        clock(&world.harness),
        Duration::from_secs(20),
    );
    let token = std::fs::read_to_string(world.dir.path().join("token")).unwrap();
    sync(|| machine.workload_login(&token, None)).unwrap();
    let log = sync(|| machine.fetch_log(org, None, Some(world.log.genesis_hash()))).unwrap();
    let ring = sync(|| machine.keys(&log, world.store, &device.identities())).unwrap();
    let snapshot = sync(|| machine.index(&log, &ring, None)).unwrap();
    for bad in ["", "team a", "ä", &"x".repeat(129)] {
        let error =
            sync(|| machine.objects_for(&log, &ring, &snapshot, &names, Some(bad))).unwrap_err();
        assert!(error.is(ErrorCode::BadRequest), "{bad:?}: {error}");
    }
    let values =
        sync(|| machine.objects_for(&log, &ring, &snapshot, &names, Some("ns/team-c"))).unwrap();
    assert_eq!(values.len(), 1);
    assert!(
        world
            .tenant_reads()
            .await
            .contains(&"tenant ns/team-c".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bridge_devices_sign_with_their_composite_key() {
    let mut world = world().await;
    world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    sync(|| world.approve());
    assert_eq!(world.value("/v1/secrets/prod/db?line=1").await, "hunter2");
    let device = BridgeDevice::load(&world.dir.path().join("device.json")).unwrap();
    let log = sync(|| {
        world
            .alice
            .client
            .fetch_log(world.log.state().org, None, None)
    })
    .unwrap();
    let record = log.state().active_device(world.device_id).unwrap();
    assert_eq!(record.signing_key, device.signer().public_key());
    assert_eq!(record.signing_key.algorithm(), "mldsa87-p384");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_credential_reads_only_the_stores_it_lists() {
    let mut world = world().await;
    let refused = |status: StatusCode, body: &Value, store: &str| {
        assert_eq!(status, StatusCode::FORBIDDEN, "{store}: {body}");
        assert_eq!(body["code"], "store_not_allowed", "{store}: {body}");
        assert_eq!(
            body["error"],
            format!("this credential may not read store '{store}'"),
            "{body}"
        );
    };

    // The allow list is checked before the device is even approved.
    let (status, body) = world
        .get("/v1/secrets/billing/invoices", Some(&world.team_a))
        .await;
    refused(status, &body, "billing");

    let _ = world.get("/v1/secrets/prod/db", Some(&world.team_a)).await;
    sync(|| world.approve());

    // A listed store still works, by label and by the identifier it lists.
    assert_eq!(world.value("/v1/secrets/prod/api/key").await, "k3y");
    assert_eq!(
        world
            .value(&format!("/v1/secrets/{}/api/key", world.store))
            .await,
        "k3y"
    );
    let (status, body) = world
        .get("/v1/secrets/billing/invoices", Some(&world.team_b))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["value"], "b1ll");

    // Tenant A cannot read tenant B's store, by label or by identifier,
    // although the bridge holds its keys; a store nobody holds is refused
    // the same way, and so is a listed store's identifier a credential
    // lists only by label.
    let reads = world.tenant_reads().await.len();
    let billing = world.billing.to_string();
    let prod = world.store.to_string();
    for (token, store) in [
        (&world.team_a, "billing"),
        (&world.team_a, billing.as_str()),
        (&world.team_a, "nowhere"),
        (&world.team_a, "staging"),
        (&world.team_b, "nowhere"),
        (&world.team_b, prod.as_str()),
    ] {
        let (status, body) = world
            .get(&format!("/v1/secrets/{store}/invoices"), Some(token))
            .await;
        refused(status, &body, store);
    }
    // A refused request never reaches the server.
    assert_eq!(world.tenant_reads().await.len(), reads);

    // Credentials still come first.
    let (status, _) = world.get("/v1/secrets/billing/invoices", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A world whose server sits behind `faults`.
async fn faulty_world(faults: &Faults) -> World {
    let options = Options {
        wrap: Some(faults.wrap()),
        ..Options::default()
    };
    world_on(Harness::start_with(options).await, BridgeDevice::generate()).await
}

/// How many of `requests` were sign-ins.
fn sign_ins(requests: &[String]) -> usize {
    requests
        .iter()
        .filter(|request| request.starts_with("POST /v1/auth/workload "))
        .count()
}

const READ: &str = "/v1/secrets/prod/db?line=1";

impl World {
    /// Asserts that `path` answers 503 without the workload token, and
    /// answers the message.
    async fn unavailable(&self, path: &str) -> String {
        let (status, body) = self.get(path, Some(&self.team_a)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}: {body}");
        let token = std::fs::read_to_string(self.dir.path().join("token")).unwrap();
        assert!(!body.to_string().contains(&token), "{path}: {body}");
        body["error"].as_str().unwrap().to_owned()
    }

    /// Lets the bridge enroll and has Alice approve it.
    async fn admit(&mut self) {
        let message = self.unavailable(READ).await;
        assert!(message.contains("waits for approval"), "{message}");
        sync(|| self.approve());
        assert_eq!(self.value(READ).await, "hunter2");
    }

    /// Replaces the bridge by a new process with the configuration `text`.
    async fn restart(&mut self, text: String) {
        self.url = serve(&self.harness, Settings::parse(&text).unwrap()).await;
        self.settings_text = text;
    }

    async fn revoke_sessions(&self) {
        let device = BridgeDevice::load(&self.dir.path().join("device.json")).unwrap();
        let revoked = self
            .harness
            .state
            .db
            .revoke_sessions_of_key(&device.signer().public_key(), self.log.state().org)
            .await
            .unwrap();
        assert!(revoked > 0);
    }

    /// Reads, and then asks for readiness, each with a session the server
    /// revoked.
    async fn replaces_revoked_sessions(&self, faults: &Faults) {
        let reads = self.tenant_reads().await.len();
        self.revoke_sessions().await;
        faults.take();
        assert_eq!(self.value(READ).await, "hunter2");
        assert_eq!(sign_ins(&faults.take()), 1);
        assert_eq!(self.tenant_reads().await.len(), reads + 1);

        self.revoke_sessions().await;
        let (status, body) = self.get("/readyz", None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(sign_ins(&faults.take()), 1);
        assert_eq!(self.value(READ).await, "hunter2");
        assert_eq!(sign_ins(&faults.take()), 0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_the_server_revoked_is_replaced_within_the_request() {
    let faults = Faults::default();
    let mut world = faulty_world(&faults).await;
    world.admit().await;
    world.replaces_revoked_sessions(&faults).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_request_of_a_read_renews_an_ended_session_once() {
    let faults = Faults::default();
    let mut world = faulty_world(&faults).await;

    // A bridge that waits for approval learns of its ended session from the
    // enrollment as well.
    world.unavailable(READ).await;
    let device = world.device_id.to_string().leak();
    faults.take();
    faults.add("GET", device, Fault::Coded(ErrorCode::Unauthorized));
    let message = world.unavailable("/readyz").await;
    assert!(message.contains("waits for approval"), "{message}");
    assert_eq!(sign_ins(&faults.take()), 1);

    sync(|| world.approve());
    assert_eq!(world.value(READ).await, "hunter2");
    let requests = [
        ("GET", "/log"),
        ("GET", "/stores"),
        ("GET", "/keys"),
        ("GET", "/index"),
        ("POST", "/objects"),
    ];
    for (method, suffix) in requests {
        faults.take();
        faults.add(method, suffix, Fault::Coded(ErrorCode::Unauthorized));
        assert_eq!(world.value(READ).await, "hunter2", "{suffix}");
        assert_eq!(sign_ins(&faults.take()), 1, "{suffix}");
    }

    // Looking for a label in every store stops at the ended session too.
    for suffix in ["/keys", "/index"] {
        world.restart(world.settings_text.clone()).await;
        assert_eq!(world.get("/readyz", None).await.0, StatusCode::OK);
        faults.take();
        faults.add("GET", suffix, Fault::Coded(ErrorCode::Unauthorized));
        assert_eq!(world.value(READ).await, "hunter2", "{suffix}");
        assert_eq!(sign_ins(&faults.take()), 1, "{suffix}");
    }

    // A session the server refuses right after it started it is not
    // replaced, and the bridge pauses.
    for _ in 0..2 {
        faults.add("GET", "/stores", Fault::Coded(ErrorCode::Unauthorized));
    }
    let message = world.unavailable(READ).await;
    assert_eq!(sign_ins(&faults.take()), 1);
    assert_eq!(world.unavailable("/readyz").await, message);
    assert_eq!(faults.take(), [""; 0]);
    world.harness.advance(10_000);
    assert_eq!(world.value(READ).await, "hunter2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_request_proof_is_no_reason_to_sign_in_again() {
    let faults = Faults::default();
    let mut world = faulty_world(&faults).await;
    world.admit().await;
    faults.take();
    faults.add("GET", "/log", Fault::Coded(ErrorCode::InvalidProof));
    world.unavailable(READ).await;
    assert_eq!(sign_ins(&faults.take()), 0);
    assert_eq!(world.value(READ).await, "hunter2");
    assert_eq!(sign_ins(&faults.take()), 0);
}

/// A front that answers every request for a whole log with its first
/// entries only, once `kept` says how many.
async fn cut_log(kept: Arc<AtomicUsize>, request: Request, next: Next) -> axum::response::Response {
    let kept = kept.load(Ordering::SeqCst);
    let cut = kept > 0
        && request.method() == "GET"
        && request.uri().path().ends_with("/log")
        && request.uri().query().is_none();
    let response = next.run(request).await;
    if !cut {
        return response;
    }
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let mut page: LogPage = serde_json::from_slice(&body).unwrap();
    assert!(page.entries.len() > kept);
    page.entries.truncate(kept);
    axum::response::Response::new(HttpBody::from(serde_json::to_vec(&page).unwrap()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_failed_request_makes_the_bridge_accept_a_log_cut_short() {
    let faults = Faults::default();
    let kept = Arc::new(AtomicUsize::new(0));
    let front = faults.wrap();
    let counter = Arc::clone(&kept);
    let options = Options {
        wrap: Some(Arc::new(move |router| {
            let kept = Arc::clone(&counter);
            front(router.layer(from_fn(move |request, next| {
                cut_log(Arc::clone(&kept), request, next)
            })))
        })),
        ..Options::default()
    };
    let harness = Harness::start_with(options).await;
    let mut world = world_on(harness, BridgeDevice::generate()).await;
    let founded = world.log.entries().len();
    world.admit().await;
    kept.store(founded, Ordering::SeqCst);

    faults.add("GET", "/log", Fault::Coded(ErrorCode::Unavailable));
    world.unavailable(READ).await;
    assert_eq!(world.value(READ).await, "hunter2");

    faults.add("GET", "/log", Fault::Coded(ErrorCode::Forbidden));
    faults.add("POST", "/enrollments", Fault::Coded(ErrorCode::Conflict));
    assert_eq!(world.value(READ).await, "hunter2");
    faults.take();

    // The front does cut the log for a bridge that holds none.
    world.restart(world.settings_text.clone()).await;
    let message = world.unavailable(READ).await;
    assert!(message.contains("already active"), "{message}");
}

/// A world whose bridge signs in by the SPIFFE ID `ci`, which the
/// organization binds to a machine. The bridge reaches the server as
/// `localhost`, a name its public URL does not have.
struct Bound {
    world: World,
    faults: Faults,
    issuer: Issuer,
    machine: Id,
    _bundle: TempDir,
}

fn spiffe_id(path: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/{path}")).unwrap()
}

async fn bound_world() -> Bound {
    let bundle = tempfile::tempdir().unwrap();
    let issuer = Issuer::new("one");
    let file = bundle.path().join("bundle.json");
    let keys = json!({ "keys": [issuer.jwk("jwt-svid")] });
    std::fs::write(&file, keys.to_string()).unwrap();
    let faults = Faults::default();
    let options = Options {
        extra: format!(
            "\n[[spiffe]]\ntrust_domain = \"{DOMAIN}\"\nbundle_file = \"{}\"\n",
            file.display()
        ),
        wrap: Some(faults.wrap()),
        ..Options::default()
    };
    let harness = Harness::start_with(options).await;
    let mut world = world_on(harness, BridgeDevice::generate()).await;
    let machine = users::machine(&world.harness.state, "bridge")
        .await
        .unwrap();
    sync(|| {
        world.append(Body::SpiffeTrust(SpiffeTrust {
            trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
            trusted: true,
        }));
        world.append(Body::MemberRole {
            user: machine,
            role: RoleChange::Member,
        });
    });
    let internal = world.harness.url.replace("127.0.0.1", "localhost");
    assert_ne!(internal, world.harness.url);
    let text = format!(
        "workload_sign_in = \"binding\"\n{}",
        world.settings_text.replace(&world.harness.url, &internal)
    );
    world.restart(text).await;
    let bound = Bound {
        world,
        faults,
        issuer,
        machine,
        _bundle: bundle,
    };
    bound.write_token(&bound.token("ci", &bound.audience()));
    bound
}

impl World {
    fn append(&mut self, body: Body) {
        self.alice.client.append_fresh(&mut self.log, body).unwrap();
    }
}

impl Bound {
    fn device(&self) -> BridgeDevice {
        BridgeDevice::load(&self.world.dir.path().join("device.json")).unwrap()
    }

    /// The audience `pasejo-bridge audience` prints for the server's public
    /// URL.
    fn audience(&self) -> String {
        self.device().audience(&self.world.harness.url).unwrap()
    }

    /// A token that lives five minutes by the server's clock.
    fn token(&self, path: &str, audience: &str) -> String {
        let exp = self.world.harness.now() / 1_000 + 300;
        self.issuer.token(spiffe_id(path).as_str(), audience, exp)
    }

    fn write_token(&self, token: &str) {
        std::fs::write(self.world.dir.path().join("token"), token).unwrap();
    }

    /// Has Alice bind the machine to `path`, listing the bridge's device.
    fn bind(&mut self, path: Option<&str>) {
        let digest = self.device().identity("").record(self.machine).digest();
        let record = MemberWorkload {
            user: self.machine,
            spiffe_id: path.map(spiffe_id),
            devices: vec![digest],
        };
        sync(|| self.world.append(Body::MemberWorkload(record)));
    }

    /// Binds the machine, lets the bridge enroll, and has Alice approve its
    /// device and grant it `prod`.
    async fn admit(&mut self) {
        self.bind(Some("ci"));
        let message = self.world.unavailable(READ).await;
        assert!(message.contains("waits for approval"), "{message}");
        sync(|| {
            let org = self.world.log.state().org;
            let waiting = self.world.alice.client.enrollments(org).unwrap();
            assert_eq!(waiting.len(), 1);
            let device = waiting.into_iter().next().unwrap().device;
            assert_eq!(device.user, self.machine);
            self.world.append(Body::DeviceAdd { device });
            self.world.grant(StoreRoleChange::Reader);
        });
        assert_eq!(self.world.value(READ).await, "hunter2");
    }

    /// The details of the sessions the organization's chain records for
    /// the bound workload.
    async fn sessions(&self) -> usize {
        let org = self.world.log.state().org.to_string();
        audit::events(&self.world.harness.state, &org, 0, 10_000)
            .await
            .unwrap()
            .into_iter()
            .filter(|event| {
                event.action == "auth.session" && event.actor_user == Some(self.machine)
            })
            .filter_map(|event| event.detail)
            .filter(|detail| detail.contains(spiffe_id("ci").as_str()))
            .count()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_bridge_signs_in_with_its_own_svid() {
    let mut bound = bound_world().await;
    bound.admit().await;
    assert_eq!(bound.sessions().await, 1);
    bound.world.replaces_revoked_sessions(&bound.faults).await;
    let before = bound.sessions().await;

    #[cfg(unix)]
    {
        let token = bound.world.dir.path().join("token");
        let text = bound.world.settings_text.replace(
            &format!("workload_token_file = \"{}\"", token.display()),
            &format!(
                "workload_token_command = [\"cat\", \"{}\"]",
                token.display()
            ),
        );
        assert_ne!(text, bound.world.settings_text);
        bound.world.restart(text).await;
        assert_eq!(bound.world.value(READ).await, "hunter2");
        assert_eq!(bound.sessions().await, before + 1);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn svids_for_another_key_server_or_workload_sign_no_bridge_in() {
    let mut bound = bound_world().await;
    bound.bind(Some("ci"));
    let url = &bound.world.harness.url;
    let hint = "the token's audience has to be the one `pasejo-bridge audience` prints for the server's public URL";
    let cases = [
        ("ci", BridgeDevice::generate().audience(url).unwrap(), true),
        (
            "ci",
            bound.device().audience("https://pasejo.example").unwrap(),
            true,
        ),
        ("unbound", bound.audience(), false),
    ];
    for (path, audience, hinted) in cases {
        bound.write_token(&bound.token(path, &audience));
        for request in [READ, "/readyz"] {
            bound.faults.take();
            let message = bound.world.unavailable(request).await;
            assert!(
                message.starts_with("the server refused the sign-in: "),
                "{message}"
            );
            assert_eq!(message.ends_with(hint), hinted, "{message}");
            assert_eq!(bound.faults.take().len(), 1, "{message}");

            // Until the pause is over, nothing asks the server.
            bound.world.harness.advance(5_000);
            for request in [READ, "/readyz"] {
                assert_eq!(bound.world.unavailable(request).await, message);
            }
            assert_eq!(bound.faults.take(), [""; 0]);
            bound.world.harness.advance(5_000);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_bridge_signs_in_again_when_its_svid_expired() {
    let mut bound = bound_world().await;
    bound.admit().await;
    bound.world.harness.advance(300_000);
    bound.write_token(&bound.token("ci", &bound.audience()));
    bound.faults.take();
    assert_eq!(bound.world.value(READ).await, "hunter2");
    assert_eq!(sign_ins(&bound.faults.take()), 1);

    bound.world.harness.advance(300_000);
    let message = bound.world.unavailable(READ).await;
    assert!(message.contains("refused the sign-in"), "{message}");
    assert_eq!(bound.faults.take().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unbound_bridge_pauses_until_it_is_bound_again() {
    let mut bound = bound_world().await;
    bound.admit().await;
    bound.bind(None);
    bound.faults.take();
    let message = bound.world.unavailable(READ).await;
    assert!(message.contains("binds no machine"), "{message}");
    assert_eq!(sign_ins(&bound.faults.take()), 1);

    bound.bind(Some("ci"));
    bound.faults.take();
    for request in [READ, "/readyz"] {
        assert_eq!(bound.world.unavailable(request).await, message);
    }
    assert_eq!(bound.faults.take(), [""; 0]);
    bound.world.harness.advance(10_000);
    assert_eq!(bound.world.value(READ).await, "hunter2");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn machine_sign_in_serves_the_bound_bridge_and_no_other() {
    let mut bound = bound_world().await;
    bound.admit().await;
    let setting = PolicySetting {
        scope: Scope::Server,
        value: json!("spiffe"),
    };
    sync(|| {
        bound.world.append(Body::OrgPolicy {
            set: [("machine_sign_in".to_owned(), setting)].into(),
            unset: Vec::new(),
        });
    });
    assert_eq!(bound.world.value(READ).await, "hunter2");

    bound.write_token(&bound.world.harness.workload_jwt(
        "system:serviceaccount:ci:bridge",
        "pasejo-server",
        600,
    ));
    let text = bound.world.settings_text.replace(
        "workload_sign_in = \"binding\"",
        "workload_sign_in = \"rules\"",
    );
    bound.world.restart(text).await;
    let message = bound.world.unavailable(READ).await;
    assert!(
        message.contains("machines sign in through a SPIFFE ID"),
        "{message}"
    );
}
