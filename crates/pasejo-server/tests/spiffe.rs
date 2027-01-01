// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Machines signed in by the SPIFFE ID an organization's log binds to them:
//! what their sessions reach, and when they end.

#![allow(clippy::unwrap_used)]

mod common;

use std::collections::BTreeSet;

use common::{Harness, Member, Options, Reply};
use pasejo_protocol::api::{
    Append, AuditPage, Cosign, CreateMachine, Enrollments, Me, OrgCreation, Proposal,
    TokenResponse, UserSummary, Users,
};
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::encoding::{Bytes, Hash};
use pasejo_protocol::envelope::{Context, Signature, Signer as _, sign};
use pasejo_protocol::log::{Approval, Body, MemberWorkload, RoleChange, Settings, SpiffeTrust};
use pasejo_protocol::spiffe::{SpiffeId, TrustDomain};
use pasejo_protocol::{Id, Millis};
use pasejo_server::auth::{Binding, create_bound_session};
use pasejo_server::plans::set_plan;
use pasejo_server::users;
use pasejo_server_core::plans::Status;
use pasejo_server_core::storage::MachineStorage as _;
use pasejo_server_core::workloads::MAX_MACHINES;
use reqwest::{Method, StatusCode};
use serde_json::Value;

const DOMAIN: &str = "example.org";
const HOUR: Millis = 3_600_000;

fn spiffe_id(path: &str) -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/{path}")).unwrap()
}

async fn trust(admin: &Member, org: Id, trusted: bool) {
    let trust = SpiffeTrust {
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        trusted,
    };
    admin
        .append(org, Body::SpiffeTrust(trust))
        .await
        .ok::<Value>();
}

async fn bind(admin: &Member, org: Id, user: Id, path: Option<&str>, devices: &[Hash]) -> Reply {
    let mut devices = devices.to_vec();
    devices.sort_unstable();
    let record = MemberWorkload {
        user,
        spiffe_id: path.map(spiffe_id),
        devices,
    };
    admin.append(org, Body::MemberWorkload(record)).await
}

async fn role(admin: &Member, org: Id, user: Id, role: RoleChange) {
    admin
        .append(org, Body::MemberRole { user, role })
        .await
        .ok::<Value>();
}

/// The binding `user` has in `org` now.
async fn binding(admin: &Member, org: Id, user: Id) -> Binding {
    let log = admin.log(org).await;
    let workload = &log.state().workloads[&user];
    Binding {
        org,
        spiffe_id: workload.spiffe_id.clone().unwrap(),
        seq: workload.bound_seq.unwrap(),
    }
}

/// A device of `user` holding a session that `binding` started.
async fn bound(harness: &Harness, user: Id, binding: &Binding, key: &CompositeKey) -> Member {
    let (token, expires) = create_bound_session(
        &harness.state,
        user,
        &key.public_key(),
        binding,
        harness.now() + HOUR,
    )
    .await
    .unwrap();
    Member::new(harness.client(
        key.clone(),
        TokenResponse {
            token,
            expires,
            user: Some(user),
        },
    ))
}

/// An organization of `admin` that trusts the domain and has `user` as a
/// member bound to `path`.
async fn org_with(
    harness: &Harness,
    admin: &Member,
    user: Id,
    path: &str,
    settings: Settings,
) -> (Id, Binding) {
    let org = harness.org(admin, settings).await;
    trust(admin, org, true).await;
    role(admin, org, user, RoleChange::Member).await;
    bind(admin, org, user, Some(path), &[]).await.ok::<Value>();
    (org, binding(admin, org, user).await)
}

/// Where a route stands for a session confined to an organization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// Served for the session's own organization.
    Own,
    /// Served outside any organization.
    Outside,
    Denied,
    /// The route takes no session.
    NoSession,
}

/// Every route of the server. A new one is classified here before the
/// tests pass.
const ROUTES: &[(&str, &str, Class)] = &[
    ("GET", "/v1/server", Class::NoSession),
    ("POST", "/v1/auth/device", Class::NoSession),
    ("POST", "/v1/auth/token", Class::NoSession),
    ("POST", "/v1/auth/web", Class::NoSession),
    ("POST", "/v1/auth/app", Class::NoSession),
    ("POST", "/v1/auth/workload", Class::NoSession),
    ("POST", "/v1/auth/emergency", Class::NoSession),
    ("POST", "/v1/auth/paper/challenge", Class::NoSession),
    ("POST", "/v1/auth/paper", Class::NoSession),
    ("POST", "/v1/auth/logout", Class::Outside),
    ("GET", "/v1/me", Class::Outside),
    ("POST", "/v1/orgs", Class::Denied),
    ("POST", "/v1/invitations/redeem", Class::Denied),
    ("POST", "/v1/billing/{provider}", Class::NoSession),
    ("GET", "/v1/orgs/{org}/log", Class::Own),
    ("POST", "/v1/orgs/{org}/log", Class::Own),
    ("GET", "/v1/orgs/{org}/log/proposals", Class::Own),
    ("POST", "/v1/orgs/{org}/log/proposals", Class::Own),
    (
        "POST",
        "/v1/orgs/{org}/log/proposals/{id}/cosign",
        Class::Own,
    ),
    ("GET", "/v1/orgs/{org}/enrollments", Class::Own),
    ("POST", "/v1/orgs/{org}/enrollments", Class::Own),
    ("GET", "/v1/orgs/{org}/enrollments/{device}", Class::Own),
    ("DELETE", "/v1/orgs/{org}/enrollments/{device}", Class::Own),
    ("GET", "/v1/orgs/{org}/users", Class::Own),
    ("GET", "/v1/orgs/{org}/plan", Class::Own),
    ("GET", "/v1/orgs/{org}/invitations", Class::Own),
    ("POST", "/v1/orgs/{org}/invitations", Class::Own),
    ("DELETE", "/v1/orgs/{org}/invitations/{id}", Class::Own),
    ("GET", "/v1/orgs/{org}/machines", Class::Own),
    ("POST", "/v1/orgs/{org}/machines", Class::Own),
    ("GET", "/v1/orgs/{org}/actions", Class::Own),
    ("GET", "/v1/orgs/{org}/stores", Class::Own),
    ("GET", "/v1/orgs/{org}/recovery", Class::Own),
    ("GET", "/v1/orgs/{org}/export", Class::Own),
    ("GET", "/v1/orgs/{org}/stores/{store}/keys", Class::Own),
    ("POST", "/v1/orgs/{org}/stores/{store}/epochs", Class::Own),
    (
        "POST",
        "/v1/orgs/{org}/stores/{store}/wrappings",
        Class::Own,
    ),
    ("GET", "/v1/orgs/{org}/stores/{store}/index", Class::Own),
    ("GET", "/v1/orgs/{org}/stores/{store}/lookup", Class::Own),
    ("POST", "/v1/orgs/{org}/stores/{store}/objects", Class::Own),
    (
        "POST",
        "/v1/orgs/{org}/stores/{store}/offline-reads",
        Class::Own,
    ),
    ("POST", "/v1/orgs/{org}/stores/{store}/commits", Class::Own),
    ("GET", "/v1/orgs/{org}/stores/{store}/rotation", Class::Own),
    ("POST", "/v1/orgs/{org}/stores/{store}/purge", Class::Own),
    ("GET", "/v1/orgs/{org}/audit", Class::Own),
    ("GET", "/v1/orgs/{org}/audit/checkpoints", Class::Own),
    ("GET", "/v1/orgs/{org}/audit/tree", Class::Own),
    (
        "POST",
        "/v1/orgs/{org}/audit/checkpoints/{seq}/cosign",
        Class::Own,
    ),
    ("GET", "/v1/orgs/{org}/reviews", Class::Own),
    ("POST", "/v1/orgs/{org}/reviews", Class::Own),
    ("POST", "/v1/orgs/{org}/reviews/{id}/decisions", Class::Own),
    ("GET", "/v1/orgs/{org}/scim-tokens", Class::Own),
    ("POST", "/v1/orgs/{org}/scim-tokens", Class::Own),
    ("DELETE", "/v1/orgs/{org}/scim-tokens/{id}", Class::Own),
    ("GET", "/v1/orgs/{org}/webhook", Class::Own),
    ("PUT", "/v1/orgs/{org}/webhook", Class::Own),
    ("DELETE", "/v1/orgs/{org}/webhook", Class::Own),
    ("POST", "/v1/orgs/{org}/webhook/rotate", Class::Own),
    ("POST", "/v1/orgs/{org}/billing/portal", Class::Own),
    ("GET", "/v1/audit", Class::Denied),
    ("GET", "/v1/audit/checkpoints", Class::Denied),
    ("GET", "/v1/audit/tree", Class::Denied),
    ("GET", "/v1/audit/trees", Class::Outside),
    ("GET", "/v1/me/audit", Class::Denied),
    ("GET", "/v1/me/audit/checkpoints", Class::Denied),
    ("GET", "/v1/me/audit/tree", Class::Denied),
    ("GET", "/v1/me/sessions", Class::Denied),
    ("POST", "/v1/me/sessions/revoke-others", Class::Denied),
    ("DELETE", "/v1/me/sessions/{id}", Class::Denied),
    ("POST", "/v1/break-glass/login", Class::NoSession),
    ("POST", "/v1/break-glass/emergency", Class::Denied),
    ("GET", "/v1/break-glass/users", Class::Denied),
    ("GET", "/v1/break-glass/orgs", Class::Denied),
    ("POST", "/v1/break-glass/users/{id}/suspend", Class::Denied),
    (
        "POST",
        "/v1/break-glass/users/{id}/reactivate",
        Class::Denied,
    ),
    (
        "POST",
        "/v1/break-glass/users/{id}/sessions/revoke",
        Class::Denied,
    ),
    (
        "GET",
        "/scim/v2/{org}/ServiceProviderConfig",
        Class::NoSession,
    ),
    ("GET", "/scim/v2/{org}/ResourceTypes", Class::NoSession),
    ("GET", "/scim/v2/{org}/Schemas", Class::NoSession),
    ("GET", "/scim/v2/{org}/Users", Class::NoSession),
    ("POST", "/scim/v2/{org}/Users", Class::NoSession),
    ("GET", "/scim/v2/{org}/Users/{id}", Class::NoSession),
    ("PUT", "/scim/v2/{org}/Users/{id}", Class::NoSession),
    ("PATCH", "/scim/v2/{org}/Users/{id}", Class::NoSession),
    ("DELETE", "/scim/v2/{org}/Users/{id}", Class::NoSession),
    ("GET", "/scim/v2/{org}/Groups", Class::NoSession),
    ("POST", "/scim/v2/{org}/Groups", Class::NoSession),
    ("GET", "/scim/v2/{org}/Groups/{id}", Class::NoSession),
    ("PUT", "/scim/v2/{org}/Groups/{id}", Class::NoSession),
    ("PATCH", "/scim/v2/{org}/Groups/{id}", Class::NoSession),
    ("DELETE", "/scim/v2/{org}/Groups/{id}", Class::NoSession),
    ("GET", "/auth/verify", Class::NoSession),
    ("GET", "/auth/web/start", Class::NoSession),
    ("GET", "/auth/app/start", Class::NoSession),
    ("GET", "/auth/callback", Class::NoSession),
    ("POST", "/auth/verify/approve", Class::NoSession),
    ("GET", "/auth/signup", Class::NoSession),
    ("GET", "/auth/account", Class::NoSession),
    ("GET", "/auth/oidc", Class::NoSession),
    ("POST", "/auth/passkey/sign-in/options", Class::NoSession),
    ("POST", "/auth/passkey/sign-in", Class::NoSession),
    ("POST", "/auth/passkey/sign-up/options", Class::NoSession),
    ("POST", "/auth/passkey/sign-up", Class::NoSession),
    ("POST", "/auth/passkey/recover", Class::NoSession),
    ("POST", "/auth/passkey/add/options", Class::NoSession),
    ("POST", "/auth/passkey/add", Class::NoSession),
    ("POST", "/auth/passkey/remove", Class::NoSession),
    ("POST", "/auth/passkey/classic", Class::NoSession),
    ("POST", "/auth/passkey/recovery-codes", Class::NoSession),
    ("GET", "/checkout", Class::NoSession),
    ("GET", "/", Class::NoSession),
    ("GET", "/console/", Class::NoSession),
    ("GET", "/console/{*path}", Class::NoSession),
    ("GET", "/healthz", Class::NoSession),
    ("GET", "/readyz", Class::NoSession),
];

/// The method and pattern of every route `app::router` mounts, read from
/// its source, since a router does not list its routes.
fn mounted() -> Vec<(String, String)> {
    let source = include_str!("../src/app.rs");
    let source = source.split_once("pub fn router(").unwrap().1;
    let source = source.split_once("async fn healthz").unwrap().0;
    for (call, count) in [
        (".nest(", 2),
        (".merge(", 0),
        (".route_service(", 0),
        (".nest_service(", 0),
        (".fallback(", 0),
    ] {
        assert_eq!(source.matches(call).count(), count, "{call}");
    }
    let (api, rest) = source
        .split_once("let api = Router::new()")
        .unwrap()
        .1
        .split_once("let scim = Router::new()")
        .unwrap();
    let (scim, root) = rest.split_once("Router::new()").unwrap();
    assert!(root.contains(".nest(\"/v1\", api)") && root.contains(".nest(\"/scim/v2\", scim)"));
    let mut routes = Vec::new();
    for (prefix, text) in [("/v1", api), ("/scim/v2", scim), ("", root)] {
        for call in text.split(".route(").skip(1) {
            let (_, rest) = call.split_once('"').unwrap();
            let (pattern, handlers) = rest.split_once('"').unwrap();
            // The call ends where its parenthesis closes.
            let mut depth = 1;
            let end = handlers
                .find(|character| {
                    match character {
                        '(' => depth += 1,
                        ')' => depth -= 1,
                        _ => {}
                    }
                    depth == 0
                })
                .unwrap();
            let methods: Vec<&str> = handlers[..end]
                .split(|character: char| !character.is_alphanumeric() && character != '(')
                .filter_map(|word| word.split_once('('))
                .map(|(name, _)| name)
                .filter(|name| {
                    ["get", "post", "put", "patch", "delete", "any", "on"].contains(name)
                })
                .collect();
            assert!(!methods.is_empty(), "no method of {pattern}");
            for method in methods {
                routes.push((method.to_uppercase(), format!("{prefix}{pattern}")));
            }
        }
    }
    routes
}

#[test]
fn every_route_is_classified_for_confined_sessions() {
    let mounted = mounted();
    let classified: BTreeSet<_> = ROUTES
        .iter()
        .map(|(method, route, _)| ((*method).to_owned(), (*route).to_owned()))
        .collect();
    assert_eq!(classified.len(), ROUTES.len(), "a route is listed twice");
    assert_eq!(mounted.len(), ROUTES.len());
    assert_eq!(mounted.into_iter().collect::<BTreeSet<_>>(), classified);
    for (method, route, class) in ROUTES {
        assert_eq!(
            pasejo_server_core::workloads::in_scope(method, route),
            matches!(class, Class::Own | Class::Outside),
            "{method} {route}"
        );
    }
}

/// `route` with `org` and identifiers in place of its parameters, and the
/// query a rotation list needs before it looks at the session.
fn path(route: &str, org: Id) -> String {
    let path = route
        .replace("{org}", &org.to_string())
        .replace("{epoch}", "0")
        .replace("{seq}", "1")
        .replace("{provider}", "paddle")
        .replace("{*path}", "index.html");
    let path = path
        .split('/')
        .map(|segment| {
            if segment.starts_with('{') {
                Id::random().to_string()
            } else {
                segment.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    if route.ends_with("/rotation") {
        format!("{path}?user={}", Id::random())
    } else {
        path
    }
}

fn method(text: &str) -> Method {
    text.parse().unwrap()
}

#[tokio::test]
async fn a_bound_session_reaches_its_organization_until_the_binding_ends() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let user = users::machine(&harness.state, "bound").await.unwrap();
    let (org, held) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let other = harness.org(&admin, Settings::default()).await;
    let key = CompositeKey::generate();
    let machine = bound(&harness, user, &held, &key).await;

    for (verb, route, class) in ROUTES {
        let call = format!("{verb} {route}");
        let anonymous = harness
            .raw(method(verb), &path(route, org), None)
            .await
            .text();
        assert_eq!(
            anonymous.contains("missing session token"),
            *class != Class::NoSession,
            "{call}: {anonymous}"
        );
        if *class == Class::NoSession || *route == "/v1/auth/logout" {
            continue;
        }
        let reply = machine
            .client
            .send(method(verb), &path(route, org), Vec::new())
            .await;
        if *class == Class::Denied {
            reply.expect(StatusCode::FORBIDDEN, "forbidden");
            assert!(reply.text().contains("a workload's session"), "{call}");
        } else {
            assert_ne!(reply.status, StatusCode::UNAUTHORIZED, "{call}");
            assert!(!reply.text().contains("a workload's session"), "{call}");
        }
        if *class == Class::Own {
            for org in [other, Id::random()] {
                let reply = machine
                    .client
                    .send(method(verb), &path(route, org), Vec::new())
                    .await;
                assert!(
                    reply.status == StatusCode::FORBIDDEN && reply.text().contains("only its own"),
                    "{call}: {}",
                    reply.text()
                );
            }
        }
    }

    bind(&admin, org, user, None, &[]).await.ok::<Value>();
    for (verb, route, class) in ROUTES {
        if !matches!(class, Class::Own | Class::Outside) || *route == "/v1/auth/logout" {
            continue;
        }
        let reply = machine
            .client
            .send(method(verb), &path(route, org), Vec::new())
            .await;
        assert_eq!(
            (reply.status, reply.code().as_str()),
            (StatusCode::UNAUTHORIZED, "unauthorized"),
            "{verb} {route}: {}",
            reply.text()
        );
    }
    let reply = machine.client.post_empty("/v1/auth/logout").await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_bound_session_gets_nothing_from_another_organization_of_its_user() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let user = users::machine(&harness.state, "bound").await.unwrap();
    let (org, held) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let automatic = Settings {
        device_approval: Approval::Automatic,
        ..Settings::default()
    };
    let other = harness.org(&admin, automatic).await;
    role(&admin, other, user, RoleChange::Member).await;

    let machine = bound(&harness, user, &held, &CompositeKey::generate()).await;
    machine
        .enroll(other)
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    machine
        .client
        .get(&format!("/v1/orgs/{other}/log"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let me: Me = machine.client.get("/v1/me").await.ok();
    assert_eq!(me.orgs.iter().map(|org| org.id).collect::<Vec<_>>(), [org]);
    assert_eq!(me.org_creation, Some(OrgCreation::Forbidden));
    machine.enroll(org).await.ok::<Value>();
}

#[tokio::test]
async fn one_spiffe_id_bound_twice_gives_two_sessions_that_end_apart() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let user = users::machine(&harness.state, "bound").await.unwrap();
    let (first, held_first) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let (second, held_second) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let key = CompositeKey::generate();
    let in_first = bound(&harness, user, &held_first, &key).await;
    let in_second = bound(&harness, user, &held_second, &key).await;
    in_first.client.get("/v1/me").await.ok::<Me>();
    bind(&admin, first, user, None, &[]).await.ok::<Value>();
    in_first
        .client
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    in_second
        .client
        .get(&format!("/v1/orgs/{second}/users"))
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");
}

#[tokio::test]
async fn revoking_a_device_spares_the_sessions_confined_to_another_organization() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let user = users::machine(&harness.state, "ci").await.unwrap();
    let (first, _) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let (_, held_second) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
    let key = CompositeKey::generate();
    let held = binding(&admin, first, user).await;
    let in_first = bound(&harness, user, &held, &key).await;
    bind(&admin, first, user, Some("ci"), &[in_first.record.digest()])
        .await
        .ok::<Value>();
    admin
        .append(
            first,
            Body::DeviceAdd {
                device: in_first.record.clone(),
            },
        )
        .await
        .ok::<Value>();
    let in_second = bound(&harness, user, &held_second, &key).await;
    let jwt = harness.workload_jwt("system:serviceaccount:ci:builder", "pasejo-server", 600);
    let unconfined = harness.client(key.clone(), harness.workload(&key, &jwt).await.ok());
    for client in [&in_first.client, &in_second.client, &unconfined] {
        client.get("/v1/me").await.ok::<Me>();
    }
    let device = in_first.record.id;
    admin
        .append(first, Body::DeviceRevoke { device })
        .await
        .ok::<Value>();
    for client in [&in_first.client, &unconfined] {
        client
            .get("/v1/me")
            .await
            .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    in_second.client.get("/v1/me").await.ok::<Me>();
}

/// A sign-in that read the log before the binding ended stores its session
/// afterwards, with the number of a binding no longer in force.
#[tokio::test]
async fn a_session_of_an_ended_binding_is_refused_even_after_binding_again() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    for end in ["unbind", "distrust", "remove"] {
        let user = users::machine(&harness.state, end).await.unwrap();
        let (org, held) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
        match end {
            "unbind" => {
                bind(&admin, org, user, None, &[]).await.ok::<Value>();
            }
            "distrust" => trust(&admin, org, false).await,
            _ => role(&admin, org, user, RoleChange::None).await,
        }
        let late = bound(&harness, user, &held, &CompositeKey::generate()).await;
        late.client
            .get("/v1/me")
            .await
            .expect(StatusCode::UNAUTHORIZED, "unauthorized");
        match end {
            "distrust" => trust(&admin, org, true).await,
            "remove" => role(&admin, org, user, RoleChange::Member).await,
            _ => {}
        }
        bind(&admin, org, user, Some("ci"), &[]).await.ok::<Value>();
        late.client
            .get(&format!("/v1/orgs/{org}/log"))
            .await
            .expect(StatusCode::UNAUTHORIZED, "unauthorized");
        let held = binding(&admin, org, user).await;
        let again = bound(&harness, user, &held, &CompositeKey::generate()).await;
        again.client.get("/v1/me").await.ok::<Me>();
    }
}

/// The actions of `org`'s audit chain with their details, oldest first.
async fn events(admin: &Member, org: Id) -> Vec<(String, String, Option<String>)> {
    let page: AuditPage = admin
        .client
        .get(&format!("/v1/orgs/{org}/audit"))
        .await
        .ok();
    page.events
        .into_iter()
        .map(|event| (event.action, event.outcome, event.detail))
        .collect()
}

#[tokio::test]
async fn ending_a_binding_deletes_the_waiting_enrollments_of_its_user() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    for end in ["unbind", "rebind", "distrust", "remove"] {
        let user = users::machine(&harness.state, end).await.unwrap();
        let (org, held) = org_with(&harness, &admin, user, "ci", Settings::default()).await;
        let machine = bound(&harness, user, &held, &CompositeKey::generate()).await;
        machine.enroll(org).await.ok::<Value>();
        let person = harness.member("grace").await;
        person.enroll(org).await.ok::<Value>();
        // Restating the record ends nothing.
        bind(&admin, org, user, Some("ci"), &[]).await.ok::<Value>();
        let path = format!("/v1/orgs/{org}/enrollments");
        let waiting: Enrollments = admin.client.get(&path).await.ok();
        assert_eq!(waiting.enrollments.len(), 2);
        match end {
            "unbind" => {
                bind(&admin, org, user, None, &[]).await.ok::<Value>();
            }
            "rebind" => {
                bind(&admin, org, user, Some("cd"), &[]).await.ok::<Value>();
            }
            "distrust" => trust(&admin, org, false).await,
            _ => role(&admin, org, user, RoleChange::None).await,
        }
        let waiting: Enrollments = admin.client.get(&path).await.ok();
        let devices: Vec<Id> = waiting
            .enrollments
            .iter()
            .map(|enrollment| enrollment.device.id)
            .collect();
        assert_eq!(devices, [person.record.id], "{end}");
        let ended = (
            "device.enrollment.end".to_owned(),
            "ok".to_owned(),
            Some(machine.record.id.to_string()),
        );
        assert!(events(&admin, org).await.contains(&ended), "{end}");
    }
}

/// Has `admin` create the machine `name` of `org` through the server.
async fn create_machine(admin: &Member, org: Id, name: &str) -> Reply {
    let request = CreateMachine { name: name.into() };
    admin
        .client
        .post(&format!("/v1/orgs/{org}/machines"), &request)
        .await
}

async fn propose(author: &Member, org: Id, body: Body) -> Reply {
    let entry = author.sealed(org, body).await;
    author
        .client
        .post(&format!("/v1/orgs/{org}/log/proposals"), &Append { entry })
        .await
}

#[tokio::test]
async fn admins_create_machines_by_name_and_list_them() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let org = harness.org(&admin, Settings::default()).await;
    let created = create_machine(&admin, org, "ci").await;
    assert_eq!(created.status, StatusCode::CREATED);
    let machine: UserSummary = created.ok();
    assert!(machine.machine && machine.active);
    assert_eq!(machine.name, "ci");
    let again = create_machine(&admin, org, "ci").await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.json::<UserSummary>(), machine);
    let recorded = events(&admin, org).await;
    let creations: Vec<_> = recorded
        .iter()
        .filter(|(action, ..)| action == "machine.create")
        .collect();
    assert_eq!(creations.len(), 1);
    assert_eq!(creations[0].2, Some(format!("ci {}", machine.id)));

    // The same name is another machine elsewhere and in the operator's
    // rules.
    let other = harness.org(&admin, Settings::default()).await;
    let elsewhere: UserSummary = create_machine(&admin, other, "ci").await.ok();
    let ruled = users::machine(&harness.state, "ci").await.unwrap();
    assert_eq!(
        BTreeSet::from([machine.id, elsewhere.id, ruled]).len(),
        3,
        "three machines named ci"
    );

    let listed: Users = admin
        .client
        .get(&format!("/v1/orgs/{org}/machines"))
        .await
        .ok();
    assert_eq!(listed.users, [machine]);
    for name in ["", "CI", "-ci", "a b"] {
        create_machine(&admin, org, name)
            .await
            .expect(StatusCode::BAD_REQUEST, "bad_request");
    }

    let member = harness.member("grace").await;
    harness.join(&admin, &member, org, RoleChange::Member).await;
    create_machine(&member, org, "mine")
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    member
        .client
        .get(&format!("/v1/orgs/{org}/machines"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}

#[tokio::test]
async fn an_organization_creates_at_most_a_thousand_machines() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let org = harness.org(&admin, Settings::default()).await;
    for number in 0..MAX_MACHINES {
        let name = format!("m{number}");
        let db = &harness.state.db;
        assert!(
            db.insert_machine(org, Id::random(), &name, 1)
                .await
                .unwrap()
        );
    }
    create_machine(&admin, org, "more")
        .await
        .expect(StatusCode::CONFLICT, "conflict");
    let kept = create_machine(&admin, org, "m7").await;
    assert_eq!(kept.status, StatusCode::OK);
}

#[tokio::test]
async fn a_lapsed_organization_creates_no_machine() {
    let harness = Harness::start_with(Options {
        extra: "[plans]\ndefault = \"team\"\n[plans.catalog.team]\n".into(),
        ..Options::default()
    })
    .await;
    let admin = harness.member("ada").await;
    let org = harness.org(&admin, Settings::default()).await;
    create_machine(&admin, org, "ci").await.ok::<UserSummary>();
    set_plan(&harness.state, org, None, Some(Status::Lapsed))
        .await
        .unwrap();
    create_machine(&admin, org, "cd")
        .await
        .expect(StatusCode::PAYMENT_REQUIRED, "plan_lapsed");
    let listed: Users = admin
        .client
        .get(&format!("/v1/orgs/{org}/machines"))
        .await
        .ok();
    assert_eq!(listed.users.len(), 1);
}

#[tokio::test]
async fn only_machine_users_are_bound_to_a_spiffe_id() {
    let harness = Harness::start().await;
    let admin = harness.member("ada").await;
    let second = harness.member("bob").await;
    let person = harness.member("grace").await;
    let org = harness.org(&admin, Settings::default()).await;
    trust(&admin, org, true).await;
    harness.join(&admin, &second, org, RoleChange::Admin).await;
    role(&admin, org, person.user(), RoleChange::Member).await;
    bind(&admin, org, person.user(), Some("ci"), &[])
        .await
        .expect(StatusCode::BAD_REQUEST, "rejected");
    bind(&admin, org, person.user(), None, &[])
        .await
        .ok::<Value>();
    let created: UserSummary = create_machine(&admin, org, "ci").await.ok();
    let ruled = users::machine(&harness.state, "ci").await.unwrap();
    for (machine, path) in [(created.id, "created"), (ruled, "ruled")] {
        role(&admin, org, machine, RoleChange::Member).await;
        bind(&admin, org, machine, Some(path), &[])
            .await
            .ok::<Value>();
    }

    let settings = Settings {
        two_admin: true,
        ..Settings::default()
    };
    let proposal: Proposal = propose(&admin, org, Body::OrgSettings { settings })
        .await
        .ok();
    cosign(&second, org, &proposal).await.ok::<Value>();
    let bind_person = Body::MemberWorkload(MemberWorkload {
        user: person.user(),
        spiffe_id: Some(spiffe_id("person")),
        devices: Vec::new(),
    });
    propose(&admin, org, bind_person)
        .await
        .expect(StatusCode::BAD_REQUEST, "rejected");
}

/// Co-signs `proposal` with the device of `admin`.
async fn cosign(admin: &Member, org: Id, proposal: &Proposal) -> Reply {
    let payload = &proposal.entry.payload.0;
    let signature = Signature {
        device: admin.record.id,
        signature: Bytes(sign(Context::LogEntry, payload, &admin.client.key).unwrap()),
    };
    admin
        .client
        .post(
            &format!("/v1/orgs/{org}/log/proposals/{}/cosign", proposal.id),
            &Cosign { signature },
        )
        .await
}
