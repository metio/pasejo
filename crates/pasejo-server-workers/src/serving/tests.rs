// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::unwrap_used)]

use ed25519_dalek::SigningKey;
use pasejo_protocol::api::{EnrollmentStatus, ErrorBody, LogPage};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::sha256;
use pasejo_protocol::log::{Settings, genesis};
use pasejo_protocol::request::prove;
use pasejo_server_core::auth::account_token;
use pasejo_server_core::storage::{AccountStorage, LogStorage, MemberStorage, NewOrg, NewSession};
use rand_core::OsRng;

use super::*;
use crate::memory::{Memory, ready};

const NOW: Millis = 1_800_000_000_000;
const ISSUER: &str = "urn:pasejo:passkey";

fn keys() -> ServerKeys {
    ServerKeys::parse(&b64(&[9; 32])).unwrap()
}

fn record(id: Id, user: Id, key: &SigningKey) -> DeviceRecord {
    DeviceRecord {
        id,
        user,
        kind: DeviceKind::Age,
        recipient: "age1test".into(),
        signing_key: Fixed(key.verifying_key().to_bytes()),
        ml_dsa_key: None,
        label: "laptop".into(),
        protection: None,
        attestation: None,
    }
}

/// One person with an account object holding a session bound to their
/// device key.
struct Person {
    user: Id,
    key: SigningKey,
    token: String,
    account: AccountDatabase<Memory>,
}

impl Person {
    fn new() -> Self {
        let user = Id::random();
        let key = SigningKey::generate(&mut OsRng);
        let account = AccountDatabase::open(Memory::new()).unwrap();
        ready(account.insert_user(NewUser {
            id: user,
            issuer: ISSUER,
            subject: "subject",
            email: "",
            name: "Ada",
            machine: false,
            created: 1,
        }))
        .unwrap();
        let token = account_token(user);
        ready(account.insert_session(NewSession {
            token_hash: &sha256(token.as_bytes()),
            user: Some(user),
            signing_key: &Fixed(key.verifying_key().to_bytes()),
            ml_dsa_key: None,
            kind: SessionKind::Person,
            created: NOW,
            expires: NOW + 3_600_000,
        }))
        .unwrap();
        Self {
            user,
            key,
            token,
            account,
        }
    }

    /// The check the front sends for a request this person signed.
    fn check(&self, method: &str, path_and_query: &str, body: &[u8]) -> Check {
        let proof = prove(method, path_and_query, NOW, body, &self.token, &self.key);
        Check {
            token_sha256: Fixed(sha256(self.token.as_bytes())),
            method: method.to_owned(),
            path_and_query: path_and_query.to_owned(),
            timestamp: proof.timestamp,
            nonce: proof.nonce,
            proof: proof.proof,
            body_sha256: Fixed(sha256(body)),
        }
    }

    fn authenticate(&self, check: &Check) -> ApiResult<Authenticated> {
        ready(self.account.authenticate(check, NOW))
    }

    fn forwarded(&self, method: &str, path: &str) -> Forwarded {
        Forwarded {
            authenticated: self.authenticate(&self.check(method, path, b"")).unwrap(),
            ip: "192.0.2.7".parse().unwrap(),
            user_agent: Some("pasejo/2026.12.7".into()),
        }
    }
}

/// An organization object holding an organization founded by `founder`.
fn founded(founder: &Person) -> (OrganizationDatabase<Memory>, Id) {
    let db = OrganizationDatabase::open(Memory::new()).unwrap();
    let org = Id::random();
    let envelope = genesis(
        org,
        "Acme",
        record(Id::random(), founder.user, &founder.key),
        Settings::default(),
        NOW,
        &founder.key,
    )
    .unwrap();
    assert!(
        ready(db.create_org(NewOrg {
            org,
            name: "Acme",
            created: NOW,
            genesis: &envelope,
            time: NOW,
        }))
        .unwrap()
    );
    (db, org)
}

struct Object {
    db: OrganizationDatabase<Memory>,
    logs: LogCache,
    keys: ServerKeys,
    operator: OperatorTable,
}

impl Object {
    fn new(db: OrganizationDatabase<Memory>) -> Self {
        Self {
            db,
            logs: LogCache::default(),
            keys: keys(),
            operator: OperatorTable::new(),
        }
    }

    fn serve(&self, method: &str, path: &str, query: Option<&str>, actor: &Forwarded) -> Reply {
        ready(self.db.serve(
            ObjectContext {
                logs: &self.logs,
                keys: &self.keys,
                operator: &self.operator,
                now: NOW,
            },
            ForwardedRequest {
                method,
                path,
                query,
                body: b"",
                actor,
            },
        ))
    }

    fn refusals(&self, org: Id) -> Vec<String> {
        ready(self.db.audit_events(&chain(Some(org)), 0, 100))
            .unwrap()
            .into_iter()
            .map(|event| {
                assert_eq!(event.action, "request.refused");
                event.detail.unwrap_or_default()
            })
            .collect()
    }
}

fn error(reply: &Reply) -> ErrorBody {
    serde_json::from_slice(&reply.body).unwrap()
}

#[test]
fn a_proven_request_is_accepted_with_its_users_record() {
    let person = Person::new();
    let authenticated = person
        .authenticate(&person.check("GET", "/v1/orgs/x/log?since=1", b""))
        .unwrap();
    assert_eq!(authenticated.user, Some(person.user));
    assert_eq!(authenticated.kind, "person");
    assert_eq!(authenticated.token_hash.0, sha256(person.token.as_bytes()));
    let record = authenticated.record.unwrap();
    assert_eq!((record.name.as_str(), record.active), ("Ada", true));
}

#[test]
fn a_session_held_by_another_account_is_unknown() {
    let person = Person::new();
    let stranger = Person::new();
    let check = person.check("GET", "/v1/orgs/x/log", b"");
    let error = ready(stranger.account.authenticate(&check, NOW)).unwrap_err();
    assert_eq!(error.code, ErrorCode::Unauthorized);
    assert_eq!(error.message, "unknown session");
}

#[test]
fn a_reused_nonce_is_refused() {
    let person = Person::new();
    let check = person.check("GET", "/v1/orgs/x/log", b"");
    person.authenticate(&check).unwrap();
    let error = person.authenticate(&check).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidProof);
    assert_eq!(error.message, "nonce already used");
}

#[test]
fn a_proof_over_another_request_is_refused() {
    let person = Person::new();
    let signed = person.check("GET", "/v1/orgs/x/log", b"");
    for check in [
        Check {
            path_and_query: "/v1/orgs/x/log?since=0".into(),
            ..signed.clone()
        },
        Check {
            method: "POST".into(),
            ..signed.clone()
        },
        Check {
            body_sha256: Fixed(sha256(b"{}")),
            ..signed
        },
    ] {
        assert_eq!(
            person.authenticate(&check).unwrap_err().code,
            ErrorCode::InvalidProof
        );
    }
}

#[test]
fn sessions_of_suspended_users_are_refused() {
    let person = Person::new();
    assert!(ready(person.account.set_user_active(person.user, false)).unwrap());
    let error = person
        .authenticate(&person.check("GET", "/v1/orgs/x/log", b""))
        .unwrap_err();
    assert_eq!(error.message, "user suspended");
}

#[test]
fn forwarded_actors_survive_their_header() {
    let person = Person::new();
    let actor = person.forwarded("GET", "/v1/orgs/x/log");
    assert_eq!(Forwarded::decode(&actor.encode().unwrap()).unwrap(), actor);
    assert!(Forwarded::decode("not base64!").is_err());
}

#[test]
fn client_addresses_come_from_the_header_or_are_unspecified() {
    assert_eq!(
        client_address(Some(" 2001:db8::1 ")),
        "2001:db8::1".parse::<IpAddr>().unwrap()
    );
    assert_eq!(
        client_address(Some("nonsense")),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    );
    assert_eq!(client_address(None), IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

#[test]
fn the_founder_reads_the_log_from_the_object() {
    let founder = Person::new();
    let (db, org) = founded(&founder);
    let object = Object::new(db);
    let path = format!("/v1/orgs/{org}/log");
    let reply = object.serve("GET", &path, None, &founder.forwarded("GET", &path));
    assert_eq!(reply.status, 200);
    let page: LogPage = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(page.entries.len(), 1);
    let reply = object.serve(
        "GET",
        &path,
        Some("since=0"),
        &founder.forwarded("GET", &path),
    );
    let page: LogPage = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(page.entries, Vec::new());
    assert_eq!(object.refusals(org), Vec::<String>::new());
}

#[test]
fn outsiders_are_refused_and_the_refusal_is_audited() {
    let founder = Person::new();
    let outsider = Person::new();
    let (db, org) = founded(&founder);
    let object = Object::new(db);
    let path = format!("/v1/orgs/{org}/log");
    let reply = object.serve("GET", &path, None, &outsider.forwarded("GET", &path));
    assert_eq!(reply.status, 403);
    assert_eq!(
        error(&reply).message,
        "you are not part of this organization"
    );
    assert_eq!(
        object.refusals(org),
        vec![format!("GET {path} 403 forbidden")]
    );
    let events = ready(object.db.audit_events(&chain(Some(org)), 0, 10)).unwrap();
    assert_eq!(events[0].actor_user, Some(outsider.user));
    assert_eq!(events[0].ip.as_deref(), Some("192.0.2.7"));
}

#[test]
fn a_pending_enrollment_reports_its_status() {
    let founder = Person::new();
    let joiner = Person::new();
    let (db, org) = founded(&founder);
    let device = Id::random();
    let path = format!("/v1/orgs/{org}/enrollments/{device}");
    let object = Object::new(db);
    // The first request stores the object's copy of the joiner, which the
    // enrollment's join reads.
    let reply = object.serve("GET", &path, None, &joiner.forwarded("GET", &path));
    assert_eq!(reply.status, 404);
    assert_eq!(error(&reply).message, "no such enrollment");
    assert!(
        ready(
            object
                .db
                .put_enrollment(org, &record(device, joiner.user, &joiner.key), NOW)
        )
        .unwrap()
    );
    let reply = object.serve("GET", &path, None, &joiner.forwarded("GET", &path));
    assert_eq!(reply.status, 200);
    let status: EnrollmentStatus = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(
        status,
        EnrollmentStatus {
            pending: true,
            active: false
        }
    );
    assert!(ready(object.db.has_enrollment(org, joiner.user)).unwrap());
    let log = format!("/v1/orgs/{org}/log");
    let reply = object.serve("GET", &log, None, &joiner.forwarded("GET", &log));
    assert_eq!(reply.status, 200, "an enrolling person reads the log");
}

#[test]
fn an_organization_the_object_does_not_hold_is_unknown_and_records_nothing() {
    let founder = Person::new();
    let object = Object::new(OrganizationDatabase::open(Memory::new()).unwrap());
    let org = Id::random();
    let path = format!("/v1/orgs/{org}/log");
    let reply = object.serve("GET", &path, None, &founder.forwarded("GET", &path));
    assert_eq!(error(&reply).code, ErrorCode::UnknownOrg);
    assert_eq!(
        ready(object.db.audit_chains()).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn routes_not_served_yet_answer_unavailable() {
    let founder = Person::new();
    let (db, org) = founded(&founder);
    let object = Object::new(db);
    let path = format!("/v1/orgs/{org}/stores");
    let reply = object.serve("GET", &path, None, &founder.forwarded("GET", &path));
    assert_eq!(reply.status, 503);
    assert_eq!(reply.code, Some(ErrorCode::Unavailable));
}

#[test]
fn the_log_cache_follows_appended_entries() {
    let founder = Person::new();
    let (db, org) = founded(&founder);
    let object = Object::new(db);
    let path = format!("/v1/orgs/{org}/log");
    object.serve("GET", &path, None, &founder.forwarded("GET", &path));
    let cached = object.logs.0.borrow().clone().unwrap();
    let mut log = (*cached).clone();
    let next = pasejo_protocol::log::seal_entry(
        &pasejo_protocol::log::next_entry(
            &log,
            log.state().devices.keys().next().copied().unwrap(),
            NOW,
            pasejo_protocol::log::Body::MemberRole {
                user: Id::random(),
                role: pasejo_protocol::log::RoleChange::Member,
            },
        ),
        &founder.key,
    )
    .unwrap();
    let entry = log.append(next.clone()).unwrap();
    assert!(ready(object.db.append_log(org, entry.seq, &next, entry.time)).unwrap());
    let reply = object.serve("GET", &path, None, &founder.forwarded("GET", &path));
    let page: LogPage = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(page.entries.len(), 2);
}

#[test]
fn the_hosted_server_information_names_the_checkpoint_key() {
    let keys = keys();
    let info = hosted_server_info(&keys);
    assert_eq!(
        info.checkpoint_key.0,
        keys.checkpoint.ed25519.verifying_key().to_bytes()
    );
    assert_eq!(info.checkpoint_endorsement, Some(keys.endorsement.clone()));
    assert!(!info.oidc && !info.passkeys && !info.break_glass);
    assert!(info.policy.is_empty());
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
}
