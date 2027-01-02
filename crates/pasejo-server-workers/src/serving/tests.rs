// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::unwrap_used)]

use pasejo_protocol::api::{
    AccountSession, AccountSessions, EnrollmentStatus, ErrorBody, LogPage, SessionsEnded,
    TokenResponse,
};
use pasejo_protocol::composite::{CompositeKey, ML_DSA_SIGNATURE_LEN};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::sha256;
use pasejo_protocol::log::{Settings, genesis};
use pasejo_protocol::request::prove;
use pasejo_server_core::auth::{LAST_USE_STEP, SessionSource, account_token, token_account};
use pasejo_server_core::flows::GRANT_LIFETIME;
use pasejo_server_core::storage::passkeys::PasskeyStorage;
use pasejo_server_core::storage::{AccountStorage, LogStorage, MemberStorage, NewOrg, NewSession};

use super::*;
use crate::grant::{GrantDatabase, code_user_code, device_code};
use crate::memory::{Memory, ready};

const NOW: Millis = 1_800_000_000_000;
const ISSUER: &str = "urn:pasejo:passkey";

fn keys() -> ServerKeys {
    ServerKeys::parse(&b64(&[9; 32])).unwrap()
}

/// A post-quantum age recipient, as every device of a hosted organization
/// needs.
const PQ_RECIPIENT: &str = "age1pq1test";

fn record(id: Id, user: Id, key: &CompositeKey) -> DeviceRecord {
    DeviceRecord {
        id,
        user,
        kind: DeviceKind::Age,
        recipient: PQ_RECIPIENT.into(),
        signing_key: key.public_key(),
        label: "laptop".into(),
        protection: None,
        attestation: None,
    }
}

/// One person with an account object holding a session bound to their
/// device key.
struct Person {
    user: Id,
    key: CompositeKey,
    token: String,
    account: AccountDatabase<Memory>,
}

impl Person {
    fn new() -> Self {
        let user = Id::random();
        let key = CompositeKey::generate();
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
            signing_key: &key.public_key(),
            kind: SessionKind::Person,
            source: None,
            created: NOW,
            expires: NOW + 3_600_000,
            binding: None,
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
        signed_check(&self.token, &self.key, NOW, method, path_and_query, body)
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

/// The check of a request signed at `now` by the holder of `token` and
/// `key`.
fn signed_check(
    token: &str,
    key: &CompositeKey,
    now: Millis,
    method: &str,
    path_and_query: &str,
    body: &[u8],
) -> Check {
    let proof = prove(method, path_and_query, now, body, token, key).unwrap();
    Check {
        token_sha256: Fixed(sha256(token.as_bytes())),
        method: method.to_owned(),
        path_and_query: path_and_query.to_owned(),
        timestamp: proof.timestamp,
        nonce: proof.nonce,
        proof: proof.proof,
        body_sha256: Fixed(sha256(body)),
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

pub(super) struct Object {
    pub(super) db: OrganizationDatabase<Memory>,
    pub(super) logs: LogCache,
    keys: ServerKeys,
    operator: OperatorTable,
    anchors: Anchors,
    pub(super) catalog: Catalog,
}

impl Object {
    pub(super) fn new(db: OrganizationDatabase<Memory>) -> Self {
        Self {
            db,
            logs: LogCache::default(),
            keys: keys(),
            operator: OperatorTable::new(),
            anchors: Anchors::bundled(),
            catalog: Catalog::default(),
        }
    }

    fn serve(&self, method: &str, path: &str, query: Option<&str>, actor: &Forwarded) -> Reply {
        self.serve_body(method, path, query, b"", actor)
    }

    pub(super) fn serve_body(
        &self,
        method: &str,
        path: &str,
        query: Option<&str>,
        body: &[u8],
        actor: &Forwarded,
    ) -> Reply {
        ready(self.db.serve(
            ObjectContext {
                logs: &self.logs,
                keys: &self.keys,
                operator: &self.operator,
                anchors: &self.anchors,
                catalog: &self.catalog,
                now: NOW,
            },
            ForwardedRequest {
                method,
                path,
                query,
                body,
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
fn a_proof_with_one_half_of_its_composite_signature_stripped_is_refused() {
    let person = Person::new();
    let signed = person.check("GET", "/v1/orgs/x/log", b"");
    let signature = unb64(&signed.proof).unwrap();
    let halves = [
        &signature[..ML_DSA_SIGNATURE_LEN],
        &signature[ML_DSA_SIGNATURE_LEN..],
    ];
    for stripped in halves {
        let check = Check {
            proof: b64(stripped),
            ..signed.clone()
        };
        let error = person.authenticate(&check).unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidProof);
    }
    person.authenticate(&signed).unwrap();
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
fn only_organizations_the_directory_lists_are_forwarded() {
    let directory = crate::directory::tests::open();
    let org = Id::random();
    let error = ready(require_listed(&directory, org)).unwrap_err();
    assert_eq!(error.code, ErrorCode::UnknownOrg);
    ready(directory.put_org(org, "Acme", NOW)).unwrap();
    ready(require_listed(&directory, org)).unwrap();
}

#[test]
fn only_accounts_with_a_founding_grant_may_found_organizations() {
    let directory = crate::directory::tests::open();
    let (granted, other) = (Id::random(), Id::random());
    let verdict = |account| ready(may_found(&directory, account, Admission::InviteOnly)).unwrap();
    assert_eq!(verdict(granted), OrgCreation::Forbidden);
    assert!(ready(directory.grant_founding(granted, NOW)).unwrap());
    assert_eq!(verdict(granted), OrgCreation::Allowed);
    assert_eq!(verdict(other), OrgCreation::Forbidden);
    assert!(ready(directory.revoke_founding(granted)).unwrap());
    assert_eq!(verdict(granted), OrgCreation::Forbidden);
}

#[test]
fn the_hosted_server_information_names_the_checkpoint_key() {
    let keys = keys();
    let info = hosted_server_info(&keys);
    assert_eq!(info.checkpoint_key, keys.checkpoint.public_key());
    assert!(!info.oidc && !info.passkeys && !info.break_glass);
    assert!(info.policy.is_empty());
    assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
}

fn grant_call<T: Serialize>(
    grant: &GrantDatabase<Memory>,
    path: &str,
    body: &T,
    now: Millis,
) -> Reply {
    ready(grant.serve(path, &serde_json::to_vec(body).unwrap(), now))
}

fn opened(person: &Person) -> (GrantDatabase<Memory>, String, String) {
    let grant = GrantDatabase::open(Memory::new()).unwrap();
    let user_code = "BCDF-GHJK".to_owned();
    let device_code = device_code(&user_code);
    let reply = grant_call(
        &grant,
        GRANT_OPEN_PATH,
        &OpenGrant {
            user_code: user_code.clone(),
            device_code: device_code.clone(),
            signing_key: person.key.public_key(),
            label: "laptop".into(),
        },
        NOW,
    );
    assert_eq!(reply.status, 204);
    (grant, user_code, device_code)
}

fn redeem_call(
    grant: &GrantDatabase<Memory>,
    person: &Person,
    device_code: &str,
    now: Millis,
) -> Reply {
    grant_call(
        grant,
        GRANT_REDEEM_PATH,
        &Redeem {
            device_code: device_code.to_owned(),
            signing_key: person.key.public_key(),
        },
        now,
    )
}

#[test]
fn device_codes_name_the_user_code_of_their_grant() {
    let code = device_code("BCDF-GHJK");
    assert_eq!(code_user_code(&code), Some("BCDF-GHJK"));
    assert_eq!(code_user_code("no-separator"), None);
    assert_eq!(code_user_code(".secret"), None);
}

#[test]
fn an_approved_grant_yields_one_session_that_names_its_account() {
    let person = Person::new();
    let (grant, user_code, device_code) = opened(&person);
    assert_eq!(grant.expires().unwrap(), Some(NOW + GRANT_LIFETIME));

    let pending = redeem_call(&grant, &person, &device_code, NOW);
    assert_eq!(pending.code, Some(ErrorCode::AuthorizationPending));
    let hasty = redeem_call(&grant, &person, &device_code, NOW + 1);
    assert_eq!(hasty.code, Some(ErrorCode::SlowDown));

    let decided = grant_call(
        &grant,
        GRANT_DECIDE_PATH,
        &Decide {
            user_code,
            user: person.user,
            approved: true,
        },
        NOW + 2,
    );
    assert_eq!(decided.status, 204);
    let redeemed = redeem_call(&grant, &person, &device_code, NOW + 10_000);
    assert_eq!(redeemed.status, 200);
    let redeemed: Redeemed = serde_json::from_slice(&redeemed.body).unwrap();
    assert_eq!(redeemed.user, person.user);
    let again = redeem_call(&grant, &person, &device_code, NOW + 20_000);
    assert_eq!(again.code, Some(ErrorCode::ExpiredToken));

    let reply = ready(
        person.account.serve(
            SESSION_PATH,
            &serde_json::to_vec(&PersonSession {
                user: person.user,
                signing_key: person.key.public_key(),
                source: None,
            })
            .unwrap(),
            NOW,
        ),
    );
    assert_eq!(reply.status, 200);
    let session: TokenResponse = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(session.user, Some(person.user));
    assert_eq!(token_account(&session.token), Some(person.user));
    let signed_in = Person {
        token: session.token,
        ..person
    };
    let authenticated = signed_in
        .authenticate(&signed_in.check("GET", "/v1/me", b""))
        .unwrap();
    assert_eq!(authenticated.user, Some(signed_in.user));
}

#[test]
fn a_user_code_holds_one_grant() {
    let person = Person::new();
    let (grant, user_code, _) = opened(&person);
    let reply = grant_call(
        &grant,
        GRANT_OPEN_PATH,
        &OpenGrant {
            device_code: device_code(&user_code),
            user_code,
            signing_key: person.key.public_key(),
            label: "phone".into(),
        },
        NOW,
    );
    assert_eq!(reply.code, Some(ErrorCode::Conflict));
}

#[test]
fn denied_and_unknown_grants_yield_no_user() {
    let person = Person::new();
    let (grant, user_code, device_code) = opened(&person);
    let unknown = grant_call(
        &grant,
        GRANT_DECIDE_PATH,
        &Decide {
            user_code: "XXXX-XXXX".into(),
            user: person.user,
            approved: true,
        },
        NOW,
    );
    assert_eq!(unknown.code, Some(ErrorCode::NotFound));
    let denied = grant_call(
        &grant,
        GRANT_DECIDE_PATH,
        &Decide {
            user_code,
            user: person.user,
            approved: false,
        },
        NOW,
    );
    assert_eq!(denied.status, 204);
    let reply = redeem_call(&grant, &person, &device_code, NOW + 10_000);
    assert_eq!(reply.code, Some(ErrorCode::AccessDenied));
    let other = Person::new();
    let reply = redeem_call(&grant, &other, &device_code, NOW + 10_000);
    assert_eq!(reply.code, Some(ErrorCode::InvalidProof));
}

#[test]
fn sessions_start_only_for_active_users_the_account_holds() {
    let person = Person::new();
    let request = |user| {
        serde_json::to_vec(&PersonSession {
            user,
            signing_key: person.key.public_key(),
            source: None,
        })
        .unwrap()
    };
    let stranger = ready(
        person
            .account
            .serve(SESSION_PATH, &request(Id::random()), NOW),
    );
    assert_eq!(stranger.code, Some(ErrorCode::Unauthorized));
    assert!(ready(person.account.set_user_active(person.user, false)).unwrap());
    let suspended = ready(
        person
            .account
            .serve(SESSION_PATH, &request(person.user), NOW),
    );
    assert_eq!(suspended.code, Some(ErrorCode::Forbidden));
}

#[test]
fn logging_out_ends_the_session_it_proves() {
    let person = Person::new();
    let check = person.check("POST", "/v1/auth/logout", b"");
    let reply = ready(
        person
            .account
            .serve(LOGOUT_PATH, &serde_json::to_vec(&check).unwrap(), NOW),
    );
    assert_eq!(reply.status, 204);
    let error = person
        .authenticate(&person.check("GET", "/v1/me", b""))
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unauthorized);
}

#[test]
fn objects_refuse_internal_calls_they_do_not_serve() {
    let person = Person::new();
    let reply = ready(person.account.serve("/_pasejo/elsewhere", b"{}", NOW));
    assert_eq!(reply.code, Some(ErrorCode::Unavailable));
    let malformed = ready(person.account.serve(SESSION_PATH, b"{", NOW));
    assert_eq!(malformed.code, Some(ErrorCode::BadRequest));
}

#[test]
fn the_account_lists_its_organizations_for_me() {
    let person = Person::new();
    let (first, second) = (Id::random(), Id::random());
    let set = |org, name: &str, member, present, now| {
        let membership = Membership {
            org,
            name: name.into(),
            member,
            present,
        };
        let reply = ready(person.account.serve(
            MEMBERSHIP_PATH,
            &serde_json::to_vec(&membership).unwrap(),
            now,
        ));
        assert_eq!(reply.status, 204);
    };
    set(first, "Acme", false, true, NOW);
    set(second, "Globex", true, true, NOW + 1);
    set(first, "Acme Corp", true, true, NOW + 2);
    let check = person.check("GET", "/v1/me", b"");
    let reply = ready(
        person
            .account
            .serve(ME_PATH, &serde_json::to_vec(&check).unwrap(), NOW),
    );
    assert_eq!(reply.status, 200);
    let me: pasejo_protocol::api::Me = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(me.user, person.user);
    assert_eq!(me.name, "Ada");
    let names: Vec<_> = me.orgs.iter().map(|org| org.name.as_str()).collect();
    assert_eq!(names, ["Acme Corp", "Globex"]);

    set(first, "", false, false, NOW + 3);
    let listed = person.account.memberships().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].org, second);
    assert!(listed[0].member);
}

#[test]
fn sessions_and_logouts_are_recorded_in_the_account_chain() {
    let person = Person::new();
    let request = PersonSession {
        user: person.user,
        signing_key: person.key.public_key(),
        source: None,
    };
    ready(person.account.start_person_session(&request, NOW)).unwrap();
    ready(
        person
            .account
            .logout(&person.check("POST", "/v1/auth/logout", b""), NOW),
    )
    .unwrap();
    let events = ready(PasskeyStorage::account_events(&person.account, person.user)).unwrap();
    let actions: Vec<_> = events.iter().map(|event| event.action.as_str()).collect();
    assert_eq!(actions, ["account.session", "account.logout"]);
    assert!(pasejo_server_core::passkeys::verify_chain(
        person.user,
        &events
    ));
}

/// Another session of `person` from `source`: its token and device key.
fn another_session(person: &Person, source: Option<SessionSource>) -> (String, CompositeKey) {
    let key = CompositeKey::generate();
    let session = ready(person.account.start_person_session(
        &PersonSession {
            user: person.user,
            signing_key: key.public_key(),
            source,
        },
        NOW,
    ))
    .unwrap();
    (session.token, key)
}

/// Sends a request about `person`'s sessions to the account object.
fn sessions_call(
    person: &Person,
    internal: &str,
    method: &str,
    path: &str,
    id: Option<&str>,
) -> Reply {
    let call = SessionsCall {
        check: person.check(method, path, b""),
        id: id.map(ToOwned::to_owned),
    };
    ready(
        person
            .account
            .serve(internal, &serde_json::to_vec(&call).unwrap(), NOW),
    )
}

fn listed_sessions(person: &Person) -> Vec<AccountSession> {
    let reply = sessions_call(person, SESSIONS_PATH, "GET", "/v1/me/sessions", None);
    assert_eq!(reply.status, 200);
    serde_json::from_slice::<AccountSessions>(&reply.body)
        .unwrap()
        .sessions
}

fn end_session(person: &Person, id: &str) -> Reply {
    sessions_call(
        person,
        SESSION_END_PATH,
        "DELETE",
        &format!("/v1/me/sessions/{id}"),
        Some(id),
    )
}

fn recorded_actions(person: &Person) -> Vec<String> {
    ready(PasskeyStorage::account_events(&person.account, person.user))
        .unwrap()
        .into_iter()
        .map(|event| event.action)
        .collect()
}

#[test]
fn the_account_object_lists_and_ends_its_sessions() {
    let person = Person::new();
    let (phone_token, phone) = another_session(&person, Some(SessionSource::App));
    let (_, laptop) = another_session(&person, None);

    let listed = listed_sessions(&person);
    assert_eq!(listed.len(), 3);
    assert!(listed[0].current);
    assert_eq!(listed[0].last_used, Some(NOW));
    let of = |key: &CompositeKey| {
        listed
            .iter()
            .find(|session| session.signing_key == key.public_key())
            .unwrap()
    };
    assert_eq!(of(&phone).source.as_deref(), Some("app"));
    assert_eq!(of(&phone).last_used, None);
    assert_eq!(of(&laptop).source, None);

    assert_eq!(end_session(&person, &of(&phone).id).status, 204);
    let refused = person
        .authenticate(&signed_check(
            &phone_token,
            &phone,
            NOW,
            "GET",
            "/v1/me",
            b"",
        ))
        .unwrap_err();
    assert_eq!(refused.code, ErrorCode::Unauthorized);
    let again = end_session(&person, &of(&phone).id);
    assert_eq!(again.code, Some(ErrorCode::NotFound));

    let reply = sessions_call(
        &person,
        SESSIONS_END_OTHERS_PATH,
        "POST",
        "/v1/me/sessions/revoke-others",
        None,
    );
    assert_eq!(reply.status, 200);
    let ended: SessionsEnded = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(ended.ended, 1);
    assert_eq!(listed_sessions(&person).len(), 1);

    assert_eq!(end_session(&person, &listed[0].id).status, 204);
    assert!(
        person
            .authenticate(&person.check("GET", "/v1/me", b""))
            .is_err()
    );
    assert_eq!(
        recorded_actions(&person),
        [
            "account.session",
            "account.session",
            "account.session.end",
            "account.session.end",
            "account.logout"
        ]
    );
}

#[test]
fn an_account_object_ends_no_session_it_cannot_name() {
    let person = Person::new();
    let stranger = Person::new();
    let theirs = listed_sessions(&stranger)[0].id.clone();
    for id in [theirs.as_str(), "nonsense", ""] {
        let reply = end_session(&person, id);
        assert_eq!(reply.code, Some(ErrorCode::NotFound));
    }
    let unnamed = sessions_call(
        &person,
        SESSION_END_PATH,
        "DELETE",
        "/v1/me/sessions/x",
        None,
    );
    assert_eq!(unnamed.code, Some(ErrorCode::NotFound));
    assert_eq!(listed_sessions(&stranger).len(), 1);
    assert!(recorded_actions(&person).is_empty());
}

#[test]
fn a_session_records_its_use_once_a_minute_and_only_for_valid_proofs() {
    let person = Person::new();
    let last_used = || {
        ready(person.account.session(&sha256(person.token.as_bytes())))
            .unwrap()
            .unwrap()
            .last_used
    };
    let at = |now, key: &CompositeKey| {
        let check = signed_check(&person.token, key, now, "GET", "/v1/me", b"");
        ready(person.account.authenticate(&check, now))
    };
    assert_eq!(
        at(NOW, &CompositeKey::generate()).unwrap_err().code,
        ErrorCode::InvalidProof
    );
    assert_eq!(last_used(), None);
    at(NOW, &person.key).unwrap();
    assert_eq!(last_used(), Some(NOW));
    at(NOW + LAST_USE_STEP - 1, &person.key).unwrap();
    assert_eq!(last_used(), Some(NOW));
    at(NOW + LAST_USE_STEP, &person.key).unwrap();
    assert_eq!(last_used(), Some(NOW + LAST_USE_STEP));
}

#[test]
fn session_paths_name_one_identifier() {
    assert_eq!(session_in_path("/v1/me/sessions/abc"), Some("abc"));
    for path in [
        "/v1/me/sessions",
        "/v1/me/sessions/",
        "/v1/me/sessions/a/b",
        "/v1/me/other/abc",
    ] {
        assert_eq!(session_in_path(path), None);
    }
}

#[test]
fn calls_without_a_source_start_a_session_of_unknown_route() {
    let user = Id::random();
    let body = serde_json::json!({
        "user": user,
        "signing_key": CompositeKey::generate().public_key(),
    });
    let request: PersonSession = serde_json::from_value(body).unwrap();
    assert_eq!(request.source, None);
}

#[test]
fn organizations_answer_whether_they_admit_a_sign_in() {
    let founder = Person::new();
    let (db, org) = founded(&founder);
    let mut object = Object::new(db);
    object
        .operator
        .insert("allowed_networks".into(), serde_json::json!(["10.0.0.0/8"]));
    let ask = |user, ip: &str| {
        ready(object.db.sign_in_network(
            &object.logs,
            &object.operator,
            &object.anchors,
            &NetworkQuery {
                org,
                user,
                ip: ip.parse().unwrap(),
            },
            NOW,
        ))
        .unwrap()
    };
    assert_eq!(
        ask(founder.user, "10.1.2.3"),
        NetworkVerdict {
            member: true,
            admitted: true
        }
    );
    assert_eq!(
        ask(founder.user, "192.0.2.7"),
        NetworkVerdict {
            member: true,
            admitted: false
        }
    );
    assert!(!ask(Id::random(), "10.1.2.3").member);
}

#[test]
fn bodies_are_limited_like_the_self_hosted_server() {
    assert_eq!(body_limit("/v1/orgs/x/log"), BODY_LIMIT);
    assert_eq!(body_limit("/v1/orgs/x/stores/y/commits"), COMMIT_BODY_LIMIT);
    assert_eq!(body_limit("/v1/orgs/x/stores/y/epochs"), COMMIT_BODY_LIMIT);
    assert!(require_body_size("/v1/auth/device", BODY_LIMIT).is_ok());
    let error = require_body_size("/v1/auth/device", BODY_LIMIT + 1).unwrap_err();
    assert_eq!(error.code, ErrorCode::TooLarge);
    assert!(require_body_size("/v1/orgs/x/stores/y/commits", BODY_LIMIT + 1).is_ok());
}

mod organizations;
