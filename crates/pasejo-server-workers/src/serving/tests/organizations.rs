// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Founding, the log, proposals and enrollment served by an organization
//! object, with the account calls its effects turn into delivered to the
//! account objects.

use pasejo_protocol::api::{
    Append, Appended, Cosign, Enrollment, EnrollmentRequest, Enrollments, Proposal, Proposals,
    Users,
};
use pasejo_protocol::envelope::{Context, Envelope, Signature, sign};
use pasejo_protocol::log::{Body, Role, RoleChange, next_entry, seal_entry};
use pasejo_server_core::storage::OrgStorage;

use super::*;

/// The object, with an organization `founder` founded through it.
struct Founded {
    object: Object,
    org: Id,
    device: Id,
}

fn create(genesis: &Envelope) -> Vec<u8> {
    serde_json::to_vec(&CreateOrg {
        genesis: genesis.clone(),
    })
    .unwrap()
}

fn genesis_of(founder: &Person, org: Id, device: Id, settings: Settings) -> Envelope {
    genesis(
        org,
        "Acme",
        record(device, founder.user, &founder.key),
        settings,
        NOW,
        &founder.key,
    )
    .unwrap()
}

/// Delivers the account calls of the object's effects to the people's
/// account objects, as the organization object sends them.
fn deliver(object: &Object, people: &[&Person]) -> usize {
    let effects = object.effects.take();
    for effect in &effects {
        let (account, path, body) = account_call(effect).unwrap();
        let person = people
            .iter()
            .find(|person| person.user == account)
            .expect("an account of the test");
        let reply = ready(person.account.serve(path, &body, NOW));
        assert_eq!(reply.status, 204, "{path}");
    }
    effects.len()
}

impl Founded {
    fn new(founder: &Person) -> Self {
        let object = Object::new(OrganizationDatabase::open(Memory::new()).unwrap());
        let org = Id::random();
        let device = Id::random();
        let body = create(&genesis_of(founder, org, device, Settings::default()));
        let reply = object.serve_body(
            "POST",
            FOUND_PATH,
            None,
            &body,
            &founder.forwarded("POST", "/v1/orgs"),
        );
        assert_eq!(
            reply.status,
            201,
            "{}",
            String::from_utf8_lossy(&reply.body)
        );
        Self {
            object,
            org,
            device,
        }
    }

    fn log(&self) -> OrgLog {
        let entries = ready(self.object.db.log_after(self.org, None)).unwrap();
        OrgLog::replay(entries).unwrap()
    }

    /// An entry `author`'s device `device` signs onto the current log.
    fn entry(&self, author: &Person, device: Id, body: Body) -> Envelope {
        seal_entry(&next_entry(&self.log(), device, NOW, body), &author.key).unwrap()
    }

    fn post(&self, person: &Person, path: &str, body: &impl Serialize) -> Reply {
        let path = format!("/v1/orgs/{}/{path}", self.org);
        self.object.serve_body(
            "POST",
            &path,
            None,
            &serde_json::to_vec(body).unwrap(),
            &person.forwarded("POST", &path),
        )
    }

    fn get(&self, person: &Person, path: &str) -> Reply {
        let path = format!("/v1/orgs/{}/{path}", self.org);
        self.object
            .serve("GET", &path, None, &person.forwarded("GET", &path))
    }

    fn append(&self, person: &Person, entry: Envelope) -> Reply {
        self.post(person, "log", &Append { entry })
    }

    fn enroll(&self, person: &Person, device: Id) -> Reply {
        self.post(
            person,
            "enrollments",
            &EnrollmentRequest {
                id: device,
                kind: DeviceKind::Age,
                recipient: "age1test".into(),
                label: "phone".into(),
                protection: None,
                attestation: None,
            },
        )
    }

    /// Adds `person` as a member with `role` and their device `device`.
    fn admit(&self, founder: &Person, person: &Person, device: Id, role: RoleChange) {
        let entry = self.entry(
            founder,
            self.device,
            Body::MemberRole {
                user: person.user,
                role,
            },
        );
        assert_eq!(self.append(founder, entry).status, 200);
        let entry = self.entry(
            founder,
            self.device,
            Body::DeviceAdd {
                device: record(device, person.user, &person.key),
            },
        );
        assert_eq!(self.append(founder, entry).status, 200);
    }

    fn actions(&self) -> Vec<(String, String)> {
        ready(self.object.db.audit_events(&chain(Some(self.org)), 0, 100))
            .unwrap()
            .into_iter()
            .map(|event| (event.action, event.outcome))
            .collect()
    }
}

fn json<T: serde::de::DeserializeOwned>(reply: &Reply) -> T {
    serde_json::from_slice(&reply.body).unwrap()
}

fn action(name: &str, outcome: &str) -> (String, String) {
    (name.to_owned(), outcome.to_owned())
}

#[test]
fn founding_stores_the_genesis_and_lists_the_organization_for_the_founder() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let log = founded.log();
    assert_eq!(log.state().members.get(&founder.user), Some(&Role::Admin));
    assert_eq!(founded.actions(), vec![action("org.create", "ok")]);
    assert_eq!(deliver(&founded.object, &[&founder]), 1);
    assert_eq!(
        founder.account.memberships().unwrap(),
        vec![Membership {
            org: founded.org,
            name: "Acme".into(),
            member: true,
            present: true,
        }]
    );
    let me = ready(
        founder
            .account
            .me(&founder.check("GET", "/v1/me", b""), NOW),
    )
    .unwrap();
    assert_eq!(me.orgs.len(), 1);
    assert_eq!(me.orgs[0].id, founded.org);
}

#[test]
fn a_repeated_genesis_answers_the_organization_again() {
    let founder = Person::new();
    let object = Object::new(OrganizationDatabase::open(Memory::new()).unwrap());
    let org = Id::random();
    let body = create(&genesis_of(
        &founder,
        org,
        Id::random(),
        Settings::default(),
    ));
    assert_eq!(founded_org(&body).unwrap(), org);
    let found = || {
        object.serve_body(
            "POST",
            FOUND_PATH,
            None,
            &body,
            &founder.forwarded("POST", "/v1/orgs"),
        )
    };
    assert_eq!(found().status, 201);
    let again = found();
    assert_eq!(again.status, 200);
    let summary: OrgSummary = json(&again);
    assert_eq!((summary.id, summary.name.as_str()), (org, "Acme"));
    assert_eq!(deliver(&object, &[&founder]), 2);
    let other = create(&genesis_of(
        &founder,
        org,
        Id::random(),
        Settings::default(),
    ));
    let reply = object.serve_body(
        "POST",
        FOUND_PATH,
        None,
        &other,
        &founder.forwarded("POST", "/v1/orgs"),
    );
    assert_eq!(reply.code, Some(ErrorCode::Conflict));
}

#[test]
fn a_genesis_naming_another_user_or_device_is_refused() {
    let founder = Person::new();
    let other = Person::new();
    let object = Object::new(OrganizationDatabase::open(Memory::new()).unwrap());
    for body in [
        create(&genesis_of(
            &other,
            Id::random(),
            Id::random(),
            Settings::default(),
        )),
        b"{}".to_vec(),
    ] {
        let reply = object.serve_body(
            "POST",
            FOUND_PATH,
            None,
            &body,
            &founder.forwarded("POST", "/v1/orgs"),
        );
        assert!(matches!(reply.status, 400 | 403), "{}", reply.status);
    }
    assert_eq!(object.effects.take(), Vec::new());
}

#[test]
fn an_enrollment_is_approved_into_the_log_and_the_account_follows() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    deliver(&founded.object, &[&founder]);
    let device = Id::random();
    let reply = founded.enroll(&joiner, device);
    assert_eq!(reply.status, 201);
    let enrollment: Enrollment = json(&reply);
    assert_eq!(
        (enrollment.device.id, enrollment.user_name.as_str()),
        (device, "Ada")
    );
    assert_eq!(deliver(&founded.object, &[&founder, &joiner]), 1);
    assert_eq!(
        joiner.account.memberships().unwrap(),
        vec![Membership {
            org: founded.org,
            name: "Acme".into(),
            member: false,
            present: true,
        }]
    );
    let listed: Enrollments = json(&founded.get(&founder, "enrollments"));
    assert_eq!(listed.enrollments.len(), 1);
    let own: Enrollments = json(&founded.get(&joiner, "enrollments"));
    assert_eq!(own.enrollments.len(), 1);
    assert_eq!(
        founded.enroll(&joiner, device).code,
        Some(ErrorCode::Conflict)
    );

    founded.admit(&founder, &joiner, device, RoleChange::Member);
    deliver(&founded.object, &[&founder, &joiner]);
    assert!(joiner.account.memberships().unwrap()[0].member);
    let status: EnrollmentStatus = json(&founded.get(&joiner, &format!("enrollments/{device}")));
    assert_eq!(
        status,
        EnrollmentStatus {
            pending: false,
            active: true
        }
    );
    let listed: Enrollments = json(&founded.get(&founder, "enrollments"));
    assert!(listed.enrollments.is_empty());
    let users: Users = json(&founded.get(&joiner, "users"));
    let mut ids: Vec<Id> = users.users.iter().map(|user| user.id).collect();
    ids.sort();
    let mut expected = vec![founder.user, joiner.user];
    expected.sort();
    assert_eq!(ids, expected);
    assert_eq!(
        founded.actions(),
        vec![
            action("org.create", "ok"),
            action("device.enroll", "ok"),
            action("request.refused", "denied"),
            action("log.append", "ok"),
            action("log.append", "ok"),
        ]
    );
}

#[test]
fn an_entry_at_a_taken_sequence_number_answers_conflict() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let first = founded.entry(
        &founder,
        founded.device,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let second = founded.entry(
        &founder,
        founded.device,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let reply = founded.append(&founder, first);
    assert_eq!(reply.status, 200);
    let appended: Appended = json(&reply);
    assert_eq!(appended.seq, 1);
    let reply = founded.append(&founder, second);
    assert_eq!(reply.code, Some(ErrorCode::Conflict));
    assert_eq!(
        founded.actions().last(),
        Some(&action("log.append", "denied"))
    );
    let store = *founded.log().state().stores.keys().next().unwrap();
    assert!(
        ready(founded.object.db.store_head(founded.org, store))
            .unwrap()
            .is_some(),
        "the appended store.create created its store"
    );
}

#[test]
fn entries_of_other_devices_and_outsiders_are_refused() {
    let founder = Person::new();
    let outsider = Person::new();
    let founded = Founded::new(&founder);
    let entry = founded.entry(
        &founder,
        Id::random(),
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert_eq!(
        founded.append(&founder, entry.clone()).code,
        Some(ErrorCode::Forbidden)
    );
    assert_eq!(
        founded.append(&outsider, entry).code,
        Some(ErrorCode::PendingDevice)
    );
}

#[test]
fn a_second_admin_co_signs_a_proposal_into_the_log() {
    let founder = Person::new();
    let second = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    founded.admit(&founder, &second, device, RoleChange::Admin);
    let settings = Settings {
        two_admin: true,
        ..Settings::default()
    };
    let entry = founded.entry(&founder, founded.device, Body::OrgSettings { settings });
    assert_eq!(
        founded.append(&founder, entry.clone()).code,
        Some(ErrorCode::Rejected)
    );
    let reply = founded.post(&founder, "log/proposals", &Append { entry });
    assert_eq!(reply.status, 201);
    let proposal: Proposal = json(&reply);
    let listed: Proposals = json(&founded.get(&second, "log/proposals"));
    assert_eq!(listed.proposals.len(), 1);
    let path = format!("log/proposals/{}/cosign", proposal.id);
    let forged = Cosign {
        signature: Signature {
            device,
            signature: Fixed(sign(
                Context::LogEntry,
                &proposal.entry.payload.0,
                &founder.key,
            )),
            ml_dsa: None,
        },
    };
    assert_eq!(
        founded.post(&second, &path, &forged).code,
        Some(ErrorCode::BadRequest)
    );
    let cosign = Cosign {
        signature: Signature {
            device,
            signature: Fixed(sign(
                Context::LogEntry,
                &proposal.entry.payload.0,
                &second.key,
            )),
            ml_dsa: None,
        },
    };
    let reply = founded.post(&second, &path, &cosign);
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(founded.log().state().settings.two_admin);
    let listed: Proposals = json(&founded.get(&second, "log/proposals"));
    assert!(listed.proposals.is_empty());
    assert!(founded.actions().contains(&action("log.propose", "ok")));
}

#[test]
fn revoking_a_device_ends_its_sessions_and_removing_a_member_their_organization() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    deliver(&founded.object, &[&founder, &joiner]);
    let entry = founded.entry(&founder, founded.device, Body::DeviceRevoke { device });
    assert_eq!(founded.append(&founder, entry).status, 200);
    let effects = founded.object.effects.take();
    assert_eq!(
        effects,
        vec![Effect::RevokeSessions {
            user: joiner.user,
            signing_keys: vec![Fixed(joiner.key.verifying_key().to_bytes())],
        }]
    );
    for effect in &effects {
        let (account, path, body) = account_call(effect).unwrap();
        assert_eq!(account, joiner.user);
        assert_eq!(ready(joiner.account.serve(path, &body, NOW)).status, 204);
    }
    assert!(
        joiner
            .authenticate(&joiner.check("GET", "/v1/me", b""))
            .is_err()
    );
    let entry = founded.entry(
        &founder,
        founded.device,
        Body::MemberRole {
            user: joiner.user,
            role: RoleChange::None,
        },
    );
    assert_eq!(founded.append(&founder, entry).status, 200);
    deliver(&founded.object, &[&founder, &joiner]);
    assert_eq!(joiner.account.memberships().unwrap(), Vec::new());
}
