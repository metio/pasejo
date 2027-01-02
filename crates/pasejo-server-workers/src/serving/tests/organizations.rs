// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Founding, the log, proposals and enrollment served by an organization
//! object, with the account calls its effects turn into delivered to the
//! account objects.

use std::cell::{Cell, RefCell};

use pasejo_protocol::api::{
    Append, Appended, Cosign, Enrollment, EnrollmentRequest, Enrollments, EpochStart, PlanLimits,
    PlanPhase, PlanStatus, PlanView, Proposal, Proposals, Users, WrappingUpload,
};
use pasejo_protocol::envelope::{Context, Envelope, Signature, sign};
use pasejo_protocol::log::{Body, Role, RoleChange, next_entry, seal_entry};
use pasejo_protocol::wrapping::{hpke_keypair, wrap_hpke, xwing_keypair};
use pasejo_server_core::analytics::Metric;
use pasejo_server_core::plans::{DAY, PlanRecord, Status};
use pasejo_server_core::storage::OrgStorage;

use super::*;
use crate::organization::outbox::{AccountTransport, Delivered, FIRST_RETRY};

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

/// The account objects of the people of a test, reached as an
/// organization object reaches them. It records every call, and can be
/// unreachable, refuse the next calls, or lose the answers of calls the
/// accounts carried out.
struct Accounts<'a> {
    people: &'a [&'a Person],
    down: Cell<bool>,
    refuse_next: Cell<usize>,
    lose_answers: Cell<bool>,
    calls: RefCell<Vec<(Id, String)>>,
}

impl<'a> Accounts<'a> {
    fn new(people: &'a [&'a Person]) -> Self {
        Self {
            people,
            down: Cell::new(false),
            refuse_next: Cell::new(0),
            lose_answers: Cell::new(false),
            calls: RefCell::new(Vec::new()),
        }
    }

    fn paths(&self) -> Vec<&'static str> {
        self.calls
            .borrow()
            .iter()
            .map(|(_, path)| {
                if path == REVOKE_SESSIONS_PATH {
                    "revoke"
                } else {
                    "membership"
                }
            })
            .collect()
    }
}

impl AccountTransport for Accounts<'_> {
    async fn deliver(&self, account: Id, path: &str, body: &[u8]) -> anyhow::Result<bool> {
        self.calls.borrow_mut().push((account, path.to_owned()));
        anyhow::ensure!(!self.down.get(), "the account is unreachable");
        if self.refuse_next.get() > 0 {
            self.refuse_next.set(self.refuse_next.get() - 1);
            return Ok(false);
        }
        let person = self
            .people
            .iter()
            .find(|person| person.user == account)
            .expect("an account of the test");
        let reply = person.account.serve(path, body, NOW).await;
        assert_eq!(reply.status, 204, "{path}");
        Ok(!self.lose_answers.get())
    }
}

/// Delivers the object's stored account calls to the people's account
/// objects, and answers how many they accepted.
fn deliver(object: &Object, people: &[&Person]) -> usize {
    let delivered = ready(object.db.deliver_effects(&Accounts::new(people), NOW)).unwrap();
    assert_eq!(delivered.failed, 0);
    assert_eq!(object.db.effects_waiting().unwrap(), 0);
    delivered.accepted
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
        self.enroll_to(person, device, PQ_RECIPIENT)
    }

    fn enroll_to(&self, person: &Person, device: Id, recipient: &str) -> Reply {
        self.post(
            person,
            "enrollments",
            &EnrollmentRequest {
                id: device,
                kind: DeviceKind::Age,
                recipient: recipient.into(),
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
    assert_eq!(object.db.effects_waiting().unwrap(), 0);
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
fn a_refused_enrollment_leaves_the_account() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    assert_eq!(founded.enroll(&joiner, device).status, 201);
    deliver(&founded.object, &[&founder, &joiner]);
    assert_eq!(joiner.account.memberships().unwrap().len(), 1);

    let path = format!("/v1/orgs/{}/enrollments/{device}", founded.org);
    let refuse = || {
        founded
            .object
            .serve("DELETE", &path, None, &founder.forwarded("DELETE", &path))
    };
    let reply = refuse();
    assert_eq!((reply.status, reply.body.len()), (204, 0));
    assert_eq!(deliver(&founded.object, &[&founder, &joiner]), 1);
    assert!(joiner.account.memberships().unwrap().is_empty());
    assert_eq!(refuse().code, Some(ErrorCode::NotFound));
    assert!(
        founded
            .actions()
            .contains(&action("device.enrollment.refuse", "ok"))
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
fn an_epoch_is_taken_with_post_quantum_wrappings_only() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let store = Id::random();
    let create = founded.entry(&founder, founded.device, Body::StoreCreate { store });
    assert_eq!(founded.append(&founder, create).status, 200);
    let entry = || {
        founded.entry(
            &founder,
            founded.device,
            Body::StoreEpoch {
                store,
                epoch: 0,
                names_commit: pasejo_protocol::Hash([1; 32]),
                data_commit: pasejo_protocol::Hash([2; 32]),
                full: vec![founded.device],
                names_only: Vec::new(),
            },
        )
    };
    let stored = || {
        (
            founded.log().state().stores[&store].current_epoch(),
            ready(founded.object.db.all_wrappings(store)).unwrap().len(),
        )
    };
    let bare = founded.append(&founder, entry());
    assert_eq!(bare.code, Some(ErrorCode::Rejected));
    assert!(error(&bare).message.contains("upgrade pasejo"));
    assert_eq!(stored(), (None, 0));

    // The room for wrappings is none for the entry.
    let naming = |full: Vec<Id>| {
        let body = Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: pasejo_protocol::Hash([1; 32]),
            data_commit: pasejo_protocol::Hash([2; 32]),
            full,
            names_only: Vec::new(),
        };
        founded.post(
            &founder,
            &format!("stores/{store}/epochs"),
            &EpochStart {
                entry: founded.entry(&founder, founded.device, body),
                chain: None,
                wrappings: Vec::new(),
            },
        )
    };
    let large = naming(vec![founded.device; 30_000]);
    assert_eq!(large.code, Some(ErrorCode::TooLarge));
    let twice = naming(vec![founded.device; 2]);
    assert_eq!(twice.code, Some(ErrorCode::BadRequest));
    assert!(error(&twice).message.contains("twice"));
    assert_eq!(stored(), (None, 0));

    let start = |public: &[u8]| {
        let keys = pasejo_protocol::crypto::EpochKeys::generate().names_only();
        let ciphertext = wrap_hpke(store, 0, founded.device, public, &keys).unwrap();
        founded.post(
            &founder,
            &format!("stores/{store}/epochs"),
            &EpochStart {
                entry: entry(),
                chain: None,
                wrappings: vec![WrappingUpload {
                    device: founded.device,
                    full: true,
                    ciphertext: pasejo_protocol::encoding::Bytes(ciphertext),
                }],
            },
        )
    };
    assert_eq!(start(&hpke_keypair().1).code, Some(ErrorCode::Rejected));
    assert_eq!(stored(), (None, 0));
    let reply = start(&xwing_keypair().1);
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_eq!(stored(), (Some(0), 1));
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
            signature: Bytes(
                sign(Context::LogEntry, &proposal.entry.payload.0, &founder.key).unwrap(),
            ),
        },
    };
    assert_eq!(
        founded.post(&second, &path, &forged).code,
        Some(ErrorCode::BadRequest)
    );
    let cosign = Cosign {
        signature: Signature {
            device,
            signature: Bytes(
                sign(Context::LogEntry, &proposal.entry.payload.0, &second.key).unwrap(),
            ),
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
fn a_keyholder_is_neither_appended_nor_proposed() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let store = Id::random();
    let create = founded.entry(&founder, founded.device, Body::StoreCreate { store });
    assert_eq!(founded.append(&founder, create).code, None);
    for body in [
        Body::KeyholderAdd {
            store,
            recipient: PQ_RECIPIENT.into(),
            label: "host".into(),
        },
        Body::KeyholderRemove {
            store,
            keyholder: Id::random(),
        },
    ] {
        let entry = founded.entry(&founder, founded.device, body);
        let appended = founded.append(&founder, entry.clone());
        assert_eq!(appended.code, Some(ErrorCode::Rejected));
        let proposed = founded.post(&founder, "log/proposals", &Append { entry });
        assert!(proposed.status >= 400, "{}", proposed.status);
    }
    assert_eq!(founded.log().state().next_seq, 2);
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
    let people = [&joiner];
    let accounts = Accounts::new(&people);
    let delivered = ready(founded.object.db.deliver_effects(&accounts, NOW)).unwrap();
    assert_eq!((delivered.accepted, delivered.failed), (1, 0));
    assert_eq!(
        *accounts.calls.borrow(),
        vec![(joiner.user, REVOKE_SESSIONS_PATH.to_owned())]
    );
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

#[test]
fn a_call_the_account_missed_is_delivered_by_a_later_alarm() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let people = [&founder];
    let accounts = Accounts::new(&people);
    accounts.down.set(true);
    let delivered = ready(founded.object.db.deliver_effects(&accounts, NOW)).unwrap();
    assert_eq!((delivered.accepted, delivered.failed), (0, 1));
    assert_eq!(founder.account.memberships().unwrap(), Vec::new());
    assert_eq!(
        founded.object.db.effects_due().unwrap(),
        Some(NOW + FIRST_RETRY)
    );
    accounts.down.set(false);
    let early = ready(founded.object.db.deliver_effects(&accounts, NOW + 1)).unwrap();
    assert_eq!(early, Delivered::default());
    assert_eq!(
        accounts.calls.borrow().len(),
        1,
        "a call waits for its retry"
    );
    let later = ready(
        founded
            .object
            .db
            .deliver_effects(&accounts, NOW + FIRST_RETRY),
    )
    .unwrap();
    assert_eq!((later.accepted, later.failed), (1, 0));
    assert_eq!(founder.account.memberships().unwrap().len(), 1);
    assert_eq!(founded.object.db.effects_due().unwrap(), None);
    assert_eq!(founded.object.db.effects_waiting().unwrap(), 0);
}

#[test]
fn calls_delivered_again_change_nothing_at_the_account() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    let entry = founded.entry(&founder, founded.device, Body::DeviceRevoke { device });
    assert_eq!(founded.append(&founder, entry).status, 200);
    let people = [&founder, &joiner];
    let accounts = Accounts::new(&people);
    accounts.lose_answers.set(true);
    let lost = ready(founded.object.db.deliver_effects(&accounts, NOW)).unwrap();
    assert_eq!(lost.accepted, 0);
    let before = (
        founder.account.memberships().unwrap(),
        joiner.account.memberships().unwrap(),
    );
    accounts.lose_answers.set(false);
    let mut at = NOW;
    while let Some(due) = founded.object.db.effects_due().unwrap() {
        at = at.max(due);
        ready(founded.object.db.deliver_effects(&accounts, at)).unwrap();
    }
    assert_eq!(
        (
            founder.account.memberships().unwrap(),
            joiner.account.memberships().unwrap()
        ),
        before
    );
    assert!(before.1[0].member);
    assert!(
        joiner
            .authenticate(&joiner.check("GET", "/v1/me", b""))
            .is_err()
    );
}

#[test]
fn calls_to_one_account_keep_their_order_after_revocations() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    deliver(&founded.object, &[&founder]);
    let device = Id::random();
    assert_eq!(founded.enroll(&joiner, device).status, 201);
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    let entry = founded.entry(
        &founder,
        founded.device,
        Body::MemberRole {
            user: joiner.user,
            role: RoleChange::None,
        },
    );
    assert_eq!(founded.append(&founder, entry).status, 200);
    let people = [&joiner];
    let accounts = Accounts::new(&people);
    accounts.refuse_next.set(2);
    let first = ready(founded.object.db.deliver_effects(&accounts, NOW)).unwrap();
    assert_eq!((first.accepted, first.failed), (0, 2));
    assert_eq!(
        accounts.paths(),
        ["revoke", "membership"],
        "a refused call holds back the later calls of its account and path"
    );
    let rest = ready(
        founded
            .object
            .db
            .deliver_effects(&accounts, NOW + FIRST_RETRY),
    )
    .unwrap();
    assert_eq!((rest.accepted, rest.failed), (5, 0));
    assert_eq!(
        accounts.paths(),
        [
            "revoke",
            "membership",
            "revoke",
            "membership",
            "membership",
            "membership",
            "membership",
        ]
    );
    assert_eq!(joiner.account.memberships().unwrap(), Vec::new());
}

#[test]
fn an_entry_refused_by_storage_leaves_no_account_calls() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let waiting = founded.object.db.effects_waiting().unwrap();
    let genesis = ready(founded.object.db.log_after(founded.org, None)).unwrap()[0].clone();
    let effect = Effect::RevokeSessions {
        user: founder.user,
        org: founded.org,
        signing_keys: Vec::new(),
    };
    assert!(
        !founded
            .object
            .db
            .append_with_effects(founded.org, 0, &genesis, NOW, &[effect], NOW)
            .unwrap()
    );
    assert_eq!(founded.object.db.effects_waiting().unwrap(), waiting);
}

#[test]
fn a_call_failing_again_and_again_is_reported_every_ten_attempts_and_kept() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    let people = [&founder];
    let accounts = Accounts::new(&people);
    accounts.down.set(true);
    let mut reported = Vec::new();
    for attempt in 1..=25_u64 {
        let at = founded.object.db.effects_due().unwrap().unwrap();
        let delivered = ready(founded.object.db.deliver_effects(&accounts, at)).unwrap();
        assert_eq!(delivered.failed, 1, "attempt {attempt}");
        reported.extend(delivered.stuck);
    }
    assert_eq!(
        reported,
        [10, 20].map(|attempts| Metric::StuckEffect {
            revocation: false,
            attempts,
        })
    );
    assert_eq!(founded.object.db.effects_waiting().unwrap(), 1);
}

/// An age recipient whose wrappings a classic X25519 key opens.
const CLASSIC_RECIPIENT: &str = "age1classic";

#[test]
fn a_classic_founder_device_is_refused_whatever_the_settings_say() {
    let founder = Person::new();
    let object = Object::new(OrganizationDatabase::open(Memory::new()).unwrap());
    let org = Id::random();
    let mut device = record(Id::random(), founder.user, &founder.key);
    device.recipient = CLASSIC_RECIPIENT.into();
    let genesis = genesis(org, "Acme", device, Settings::default(), NOW, &founder.key).unwrap();
    let reply = object.serve_body(
        "POST",
        FOUND_PATH,
        None,
        &create(&genesis),
        &founder.forwarded("POST", "/v1/orgs"),
    );
    assert_eq!(reply.code, Some(ErrorCode::Rejected));
    assert!(ready(object.db.log_last_seq(org)).unwrap().is_none());
    assert_eq!(object.db.effects_waiting().unwrap(), 0);
}

#[test]
fn classic_devices_and_recovery_recipients_are_refused_whatever_the_settings_say() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    assert!(!founded.log().state().settings.pq_wrappings);
    let rejected = Some(ErrorCode::Rejected);

    assert_eq!(
        founded
            .enroll_to(&joiner, Id::random(), CLASSIC_RECIPIENT)
            .code,
        rejected
    );

    let mut classic = record(Id::random(), founder.user, &joiner.key);
    classic.recipient = CLASSIC_RECIPIENT.into();
    let entry = founded.entry(
        &founder,
        founded.device,
        Body::DeviceAdd { device: classic },
    );
    assert_eq!(founded.append(&founder, entry).code, rejected);
    let entry = founded.entry(
        &founder,
        founded.device,
        Body::DeviceAdd {
            device: record(Id::random(), founder.user, &joiner.key),
        },
    );
    assert_eq!(founded.append(&founder, entry).status, 200);

    let keys = |recipient: &str| Body::DeviceKeys {
        device: founded.device,
        recipient: recipient.into(),
        attestation: None,
    };
    let entry = founded.entry(&founder, founded.device, keys(CLASSIC_RECIPIENT));
    assert_eq!(founded.append(&founder, entry).code, rejected);
    let entry = founded.entry(&founder, founded.device, keys("age1pq1rotated"));
    assert_eq!(founded.append(&founder, entry).status, 200);

    let recovery = |recipient: &str| Body::RecoverySet {
        recipient: Some(recipient.into()),
    };
    let entry = founded.entry(&founder, founded.device, recovery(CLASSIC_RECIPIENT));
    assert_eq!(founded.append(&founder, entry).code, rejected);
    let entry = founded.entry(&founder, founded.device, recovery("age1pq1recovery"));
    assert_eq!(founded.append(&founder, entry).status, 200);

    let state = founded.log().state().clone();
    assert!(
        state
            .devices
            .values()
            .all(|device| device.record.post_quantum())
    );
    assert_eq!(state.recovery.as_deref(), Some("age1pq1recovery"));
    let denied = founded
        .actions()
        .iter()
        .filter(|entry| **entry == action("log.append", "denied"))
        .count();
    assert_eq!(denied, 3);
}

/// A plan record of `plan` that lapsed `days_ago` days before `NOW`.
fn lapsed(plan: &str, days_ago: u64) -> PlanRecord {
    let at = NOW - days_ago * DAY;
    PlanRecord::active(plan, at - DAY).with_status(Status::Lapsed, at)
}

impl Founded {
    fn plan(&self, record: &PlanRecord) {
        assert!(self.object.db.put_plan_record(self.org, record).unwrap());
    }

    fn store(&self, founder: &Person) -> Reply {
        let entry = self.entry(
            founder,
            self.device,
            Body::StoreCreate {
                store: Id::random(),
            },
        );
        self.append(founder, entry)
    }

    fn add_member(&self, founder: &Person, user: Id) -> Reply {
        let entry = self.entry(
            founder,
            self.device,
            Body::MemberRole {
                user,
                role: RoleChange::Member,
            },
        );
        self.append(founder, entry)
    }
}

#[test]
fn a_lapsed_organization_reads_and_protects_but_does_not_grow() {
    let founder = Person::new();
    let joiner = Person::new();
    let newcomer = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    founded.plan(&lapsed("team", 1));

    assert_eq!(founded.get(&founder, "log").status, 200);
    assert_eq!(founded.get(&joiner, "users").status, 200);
    assert_eq!(founded.get(&founder, "enrollments").status, 200);
    let refused = founded.enroll(&newcomer, Id::random());
    assert_eq!(
        (refused.status, refused.code),
        (402, Some(ErrorCode::PlanLapsed))
    );
    assert_eq!(founded.store(&founder).code, Some(ErrorCode::PlanLapsed));
    assert_eq!(
        founded.add_member(&founder, newcomer.user).code,
        Some(ErrorCode::PlanLapsed)
    );

    let revoke = founded.entry(&founder, founded.device, Body::DeviceRevoke { device });
    assert_eq!(founded.append(&founder, revoke).status, 200);
    let remove = founded.entry(
        &founder,
        founded.device,
        Body::MemberRole {
            user: joiner.user,
            role: RoleChange::None,
        },
    );
    assert_eq!(founded.append(&founder, remove).status, 200);
}

#[test]
fn a_disabled_organization_keeps_only_the_reads_of_its_export() {
    let founder = Person::new();
    let joiner = Person::new();
    let founded = Founded::new(&founder);
    let device = Id::random();
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    founded.plan(&lapsed("team", 7));

    assert_eq!(founded.get(&founder, "log").status, 200);
    for path in ["users", "enrollments", "log/proposals"] {
        let refused = founded.get(&founder, path);
        assert_eq!(
            (refused.status, refused.code),
            (402, Some(ErrorCode::PlanDisabled)),
            "{path}"
        );
    }
    let revoke = founded.entry(&founder, founded.device, Body::DeviceRevoke { device });
    assert_eq!(
        founded.append(&founder, revoke).code,
        Some(ErrorCode::PlanDisabled)
    );
    assert_eq!(
        founded.enroll(&Person::new(), Id::random()).code,
        Some(ErrorCode::PlanDisabled)
    );

    // A record that lapsed six days ago leaves the organization read-only.
    founded.plan(&lapsed("team", 6).with_status(Status::Lapsed, NOW));
    assert_eq!(founded.get(&founder, "users").status, 200);
}

#[test]
fn an_active_or_past_due_organization_is_held_to_its_plan_limits() {
    let founder = Person::new();
    let joiner = Person::new();
    let mut founded = Founded::new(&founder);
    founded.object.catalog = Catalog::parse(Some(
        r#"{"team": {"seats": 2, "devices_per_person": 1, "stores": 1}}"#,
    ))
    .unwrap();
    founded.plan(&PlanRecord::active("team", NOW - DAY));

    let device = Id::random();
    founded.admit(&founder, &joiner, device, RoleChange::Member);
    let refused = founded.add_member(&founder, Id::random());
    assert_eq!(
        (refused.status, refused.code),
        (402, Some(ErrorCode::PlanLimit))
    );
    let second_device = founded.entry(
        &founder,
        founded.device,
        Body::DeviceAdd {
            device: record(Id::random(), joiner.user, &joiner.key),
        },
    );
    assert_eq!(
        founded.append(&founder, second_device).code,
        Some(ErrorCode::PlanLimit)
    );
    assert_eq!(founded.store(&founder).status, 200);
    assert_eq!(founded.store(&founder).code, Some(ErrorCode::PlanLimit));

    founded.plan(&PlanRecord::active("team", NOW - DAY).with_status(Status::PastDue, NOW));
    assert_eq!(founded.get(&joiner, "users").status, 200);
    assert_eq!(founded.store(&founder).code, Some(ErrorCode::PlanLimit));
    assert_eq!(
        founded.add_member(&founder, Id::random()).code,
        Some(ErrorCode::PlanLimit)
    );

    // Bought seats replace the catalog's.
    let mut bought = PlanRecord::active("team", NOW);
    bought.seats = Some(3);
    founded.plan(&bought);
    assert_eq!(founded.add_member(&founder, Id::random()).status, 200);
}

#[test]
fn a_plan_the_catalog_does_not_name_lets_nothing_grow() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    assert_eq!(founded.add_member(&founder, Id::random()).status, 200);
    founded.plan(&PlanRecord::active("unknown", NOW));
    assert_eq!(founded.get(&founder, "log").status, 200);
    assert_eq!(
        founded.add_member(&founder, Id::random()).code,
        Some(ErrorCode::PlanLimit)
    );
    assert_eq!(founded.store(&founder).code, Some(ErrorCode::PlanLimit));
}

#[test]
fn an_admin_reads_the_plan_and_what_the_organization_uses() {
    let founder = Person::new();
    let joiner = Person::new();
    let mut founded = Founded::new(&founder);
    let view: PlanView = json(&founded.get(&founder, "plan"));
    assert_eq!((view.plan, view.status), (None, None));
    assert_eq!(view.phase, PlanPhase::Active);
    assert_eq!(view.limits, PlanLimits::default());
    assert_eq!((view.usage.seats, view.usage.stores), (1, 0));

    founded.object.catalog = Catalog::parse(Some(
        r#"{"team": {"seats": 5, "devices_per_person": 1, "stores": 2}}"#,
    ))
    .unwrap();
    let mut bought = PlanRecord::active("team", NOW - DAY);
    bought.seats = Some(3);
    founded.plan(&bought);
    founded.admit(&founder, &joiner, Id::random(), RoleChange::Member);
    assert_eq!(founded.store(&founder).status, 200);
    let view: PlanView = json(&founded.get(&founder, "plan"));
    assert_eq!(view.plan.as_deref(), Some("team"));
    assert_eq!(view.status, Some(PlanStatus::Active));
    assert_eq!(view.limits.seats, Some(3));
    assert_eq!(view.limits.stores, Some(2));
    assert_eq!(
        (
            view.usage.seats,
            view.usage.stores,
            view.usage.storage_bytes
        ),
        (2, 1, 0)
    );
    let mut people = vec![founder.user, joiner.user];
    people.sort();
    assert_eq!(view.usage.devices_per_person.at_limit, people);

    let refused = founded.get(&joiner, "plan");
    assert_eq!(
        (refused.status, refused.code),
        (403, Some(ErrorCode::Forbidden))
    );
}

#[test]
fn an_admin_of_a_disabled_organization_still_reads_its_plan() {
    let founder = Person::new();
    let founded = Founded::new(&founder);
    founded.plan(&lapsed("gone", 7));
    assert_eq!(
        founded.get(&founder, "users").code,
        Some(ErrorCode::PlanDisabled)
    );
    let view: PlanView = json(&founded.get(&founder, "plan"));
    assert_eq!(view.phase, PlanPhase::Disabled);
    assert_eq!(view.disabled_from, Some(NOW));
    assert!(view.unknown_plan);
    assert_eq!(view.limits.seats, Some(0));
}
