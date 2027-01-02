// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Scenario tests of the membership log: every entry kind, every rule and
//! every rejection.

use std::collections::BTreeMap;

use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::{EpochKeys, data_commitment, names_commitment};
use pasejo_protocol::device::{DeviceKind, DeviceRecord, digest_text, parse_digest, recovery_id};
use pasejo_protocol::encoding::{Hash, Id, b64};
use pasejo_protocol::envelope::Signer as _;
use pasejo_protocol::envelope::{Context, Envelope, PublicKey};
use pasejo_protocol::log::{
    Approval, Body, MAX_WORKLOAD_DEVICES, MemberWorkload, OrgLog, PolicySetting, Principal,
    Rejection, RoleChange, Settings, SpiffeTrust, StoreRole, StoreRoleChange, Workload, genesis,
    next_entry, seal_entry,
};
use pasejo_protocol::policy::{ApprovalPolicy, Direction, Policy, Scope, Source};
use pasejo_protocol::store::{IndexPayload, sign_index};
use pasejo_protocol::{Bytes, Error};
use serde_json::json;

const AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

/// A device with its signing key.
#[derive(Clone)]
struct Dev {
    record: DeviceRecord,
    key: CompositeKey,
}

impl Dev {
    fn new(user: Id, kind: DeviceKind) -> Self {
        let key = CompositeKey::generate();
        let recipient = match kind {
            DeviceKind::Age => AGE.to_owned(),
            DeviceKind::Hpke => b64(&[9; 32]),
        };
        Self {
            record: DeviceRecord {
                id: Id::random(),
                user,
                kind,
                recipient,
                signing_key: key.public_key(),
                label: "device".into(),
                protection: None,
                attestation: None,
            },
            key,
        }
    }

    fn id(&self) -> Id {
        self.record.id
    }

    fn user(&self) -> Id {
        self.record.user
    }
}

/// An organization under test, with a clock that advances per entry.
struct Org {
    log: OrgLog,
    time: u64,
}

impl Org {
    fn new(founder: &Dev) -> Self {
        Self::with_settings(founder, Settings::default())
    }

    fn with_settings(founder: &Dev, settings: Settings) -> Self {
        let envelope = genesis(
            Id::random(),
            "Example",
            founder.record.clone(),
            settings,
            1_000,
            &founder.key,
        )
        .unwrap();
        Self {
            log: OrgLog::genesis(envelope).unwrap(),
            time: 1_000,
        }
    }

    fn envelope(&mut self, author: &Dev, body: Body) -> Envelope {
        self.time += 10;
        let entry = next_entry(&self.log, author.id(), self.time, body);
        seal_entry(&entry, &author.key).unwrap()
    }

    fn try_append(&mut self, author: &Dev, body: Body) -> Result<(), Rejection> {
        let envelope = self.envelope(author, body);
        self.log.append(envelope).map(|_| ())
    }

    fn append(&mut self, author: &Dev, body: Body) {
        self.try_append(author, body)
            .expect("entry should be accepted");
    }

    fn try_append_cosigned(
        &mut self,
        author: &Dev,
        cosigners: &[&Dev],
        body: Body,
    ) -> Result<(), Rejection> {
        let mut envelope = self.envelope(author, body);
        for cosigner in cosigners {
            envelope
                .add_signature(Context::LogEntry, cosigner.id(), &cosigner.key)
                .unwrap();
        }
        self.log.append(envelope).map(|_| ())
    }

    /// Adds a member with one age device, approved by `admin`.
    fn member(&mut self, admin: &Dev, role: RoleChange) -> Dev {
        let device = Dev::new(Id::random(), DeviceKind::Age);
        self.append(
            admin,
            Body::MemberRole {
                user: device.user(),
                role,
            },
        );
        self.append(
            admin,
            Body::DeviceAdd {
                device: device.record.clone(),
            },
        );
        device
    }

    fn store(&mut self, author: &Dev) -> Id {
        let store = Id::random();
        self.append(author, Body::StoreCreate { store });
        store
    }

    fn grant(&mut self, admin: &Dev, store: Id, principal: Principal, role: StoreRoleChange) {
        self.append(
            admin,
            Body::StoreGrant {
                store,
                principal,
                role,
                expires: None,
            },
        );
    }

    fn epoch_body(&self, store: Id, keys: &EpochKeys) -> Body {
        let state = self.log.state();
        let epoch = state.stores[&store].epochs.len() as u64;
        let entitled = state.entitled(store, self.time + 10);
        Body::StoreEpoch {
            store,
            epoch,
            names_commit: names_commitment(store, epoch, &keys.names),
            data_commit: data_commitment(store, epoch, keys.data().unwrap()),
            full: entitled.full.into_iter().collect(),
            names_only: entitled.names_only.into_iter().collect(),
        }
    }
}

fn founder() -> Dev {
    Dev::new(Id::random(), DeviceKind::Age)
}

// Genesis

#[test]
fn a_valid_genesis_makes_the_founder_admin_with_one_device() {
    let founder = founder();
    let org = Org::new(&founder);
    let state = org.log.state();
    assert_eq!(state.name, "Example");
    assert_eq!(state.members.len(), 1);
    assert_eq!(
        state.device_role(founder.id()),
        Some(pasejo_protocol::log::Role::Admin)
    );
    assert_eq!(state.next_seq, 1);
    assert_eq!(org.log.genesis_hash(), org.log.head());
}

#[test]
fn a_genesis_signed_by_another_key_is_rejected() {
    let founder = founder();
    let impostor = CompositeKey::generate();
    let envelope = genesis(
        Id::random(),
        "Example",
        founder.record.clone(),
        Settings::default(),
        1,
        &impostor,
    )
    .unwrap();
    assert_eq!(
        OrgLog::genesis(envelope).unwrap_err(),
        Rejection::BadSignature
    );
}

#[test]
fn a_genesis_whose_device_belongs_to_someone_else_is_rejected() {
    let founder = founder();
    let mut record = founder.record.clone();
    record.user = Id::random();
    let entry = pasejo_protocol::log::Entry {
        org: Id::random(),
        seq: 0,
        prev: None,
        time: 1,
        author: record.id,
        body: Body::Genesis {
            name: "x".into(),
            founder: founder.user(),
            device: record,
            settings: Settings::default(),
        },
    };
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert_eq!(OrgLog::genesis(envelope).unwrap_err(), Rejection::Genesis);
}

#[test]
fn a_genesis_with_a_second_signature_is_rejected() {
    let founder = founder();
    let other = founder_like();
    let mut envelope = genesis(
        Id::random(),
        "Example",
        founder.record.clone(),
        Settings::default(),
        1,
        &founder.key,
    )
    .unwrap();
    envelope
        .add_signature(Context::LogEntry, other.id(), &other.key)
        .unwrap();
    assert_eq!(
        OrgLog::genesis(envelope).unwrap_err(),
        Rejection::AuthorNotFirstSigner
    );
}

fn founder_like() -> Dev {
    Dev::new(Id::random(), DeviceKind::Age)
}

#[test]
fn a_genesis_with_an_empty_name_is_rejected() {
    let founder = founder();
    let envelope = genesis(
        Id::random(),
        " ",
        founder.record.clone(),
        Settings::default(),
        1,
        &founder.key,
    )
    .unwrap();
    assert_eq!(
        OrgLog::genesis(envelope).unwrap_err(),
        Rejection::InvalidName
    );
}

#[test]
fn a_log_must_start_with_a_genesis() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let envelope = org.envelope(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert_eq!(OrgLog::genesis(envelope).unwrap_err(), Rejection::Genesis);
    assert_eq!(
        OrgLog::replay(Vec::new()).unwrap_err().1,
        Rejection::Genesis
    );
}

// Chain rules

#[test]
fn entries_must_chain_in_sequence() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let mut entry = next_entry(
        &org.log,
        founder.id(),
        2_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    entry.seq = 5;
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::WrongSequence));

    let mut entry = next_entry(
        &org.log,
        founder.id(),
        2_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    entry.prev = Some(Hash::of(b"elsewhere"));
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::WrongPredecessor));

    let mut entry = next_entry(
        &org.log,
        founder.id(),
        2_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    entry.org = Id::random();
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::WrongOrganization));
    org.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
}

#[test]
fn time_never_goes_backwards() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let mut entry = next_entry(
        &org.log,
        founder.id(),
        5_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    entry.time = 10;
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::TimeWentBackwards));
}

#[test]
fn next_entry_clamps_a_lagging_clock_to_the_head() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let entry = next_entry(
        &org.log,
        founder.id(),
        1,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert_eq!(entry.time, org.log.state().last_time);
}

#[test]
fn a_second_genesis_is_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let result = org.try_append(
        &founder,
        Body::Genesis {
            name: "again".into(),
            founder: founder.user(),
            device: founder.record.clone(),
            settings: Settings::default(),
        },
    );
    assert_eq!(result, Err(Rejection::Genesis));
}

#[test]
fn the_author_must_sign_first() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let entry = next_entry(
        &org.log,
        founder.id(),
        9_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let envelope = Envelope::seal(Context::LogEntry, &entry, member.id(), &member.key).unwrap();
    assert_eq!(
        org.log.append(envelope),
        Err(Rejection::AuthorNotFirstSigner)
    );
}

#[test]
fn unknown_signers_bad_signatures_and_duplicates_are_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let stranger = founder_like();
    let entry = next_entry(
        &org.log,
        stranger.id(),
        9_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let envelope = seal_entry(&entry, &stranger.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::InactiveSigner));

    let entry = next_entry(
        &org.log,
        founder.id(),
        9_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let envelope = Envelope::seal(Context::LogEntry, &entry, founder.id(), &stranger.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::BadSignature));

    let entry = next_entry(
        &org.log,
        founder.id(),
        9_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let mut envelope = seal_entry(&entry, &founder.key).unwrap();
    envelope
        .add_signature(Context::LogEntry, founder.id(), &founder.key)
        .unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::DuplicateSigner));

    let entry = next_entry(
        &org.log,
        founder.id(),
        9_000,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let envelope = Envelope::seal(Context::Index, &entry, founder.id(), &founder.key).unwrap();
    assert_eq!(org.log.append(envelope), Err(Rejection::BadSignature));
}

#[test]
fn malformed_payloads_are_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    for payload in [
        serde_json::json!({"body": {}}),
        serde_json::json!({"kind": 7}),
        serde_json::json!({"kind": "device.revoke", "body": {"device": "not an id"}}),
    ] {
        let envelope =
            Envelope::seal(Context::LogEntry, &payload, founder.id(), &founder.key).unwrap();
        assert_eq!(
            org.log.append(envelope),
            Err(Rejection::Malformed),
            "{payload}"
        );
    }
}

#[test]
fn an_entry_of_a_kind_this_release_does_not_know_names_the_kind() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let envelope = Envelope::seal(
        Context::LogEntry,
        &serde_json::json!({"kind": "org.future", "body": {}}),
        founder.id(),
        &founder.key,
    )
    .unwrap();
    assert_eq!(
        org.log.append(envelope),
        Err(Rejection::UnknownKind("org.future".into()))
    );
}

#[test]
fn every_listed_kind_is_a_kind_of_body() {
    for kind in Body::KINDS {
        let error = serde_json::from_value::<Body>(serde_json::json!({"kind": kind, "body": null}))
            .unwrap_err()
            .to_string();
        assert!(!error.contains("unknown variant"), "{kind}: {error}");
    }
    let error =
        serde_json::from_value::<Body>(serde_json::json!({"kind": "org.future", "body": null}))
            .unwrap_err()
            .to_string();
    assert!(error.contains("unknown variant"), "{error}");
}

#[test]
fn a_refused_entry_leaves_the_log_unchanged() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let before = org.log.state().clone();
    let result = org.try_append(&founder, Body::TeamDelete { team: Id::random() });
    assert_eq!(result, Err(Rejection::UnknownTeam));
    assert_eq!(org.log.state(), &before);
    assert_eq!(org.log.entries().len(), 1);
}

// Members and roles

#[test]
fn admins_add_members_and_change_roles() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Auditor,
        },
    );
    assert_eq!(
        org.log.state().members[&user],
        pasejo_protocol::log::Role::Auditor
    );
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Approver,
        },
    );
    assert_eq!(
        org.log.state().members[&user],
        pasejo_protocol::log::Role::Approver
    );
}

#[test]
fn members_cannot_change_roles() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let result = org.try_append(
        &member,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
    );
    assert!(matches!(result, Err(Rejection::Unauthorized(_))));
}

#[test]
fn the_last_admin_cannot_leave_or_be_demoted() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let demote = org.try_append(
        &founder,
        Body::MemberRole {
            user: founder.user(),
            role: RoleChange::Member,
        },
    );
    assert_eq!(demote, Err(Rejection::LastAdmin));
    let remove = org.try_append(
        &founder,
        Body::MemberRole {
            user: founder.user(),
            role: RoleChange::None,
        },
    );
    assert_eq!(remove, Err(Rejection::LastAdmin));
    let second = org.member(&founder, RoleChange::Admin);
    org.append(
        &second,
        Body::MemberRole {
            user: founder.user(),
            role: RoleChange::None,
        },
    );
    assert!(org.log.state().active_device(founder.id()).is_none());
}

#[test]
fn removing_a_member_revokes_devices_teams_and_grants() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let team = Id::random();
    org.append(
        &founder,
        Body::TeamCreate {
            team,
            name: "ops".into(),
        },
    );
    org.append(
        &founder,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::Reader,
    );
    org.append(
        &founder,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::None,
        },
    );
    let state = org.log.state();
    assert!(!state.members.contains_key(&member.user()));
    assert!(state.active_device(member.id()).is_none());
    assert!(!state.in_team(team, member.user()));
    assert!(
        !state.stores[&store]
            .grants
            .contains_key(&Principal::User(member.user()))
    );
}

#[test]
fn removing_a_non_member_is_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let result = org.try_append(
        &founder,
        Body::MemberRole {
            user: Id::random(),
            role: RoleChange::None,
        },
    );
    assert_eq!(result, Err(Rejection::UnknownUser));
}

#[test]
fn readded_members_do_not_get_their_old_devices_back() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    org.append(
        &founder,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::None,
        },
    );
    org.append(
        &founder,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Member,
        },
    );
    assert!(org.log.state().active_device(member.id()).is_none());
    let again = org.try_append(
        &founder,
        Body::DeviceAdd {
            device: member.record.clone(),
        },
    );
    assert_eq!(again, Err(Rejection::DuplicateIdentifier));
}

// Two-admin rule

fn two_admin_org() -> (Org, Dev, Dev) {
    let founder = founder();
    let mut org = Org::new(&founder);
    let second = org.member(&founder, RoleChange::Admin);
    org.append(
        &founder,
        Body::OrgSettings {
            settings: Settings {
                two_admin: false,
                ..Settings::default()
            },
        },
    );
    let result = org.try_append_cosigned(
        &founder,
        &[&second],
        Body::OrgSettings {
            settings: Settings {
                two_admin: true,
                ..Settings::default()
            },
        },
    );
    result.unwrap();
    (org, founder, second)
}

#[test]
fn enabling_two_admin_needs_two_admins() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let result = org.try_append(
        &founder,
        Body::OrgSettings {
            settings: Settings {
                two_admin: true,
                ..Settings::default()
            },
        },
    );
    assert_eq!(result, Err(Rejection::SecondAdminRequired));
}

#[test]
fn with_two_admin_granting_admin_needs_a_cosigner() {
    let (mut org, founder, second) = two_admin_org();
    let user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Member,
        },
    );
    let alone = org.try_append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Admin,
        },
    );
    assert_eq!(alone, Err(Rejection::SecondAdminRequired));
    org.try_append_cosigned(
        &founder,
        &[&second],
        Body::MemberRole {
            user,
            role: RoleChange::Admin,
        },
    )
    .unwrap();
}

#[test]
fn a_cosigner_who_is_not_an_admin_does_not_count() {
    let (mut org, founder, _) = two_admin_org();
    let member = org.member(&founder, RoleChange::Member);
    let user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Member,
        },
    );
    let result = org.try_append_cosigned(
        &founder,
        &[&member],
        Body::MemberRole {
            user,
            role: RoleChange::Admin,
        },
    );
    assert_eq!(result, Err(Rejection::SecondAdminRequired));
}

#[test]
fn two_devices_of_one_admin_are_one_admin() {
    let (mut org, founder, _) = two_admin_org();
    let second_device = Dev::new(founder.user(), DeviceKind::Age);
    org.append(
        &founder,
        Body::DeviceAdd {
            device: second_device.record.clone(),
        },
    );
    let user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Member,
        },
    );
    let result = org.try_append_cosigned(
        &founder,
        &[&second_device],
        Body::MemberRole {
            user,
            role: RoleChange::Admin,
        },
    );
    assert_eq!(result, Err(Rejection::SecondAdminRequired));
}

#[test]
fn with_two_admin_recovery_and_store_deletion_need_a_cosigner() {
    let (mut org, founder, second) = two_admin_org();
    let alone = org.try_append(
        &founder,
        Body::RecoverySet {
            recipient: Some(AGE.into()),
        },
    );
    assert_eq!(alone, Err(Rejection::SecondAdminRequired));
    org.try_append_cosigned(
        &founder,
        &[&second],
        Body::RecoverySet {
            recipient: Some(AGE.into()),
        },
    )
    .unwrap();
    let store = org.store(&founder);
    let alone = org.try_append(&founder, Body::StoreDelete { store });
    assert_eq!(alone, Err(Rejection::SecondAdminRequired));
    org.try_append_cosigned(&founder, &[&second], Body::StoreDelete { store })
        .unwrap();
}

// Devices

#[test]
fn approvers_add_devices_of_other_members() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let approver = org.member(&founder, RoleChange::Approver);
    let user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user,
            role: RoleChange::Member,
        },
    );
    let device = Dev::new(user, DeviceKind::Age);
    org.append(
        &approver,
        Body::DeviceAdd {
            device: device.record.clone(),
        },
    );
    assert!(org.log.state().active_device(device.id()).is_some());
}

#[test]
fn members_add_their_own_further_devices_only() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let own = Dev::new(member.user(), DeviceKind::Hpke);
    org.append(
        &member,
        Body::DeviceAdd {
            device: own.record.clone(),
        },
    );
    let other_user = Id::random();
    org.append(
        &founder,
        Body::MemberRole {
            user: other_user,
            role: RoleChange::Member,
        },
    );
    let foreign = Dev::new(other_user, DeviceKind::Age);
    let result = org.try_append(
        &member,
        Body::DeviceAdd {
            device: foreign.record.clone(),
        },
    );
    assert!(matches!(result, Err(Rejection::Unauthorized(_))));
}

#[test]
fn devices_of_non_members_and_invalid_devices_are_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let outsider = Dev::new(Id::random(), DeviceKind::Age);
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: outsider.record.clone()
            }
        ),
        Err(Rejection::UnknownUser)
    );
    let mut bad_recipient = Dev::new(founder.user(), DeviceKind::Age);
    bad_recipient.record.recipient = "not a recipient".into();
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: bad_recipient.record.clone()
            }
        ),
        Err(Rejection::InvalidDevice)
    );
    let mut bad_key = Dev::new(founder.user(), DeviceKind::Age);
    // A composite key whose P-384 point is off the curve.
    let mut bytes = bad_key.record.signing_key.bytes().to_vec();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    bad_key.record.signing_key = PublicKey::MlDsa87P384(Bytes(bytes));
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: bad_key.record.clone()
            }
        ),
        Err(Rejection::InvalidDevice)
    );
    let mut empty_label = Dev::new(founder.user(), DeviceKind::Age);
    empty_label.record.label = String::new();
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: empty_label.record.clone()
            }
        ),
        Err(Rejection::InvalidDevice)
    );
}

#[test]
fn device_identifiers_are_never_reused() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let mut duplicate = Dev::new(founder.user(), DeviceKind::Age);
    duplicate.record.id = founder.id();
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: duplicate.record.clone()
            }
        ),
        Err(Rejection::DuplicateIdentifier)
    );
    let store = org.store(&founder);
    let mut collides = Dev::new(founder.user(), DeviceKind::Age);
    collides.record.id = store;
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: collides.record.clone()
            }
        ),
        Err(Rejection::DuplicateIdentifier)
    );
}

#[test]
fn devices_revoke_themselves_and_admins_revoke_others() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let second = Dev::new(member.user(), DeviceKind::Age);
    org.append(
        &member,
        Body::DeviceAdd {
            device: second.record.clone(),
        },
    );
    org.append(
        &second,
        Body::DeviceRevoke {
            device: second.id(),
        },
    );
    assert!(org.log.state().active_device(second.id()).is_none());
    let other = org.member(&founder, RoleChange::Member);
    assert!(matches!(
        org.try_append(&member, Body::DeviceRevoke { device: other.id() }),
        Err(Rejection::Unauthorized(_))
    ));
    org.append(&founder, Body::DeviceRevoke { device: other.id() });
    assert_eq!(
        org.try_append(&founder, Body::DeviceRevoke { device: other.id() }),
        Err(Rejection::UnknownDevice)
    );
}

#[test]
fn revoked_devices_cannot_sign() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    org.append(
        &founder,
        Body::DeviceRevoke {
            device: member.id(),
        },
    );
    assert_eq!(
        org.try_append(
            &member,
            Body::StoreCreate {
                store: Id::random()
            }
        ),
        Err(Rejection::InactiveSigner)
    );
}

// Recovery

#[test]
fn the_recovery_recipient_is_validated_and_receives_full_keys() {
    let founder = founder();
    let mut org = Org::new(&founder);
    assert_eq!(
        org.try_append(
            &founder,
            Body::RecoverySet {
                recipient: Some("bogus".into())
            }
        ),
        Err(Rejection::InvalidRecovery)
    );
    org.append(
        &founder,
        Body::RecoverySet {
            recipient: Some(AGE.into()),
        },
    );
    let store = org.store(&founder);
    let entitled = org.log.state().entitled(store, org.time);
    assert!(entitled.full.contains(&recovery_id(AGE)));
    assert!(org.log.state().is_recovery(recovery_id(AGE)));
    org.append(&founder, Body::RecoverySet { recipient: None });
    assert!(
        !org.log
            .state()
            .entitled(store, org.time)
            .full
            .contains(&recovery_id(AGE))
    );
}

#[test]
fn members_cannot_set_the_recovery_recipient() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    assert!(matches!(
        org.try_append(
            &member,
            Body::RecoverySet {
                recipient: Some(AGE.into())
            }
        ),
        Err(Rejection::Unauthorized(_))
    ));
}

// Teams

#[test]
fn teams_are_managed_by_admins() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let team = Id::random();
    assert!(matches!(
        org.try_append(
            &member,
            Body::TeamCreate {
                team,
                name: "ops".into()
            }
        ),
        Err(Rejection::Unauthorized(_))
    ));
    assert_eq!(
        org.try_append(
            &founder,
            Body::TeamCreate {
                team,
                name: "\n".into()
            }
        ),
        Err(Rejection::InvalidName)
    );
    org.append(
        &founder,
        Body::TeamCreate {
            team,
            name: "ops".into(),
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::TeamCreate {
                team,
                name: "ops".into()
            }
        ),
        Err(Rejection::DuplicateIdentifier)
    );
    org.append(
        &founder,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    assert!(org.log.state().in_team(team, member.user()));
    assert_eq!(
        org.try_append(
            &founder,
            Body::TeamMember {
                team,
                user: Id::random(),
                member: true
            }
        ),
        Err(Rejection::UnknownUser)
    );
    org.append(
        &founder,
        Body::TeamMember {
            team,
            user: member.user(),
            member: false,
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::TeamMember {
                team,
                user: member.user(),
                member: false
            }
        ),
        Err(Rejection::UnknownUser)
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::TeamMember {
                team: Id::random(),
                user: member.user(),
                member: true
            }
        ),
        Err(Rejection::UnknownTeam)
    );
}

#[test]
fn deleting_a_team_removes_its_grants() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let team = Id::random();
    org.append(
        &founder,
        Body::TeamCreate {
            team,
            name: "ops".into(),
        },
    );
    org.append(
        &founder,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::Team(team),
        StoreRoleChange::Writer,
    );
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        Some(StoreRole::Writer)
    );
    org.append(&founder, Body::TeamDelete { team });
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        None
    );
    assert_eq!(
        org.try_append(&founder, Body::TeamDelete { team }),
        Err(Rejection::UnknownTeam)
    );
}

// Stores and grants

#[test]
fn the_creator_of_a_store_becomes_its_admin() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&member);
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        Some(StoreRole::Admin)
    );
    assert_eq!(
        org.log.state().store_role(store, founder.user(), org.time),
        None
    );
    assert_eq!(
        org.try_append(&member, Body::StoreCreate { store }),
        Err(Rejection::DuplicateIdentifier)
    );
}

#[test]
fn store_admins_grant_and_revoke() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::Writer,
    );
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        Some(StoreRole::Writer)
    );
    assert!(matches!(
        org.try_append(
            &member,
            Body::StoreGrant {
                store,
                principal: Principal::User(member.user()),
                role: StoreRoleChange::Admin,
                expires: None,
            }
        ),
        Err(Rejection::Unauthorized(_))
    ));
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::None,
    );
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        None
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::User(member.user()),
                role: StoreRoleChange::None,
                expires: None,
            }
        ),
        Err(Rejection::UnknownGrant)
    );
}

#[test]
fn org_admins_cannot_grant_themselves_into_a_store_with_an_admin() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&member);
    assert!(matches!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::User(founder.user()),
                role: StoreRoleChange::Reader,
                expires: None,
            }
        ),
        Err(Rejection::Unauthorized(_))
    ));
}

#[test]
fn org_admins_rescue_a_store_whose_admins_left() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&member);
    org.append(
        &founder,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::None,
        },
    );
    assert!(!org.log.state().store_has_admin(store, org.time));
    org.grant(
        &founder,
        store,
        Principal::User(founder.user()),
        StoreRoleChange::Admin,
    );
    assert_eq!(
        org.log.state().store_role(store, founder.user(), org.time),
        Some(StoreRole::Admin)
    );
}

#[test]
fn the_last_admin_grant_of_a_store_cannot_be_removed() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let store = org.store(&founder);
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::User(founder.user()),
                role: StoreRoleChange::Reader,
                expires: None,
            }
        ),
        Err(Rejection::LastStoreAdmin)
    );
}

#[test]
fn grants_to_non_members_or_unknown_teams_are_rejected() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let store = org.store(&founder);
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::User(Id::random()),
                role: StoreRoleChange::Reader,
                expires: None,
            }
        ),
        Err(Rejection::UnknownUser)
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::Team(Id::random()),
                role: StoreRoleChange::Reader,
                expires: None,
            }
        ),
        Err(Rejection::UnknownTeam)
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store: Id::random(),
                principal: Principal::User(founder.user()),
                role: StoreRoleChange::Reader,
                expires: None,
            }
        ),
        Err(Rejection::UnknownStore)
    );
}

#[test]
fn grants_expire() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    let expires = org.time + 1_000;
    org.append(
        &founder,
        Body::StoreGrant {
            store,
            principal: Principal::User(member.user()),
            role: StoreRoleChange::Reader,
            expires: Some(expires),
        },
    );
    let state = org.log.state();
    assert_eq!(
        state.store_role(store, member.user(), expires - 1),
        Some(StoreRole::Reader)
    );
    assert_eq!(state.store_role(store, member.user(), expires), None);
    assert!(!state.entitled(store, expires).full.contains(&member.id()));
    assert_eq!(
        org.try_append(
            &founder,
            Body::StoreGrant {
                store,
                principal: Principal::User(member.user()),
                role: StoreRoleChange::Reader,
                expires: Some(1),
            }
        ),
        Err(Rejection::ExpiryInPast)
    );
}

#[test]
fn team_grants_and_direct_grants_combine_to_the_strongest() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let team = Id::random();
    org.append(
        &founder,
        Body::TeamCreate {
            team,
            name: "ops".into(),
        },
    );
    org.append(
        &founder,
        Body::TeamMember {
            team,
            user: member.user(),
            member: true,
        },
    );
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::Reader,
    );
    org.grant(
        &founder,
        store,
        Principal::Team(team),
        StoreRoleChange::Writer,
    );
    assert_eq!(
        org.log.state().store_role(store, member.user(), org.time),
        Some(StoreRole::Writer)
    );
}

#[test]
fn deleted_stores_accept_nothing_and_grant_nothing() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let store = org.store(&founder);
    org.append(&founder, Body::StoreDelete { store });
    assert_eq!(
        org.log.state().store_role(store, founder.user(), org.time),
        None
    );
    assert_eq!(
        org.try_append(&founder, Body::StoreDelete { store }),
        Err(Rejection::UnknownStore)
    );
    assert!(org.log.state().entitled(store, org.time).full.is_empty());
}

// Epochs

#[test]
fn epochs_commit_keys_to_the_entitled_devices() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let reader = org.member(&founder, RoleChange::Member);
    let auditor = org.member(&founder, RoleChange::Auditor);
    let browser = Dev::new(reader.user(), DeviceKind::Hpke);
    org.append(
        &reader,
        Body::DeviceAdd {
            device: browser.record.clone(),
        },
    );
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(reader.user()),
        StoreRoleChange::Reader,
    );
    let keys = EpochKeys::generate();
    let body = org.epoch_body(store, &keys);
    org.append(&founder, body);
    let record = org.log.epoch(store, 0).unwrap();
    assert!(record.full.contains(&founder.id()));
    assert!(record.full.contains(&reader.id()));
    assert!(record.names_only.contains(&browser.id()));
    assert!(record.names_only.contains(&auditor.id()));
    assert!(!record.full.contains(&browser.id()));
    assert_eq!(record.names_commit, names_commitment(store, 0, &keys.names));
}

#[test]
fn epochs_refuse_unentitled_recipients() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let outsider = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    let keys = EpochKeys::generate();
    let Body::StoreEpoch {
        names_commit,
        data_commit,
        ..
    } = org.epoch_body(store, &keys)
    else {
        unreachable!()
    };
    let result = org.try_append(
        &founder,
        Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit,
            data_commit,
            full: vec![founder.id(), outsider.id()],
            names_only: vec![],
        },
    );
    assert_eq!(result, Err(Rejection::UnentitledRecipient));
}

#[test]
fn browser_devices_never_appear_in_the_full_set() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let browser = Dev::new(founder.user(), DeviceKind::Hpke);
    org.append(
        &founder,
        Body::DeviceAdd {
            device: browser.record.clone(),
        },
    );
    let store = org.store(&founder);
    let keys = EpochKeys::generate();
    let result = org.try_append(
        &founder,
        Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: names_commitment(store, 0, &keys.names),
            data_commit: data_commitment(store, 0, keys.data().unwrap()),
            full: vec![founder.id(), browser.id()],
            names_only: vec![],
        },
    );
    assert_eq!(result, Err(Rejection::UnentitledRecipient));
}

#[test]
fn a_device_cannot_be_in_both_sets() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let store = org.store(&founder);
    let keys = EpochKeys::generate();
    let result = org.try_append(
        &founder,
        Body::StoreEpoch {
            store,
            epoch: 0,
            names_commit: names_commitment(store, 0, &keys.names),
            data_commit: data_commitment(store, 0, keys.data().unwrap()),
            full: vec![founder.id()],
            names_only: vec![founder.id()],
        },
    );
    assert_eq!(result, Err(Rejection::UnentitledRecipient));
}

#[test]
fn epochs_are_numbered_consecutively_and_rotated_by_store_admins() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let writer = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(writer.user()),
        StoreRoleChange::Writer,
    );
    let keys = EpochKeys::generate();
    let body = org.epoch_body(store, &keys);
    org.append(&founder, body);
    let body = org.epoch_body(store, &keys);
    assert!(matches!(
        org.try_append(&writer, body),
        Err(Rejection::Unauthorized(_))
    ));
    let Body::StoreEpoch {
        names_commit,
        data_commit,
        full,
        names_only,
        ..
    } = org.epoch_body(store, &keys)
    else {
        unreachable!()
    };
    let skipped = org.try_append(
        &founder,
        Body::StoreEpoch {
            store,
            epoch: 5,
            names_commit,
            data_commit,
            full,
            names_only,
        },
    );
    assert_eq!(skipped, Err(Rejection::WrongEpoch));
    let body = org.epoch_body(store, &keys);
    org.append(&founder, body);
    assert_eq!(org.log.state().stores[&store].current_epoch(), Some(1));
}

// Index authorship

fn index_payload(org: &Org, store: Id, version: u64, time: u64) -> IndexPayload {
    IndexPayload {
        store,
        version,
        prev: None,
        merges: Vec::new(),
        epoch: 0,
        log_head: org.log.head(),
        time,
        index: Bytes(vec![1, 2, 3]),
        lookup_hash: None,
        changed: vec![],
        deleted: vec![],
    }
}

#[test]
fn indexes_by_writers_are_accepted_and_by_readers_refused() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let reader = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(reader.user()),
        StoreRoleChange::Reader,
    );
    let body = org.epoch_body(store, &EpochKeys::generate());
    org.append(&founder, body);
    let payload = index_payload(&org, store, 1, org.time);
    let by_admin = sign_index(&payload, founder.id(), &founder.key).unwrap();
    assert_eq!(org.log.check_index(&by_admin).unwrap(), payload);
    let by_reader = sign_index(&payload, reader.id(), &reader.key).unwrap();
    assert!(org.log.check_index(&by_reader).is_err());
    let forged = sign_index(&payload, founder.id(), &reader.key).unwrap();
    assert_eq!(org.log.check_index(&forged), Err(Error::Signature));
}

#[test]
fn an_index_stays_valid_after_its_author_is_revoked() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let writer = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(writer.user()),
        StoreRoleChange::Writer,
    );
    let body = org.epoch_body(store, &EpochKeys::generate());
    org.append(&founder, body);
    let payload = index_payload(&org, store, 1, org.time);
    let envelope = sign_index(&payload, writer.id(), &writer.key).unwrap();
    org.append(
        &founder,
        Body::DeviceRevoke {
            device: writer.id(),
        },
    );
    assert!(org.log.check_index(&envelope).is_ok());
    let later = index_payload(&org, store, 2, org.time);
    let after_revocation = sign_index(&later, writer.id(), &writer.key).unwrap();
    assert!(org.log.check_index(&after_revocation).is_err());
}

#[test]
fn indexes_naming_unknown_heads_or_epochs_are_refused() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let store = org.store(&founder);
    let mut payload = index_payload(&org, store, 1, org.time);
    let no_epoch = sign_index(&payload, founder.id(), &founder.key).unwrap();
    assert!(org.log.check_index(&no_epoch).is_err());
    let body = org.epoch_body(store, &EpochKeys::generate());
    org.append(&founder, body);
    payload.log_head = Hash::of(b"split view");
    let unknown_head = sign_index(&payload, founder.id(), &founder.key).unwrap();
    assert!(org.log.check_index(&unknown_head).is_err());
}

// Replay

#[test]
fn replay_reaches_the_same_state_as_appending() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::Writer,
    );
    let body = org.epoch_body(store, &EpochKeys::generate());
    org.append(&founder, body);
    let replayed = OrgLog::replay(org.log.entries().to_vec()).unwrap();
    assert_eq!(replayed.state(), org.log.state());
    assert_eq!(replayed.head(), org.log.head());
}

#[test]
fn replay_reports_the_first_bad_entry() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.store(&founder);
    org.store(&founder);
    let mut entries = org.log.entries().to_vec();
    entries[2].payload.0[3] ^= 1;
    let (seq, _) = OrgLog::replay(entries).unwrap_err();
    assert_eq!(seq, 2);
}

#[test]
fn earlier_states_are_reconstructed() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let first_head = org.log.head();
    let store = org.store(&founder);
    assert!(org.log.state_at(0).unwrap().stores.is_empty());
    assert!(org.log.state_at(1).unwrap().stores.contains_key(&store));
    assert!(org.log.state_at(2).is_err());
    for seq in 0..=1 {
        let prefix = org.log.entries()[..=seq].iter().cloned();
        let replayed = OrgLog::replay(prefix).unwrap();
        assert_eq!(&org.log.state_at(seq as u64).unwrap(), replayed.state());
    }
    assert_eq!(org.log.seq_of(&first_head), Some(0));
    assert_eq!(org.log.seq_of(&Hash::of(b"nope")), None);
}

#[test]
fn settings_survive_replay() {
    let founder = founder();
    let mut org = Org::with_settings(
        &founder,
        Settings {
            device_approval: Approval::Automatic,
            two_admin: false,
            auto_join: true,
            offline_reads: false,
            pq_wrappings: false,
        },
    );
    org.store(&founder);
    let replayed = OrgLog::replay(org.log.entries().to_vec()).unwrap();
    assert_eq!(
        replayed.state().settings.device_approval,
        Approval::Automatic
    );
    assert!(replayed.state().settings.auto_join);
}

#[test]
fn entries_round_trip_through_json_with_their_kind() {
    let founder = founder();
    let org = Org::new(&founder);
    let entry: pasejo_protocol::log::Entry = org.log.entries()[0].open().unwrap();
    let json = serde_json::to_value(&entry).unwrap();
    assert_eq!(json["kind"], "org.genesis");
    assert_eq!(json["body"]["name"], "Example");
    assert_eq!(entry.body.kind(), "org.genesis");
}

#[test]
fn offline_read_periods_follow_the_settings_entries() {
    let founder = founder();
    let allowed = Settings {
        offline_reads: true,
        ..Settings::default()
    };
    let mut org = Org::with_settings(&founder, allowed);
    assert_eq!(org.log.offline_read_periods(), [(1_000, None)]);
    org.append(
        &founder,
        Body::OrgSettings {
            settings: Settings {
                auto_join: true,
                ..allowed
            },
        },
    );
    assert_eq!(org.log.offline_read_periods(), [(1_000, None)]);
    org.append(
        &founder,
        Body::OrgSettings {
            settings: Settings::default(),
        },
    );
    org.store(&founder);
    org.append(&founder, Body::OrgSettings { settings: allowed });
    assert_eq!(
        org.log.offline_read_periods(),
        [(1_000, Some(1_020)), (1_040, None)]
    );
    assert!(org.log.offline_reads_allowed_at(1_000));
    assert!(org.log.offline_reads_allowed_at(1_019));
    assert!(!org.log.offline_reads_allowed_at(1_020));
    assert!(!org.log.offline_reads_allowed_at(999));
    assert!(org.log.offline_reads_allowed_at(u64::MAX));
    let replayed = OrgLog::replay(org.log.entries().to_vec()).unwrap();
    assert!(replayed.state().settings.offline_reads);
}

#[test]
fn offline_reads_are_omitted_from_settings_until_allowed() {
    let json = serde_json::to_value(Settings::default()).unwrap();
    assert_eq!(json.get("offline_reads"), None);
    let parsed: Settings = serde_json::from_value(json).unwrap();
    assert!(!parsed.offline_reads);
    let allowed = Settings {
        offline_reads: true,
        ..Settings::default()
    };
    assert_eq!(
        serde_json::to_value(allowed).unwrap()["offline_reads"],
        true
    );
}

#[test]
fn a_log_that_never_allowed_offline_reads_has_no_periods() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.store(&founder);
    assert_eq!(org.log.offline_read_periods(), []);
    assert!(!org.log.offline_reads_allowed_at(1_010));
}

fn policy(set: &[(&str, Scope, serde_json::Value)], unset: &[&str]) -> Body {
    Body::OrgPolicy {
        set: set
            .iter()
            .map(|(key, scope, value)| {
                (
                    (*key).to_owned(),
                    PolicySetting {
                        scope: *scope,
                        value: value.clone(),
                    },
                )
            })
            .collect(),
        unset: unset.iter().map(|key| (*key).to_owned()).collect(),
    }
}

#[test]
fn admins_set_and_unset_policy_keys_and_replay_keeps_the_values_unparsed() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.append(
        &founder,
        policy(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                (
                    "clipboard_clear_seconds",
                    Scope::Client,
                    json!("not a number"),
                ),
                ("allowed_networks", Scope::Server, json!(["10.0.0.0/8"])),
                ("org_future", Scope::Client, json!({"any": "shape"})),
            ],
            &[],
        ),
    );
    let seq = org.log.state().next_seq - 1;
    org.append(&founder, policy(&[], &["org_future", "never_set"]));
    let state = org.log.state();
    assert_eq!(
        state.policy.keys().map(String::as_str).collect::<Vec<_>>(),
        [
            "allowed_networks",
            "clipboard_allowed",
            "clipboard_clear_seconds"
        ]
    );
    let held = &state.policy["clipboard_clear_seconds"];
    assert_eq!(held.value, json!("not a number"));
    assert_eq!(
        (held.seq, held.author, held.scope),
        (seq, founder.id(), Scope::Client)
    );
    assert_eq!(state.policy["allowed_networks"].scope, Scope::Server);

    let history = org.log.policy_history();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].seq, seq);
    assert_eq!(history[0].signers, [founder.id()]);
    assert_eq!(history[1].unset, ["org_future", "never_set"]);
}

#[test]
fn only_admins_change_policies() {
    let founder = founder();
    let mut org = Org::new(&founder);
    for role in [
        RoleChange::Member,
        RoleChange::Approver,
        RoleChange::Auditor,
    ] {
        let other = org.member(&founder, role);
        assert_eq!(
            org.try_append(
                &other,
                policy(&[("export_allowed", Scope::Client, json!(false))], &[])
            ),
            Err(Rejection::Unauthorized("change policies"))
        );
    }
}

#[test]
fn under_two_admin_every_policy_change_needs_a_second_admin() {
    let (mut org, founder, second) = two_admin_org();
    for body in [
        policy(&[("export_allowed", Scope::Client, json!(false))], &[]),
        policy(&[], &["export_allowed"]),
    ] {
        assert_eq!(
            org.try_append(&founder, body.clone()),
            Err(Rejection::SecondAdminRequired)
        );
        org.try_append_cosigned(&founder, &[&second], body).unwrap();
    }
}

#[test]
fn policy_patches_of_the_wrong_structure_are_malformed() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let value = || json!(true);
    let many: Vec<String> = (0..65).map(|index| format!("key_{index}")).collect();
    let too_many = Body::OrgPolicy {
        set: BTreeMap::new(),
        unset: many,
    };
    let large = policy(&[("big", Scope::Client, json!("x".repeat(16 * 1024)))], &[]);
    for (note, body) in [
        ("empty", policy(&[], &[])),
        (
            "set and unset",
            policy(&[("a", Scope::Client, value())], &["a"]),
        ),
        ("unset twice", policy(&[], &["a", "a"])),
        (
            "upper case",
            policy(&[("Clipboard", Scope::Client, value())], &[]),
        ),
        ("leading digit", policy(&[], &["1a"])),
        ("too many keys", too_many),
        ("too large", large),
    ] {
        assert_eq!(
            org.try_append(&founder, body),
            Err(Rejection::Malformed),
            "{note}"
        );
    }
    let sixty_four = Body::OrgPolicy {
        set: BTreeMap::new(),
        unset: (0..64).map(|index| format!("key_{index}")).collect(),
    };
    org.append(&founder, sixty_four);
}

#[test]
fn a_policy_value_without_a_scope_is_a_client_key_and_one_without_a_value_is_malformed() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let raw = |org: &mut Org, body: serde_json::Value| {
        org.time += 10;
        let state = org.log.state();
        let payload = json!({
            "org": state.org, "seq": state.next_seq, "prev": state.head, "time": org.time,
            "author": founder.id(), "kind": "org.policy", "body": body,
        });
        let envelope =
            Envelope::seal(Context::LogEntry, &payload, founder.id(), &founder.key).unwrap();
        org.log.append(envelope).map(|_| ())
    };
    raw(
        &mut org,
        json!({"set": {"export_allowed": {"value": false}}}),
    )
    .unwrap();
    assert_eq!(
        org.log.state().policy["export_allowed"].scope,
        Scope::Client
    );
    for body in [
        json!({"set": {"export_allowed": {"scope": "client"}}}),
        json!({"set": {"export_allowed": {"scope": "device", "value": false}}}),
        json!({"set": ["export_allowed"]}),
        json!({"unset": "export_allowed"}),
    ] {
        assert_eq!(
            raw(&mut org, body.clone()),
            Err(Rejection::Malformed),
            "{body}"
        );
    }
}

#[test]
fn a_log_without_policies_yields_the_default_policy_apart_from_its_settings() {
    let founder = founder();
    let org = Org::new(&founder);
    let policy = Policy::from_log(&org.log);
    assert!(!policy.offline_reads);
    assert_eq!(policy.device_approval, ApprovalPolicy::Manual);
    assert_eq!(
        Policy {
            offline_reads: true,
            device_approval: ApprovalPolicy::Automatic,
            sources: BTreeMap::new(),
            ..policy.clone()
        },
        Policy::default()
    );
    assert_eq!(
        policy.sources["offline_reads"],
        Source::Organization {
            seq: 0,
            time: 1_000,
            author: founder.id()
        }
    );
}

#[test]
fn a_known_key_with_a_value_this_release_cannot_parse_is_unsupported() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.append(
        &founder,
        policy(
            &[
                ("clipboard_allowed", Scope::Client, json!(false)),
                ("clipboard_clear_seconds", Scope::Client, json!("twenty")),
            ],
            &[],
        ),
    );
    let derived = Policy::from_log(&org.log);
    assert!(!derived.clipboard_allowed);
    assert_eq!(
        derived
            .unsupported
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["clipboard_clear_seconds"]
    );
    assert_eq!(
        derived.sources["clipboard_allowed"],
        Source::Organization {
            seq: 1,
            time: org.time,
            author: founder.id()
        }
    );
}

#[test]
fn approval_compare_raises_manual_approval_only() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.append(
        &founder,
        policy(&[("approval_compare", Scope::Client, json!(true))], &[]),
    );
    let compared = Policy::from_log(&org.log);
    assert_eq!(compared.device_approval, ApprovalPolicy::Compared);
    assert!(matches!(
        compared.sources["device_approval"],
        Source::Organization { seq: 1, .. }
    ));
    org.append(
        &founder,
        Body::OrgSettings {
            settings: Settings {
                device_approval: Approval::Automatic,
                ..Settings::default()
            },
        },
    );
    let automatic = Policy::from_log(&org.log);
    assert_eq!(automatic.device_approval, ApprovalPolicy::Automatic);
    assert!(matches!(
        automatic.sources["device_approval"],
        Source::Organization { seq: 2, .. }
    ));
}

#[test]
fn the_policy_history_says_how_each_change_moved_each_key() {
    let founder = founder();
    let mut org = Org::new(&founder);
    org.append(
        &founder,
        policy(
            &[
                ("unlock_max_seconds", Scope::Client, json!(300)),
                ("export_allowed", Scope::Client, json!(true)),
                ("org_future", Scope::Client, json!(1)),
            ],
            &[],
        ),
    );
    org.append(
        &founder,
        policy(
            &[
                ("unlock_max_seconds", Scope::Client, json!(600)),
                ("key_protection", Scope::Client, json!("verified")),
                ("clipboard_clear_seconds", Scope::Client, json!("soon")),
            ],
            &["export_allowed"],
        ),
    );
    org.append(
        &founder,
        policy(
            &[("unlock_max_seconds", Scope::Client, json!(60))],
            &["key_protection"],
        ),
    );
    let directions: Vec<Vec<(String, Direction)>> = org
        .log
        .policy_history()
        .into_iter()
        .map(|change| change.directions.into_iter().collect())
        .collect();
    let row = |pairs: &[(&str, Direction)]| -> Vec<(String, Direction)> {
        pairs
            .iter()
            .map(|(key, direction)| ((*key).to_owned(), *direction))
            .collect()
    };
    assert_eq!(
        directions,
        [
            row(&[
                ("export_allowed", Direction::Unchanged),
                ("org_future", Direction::Unknown),
                ("unlock_max_seconds", Direction::Tightened),
            ]),
            row(&[
                ("clipboard_clear_seconds", Direction::Unknown),
                ("export_allowed", Direction::Unchanged),
                ("key_protection", Direction::Tightened),
                ("unlock_max_seconds", Direction::Loosened),
            ]),
            row(&[
                ("key_protection", Direction::Loosened),
                ("unlock_max_seconds", Direction::Tightened),
            ]),
        ]
    );
}

// Paper devices

fn paper(user: Id) -> Dev {
    let mut device = Dev::new(user, DeviceKind::Age);
    device.record.protection = Some(pasejo_protocol::policy::Protection::Paper);
    device.record.label = "paper".into();
    device
}

/// An organization whose founder holds a paper device, plus a second admin
/// and a member.
fn with_paper() -> (Org, Dev, Dev, Dev, Dev) {
    let admin = founder();
    let mut org = Org::new(&admin);
    let sheet = paper(admin.user());
    org.append(
        &admin,
        Body::DeviceAdd {
            device: sheet.record.clone(),
        },
    );
    let second = org.member(&admin, RoleChange::Admin);
    let member = org.member(&admin, RoleChange::Member);
    (org, admin, sheet, second, member)
}

#[test]
fn a_paper_device_approves_and_revokes_devices_of_its_own_user() {
    let (mut org, admin, sheet, _, _) = with_paper();
    assert!(org.log.state().devices[&sheet.id()].record.is_paper());
    let phone = Dev::new(admin.user(), DeviceKind::Age);
    org.append(
        &sheet,
        Body::DeviceAdd {
            device: phone.record.clone(),
        },
    );
    org.append(&sheet, Body::DeviceRevoke { device: admin.id() });
    assert!(org.log.state().active_device(admin.id()).is_none());
    assert!(org.log.state().active_device(phone.id()).is_some());
    org.append(&sheet, Body::DeviceRevoke { device: sheet.id() });
    assert!(org.log.state().active_device(sheet.id()).is_none());
}

#[test]
fn a_paper_device_cannot_touch_devices_of_other_users() {
    let (mut org, _, sheet, second, member) = with_paper();
    let foreign = Dev::new(member.user(), DeviceKind::Age);
    assert_eq!(
        org.try_append(
            &sheet,
            Body::DeviceAdd {
                device: foreign.record
            }
        ),
        Err(Rejection::Unauthorized(
            "make this change with a paper device"
        ))
    );
    for device in [second.id(), member.id()] {
        assert_eq!(
            org.try_append(&sheet, Body::DeviceRevoke { device }),
            Err(Rejection::Unauthorized(
                "make this change with a paper device"
            ))
        );
    }
}

#[test]
fn a_paper_device_makes_no_other_change_although_its_user_is_admin() {
    let (mut org, admin, sheet, _, member) = with_paper();
    let store = org.store(&admin);
    let bodies = [
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::Admin,
        },
        Body::OrgSettings {
            settings: Settings {
                device_approval: Approval::Automatic,
                ..Settings::default()
            },
        },
        Body::RecoverySet {
            recipient: Some(AGE.into()),
        },
        Body::StoreCreate {
            store: Id::random(),
        },
        Body::StoreGrant {
            store,
            principal: Principal::User(member.user()),
            role: StoreRoleChange::Admin,
            expires: None,
        },
        Body::TeamCreate {
            team: Id::random(),
            name: "ops".into(),
        },
    ];
    for body in bodies {
        let kind = body.kind();
        assert_eq!(
            org.try_append(&sheet, body),
            Err(Rejection::Unauthorized(
                "make this change with a paper device"
            )),
            "{kind}"
        );
    }
}

#[test]
fn a_paper_device_adds_no_further_paper_device_and_co_signs_nothing() {
    let (mut org, admin, sheet, second, _) = with_paper();
    assert_eq!(
        org.try_append(
            &sheet,
            Body::DeviceAdd {
                device: paper(admin.user()).record
            }
        ),
        Err(Rejection::Unauthorized(
            "make this change with a paper device"
        ))
    );
    let phone = Dev::new(second.user(), DeviceKind::Age);
    assert_eq!(
        org.try_append_cosigned(
            &second,
            &[&sheet],
            Body::DeviceAdd {
                device: phone.record
            }
        ),
        Err(Rejection::Unauthorized("co-sign with a paper device"))
    );
}

#[test]
fn only_admins_hold_paper_devices_and_only_as_age_devices() {
    let (mut org, admin, _, second, member) = with_paper();
    assert_eq!(
        org.try_append(
            &member,
            Body::DeviceAdd {
                device: paper(member.user()).record
            }
        ),
        Err(Rejection::Unauthorized(
            "add a paper device for a non-admin"
        ))
    );
    assert_eq!(
        org.try_append(
            &admin,
            Body::DeviceAdd {
                device: paper(member.user()).record
            }
        ),
        Err(Rejection::Unauthorized(
            "add a paper device for a non-admin"
        ))
    );
    let mut browser = paper(second.user());
    browser.record.kind = DeviceKind::Hpke;
    browser.record.recipient = b64(&[9; 32]);
    assert_eq!(
        org.try_append(
            &second,
            Body::DeviceAdd {
                device: browser.record
            }
        ),
        Err(Rejection::InvalidDevice)
    );
    org.append(
        &admin,
        Body::DeviceAdd {
            device: paper(second.user()).record,
        },
    );
}

#[test]
fn a_revoked_paper_device_signs_nothing() {
    let (mut org, admin, sheet, _, _) = with_paper();
    org.append(&admin, Body::DeviceRevoke { device: sheet.id() });
    let phone = Dev::new(admin.user(), DeviceKind::Age);
    assert_eq!(
        org.try_append(
            &sheet,
            Body::DeviceAdd {
                device: phone.record
            }
        ),
        Err(Rejection::InactiveSigner)
    );
}

#[test]
fn a_genesis_cannot_found_an_organization_with_a_paper_device() {
    let sheet = paper(Id::random());
    let envelope = genesis(
        Id::random(),
        "Example",
        sheet.record.clone(),
        Settings::default(),
        1_000,
        &sheet.key,
    )
    .unwrap();
    assert_eq!(OrgLog::genesis(envelope).err(), Some(Rejection::Genesis));
}

#[test]
fn paper_devices_receive_keys_like_other_age_devices() {
    let (mut org, admin, sheet, _, _) = with_paper();
    let store = org.store(&admin);
    let entitled = org.log.state().entitled(store, org.time);
    assert!(entitled.full.contains(&sheet.id()));
}

// Post-quantum wrappings and key changes

/// An `age1pq1…` recipient; the log reads only its human-readable part.
const PQ_AGE: &str = "age1pq1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

fn pq_settings() -> Settings {
    Settings {
        pq_wrappings: true,
        ..Settings::default()
    }
}

fn pq_dev(user: Id) -> Dev {
    let mut device = Dev::new(user, DeviceKind::Age);
    device.record.recipient = PQ_AGE.to_owned();
    device
}

#[test]
fn a_device_changes_its_own_recipient_without_an_approval() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    org.append(
        &member,
        Body::DeviceKeys {
            device: member.id(),
            recipient: PQ_AGE.to_owned(),
            attestation: None,
        },
    );
    let state = org.log.state();
    let seq = state.next_seq - 1;
    assert_eq!(state.devices[&member.id()].record.recipient, PQ_AGE);
    assert_eq!(state.devices[&member.id()].keys_seq, Some(seq));
    assert!(state.rekeyed_after(member.id(), seq - 1));
    assert!(!state.rekeyed_after(member.id(), seq));
    assert!(!state.rekeyed_after(founder.id(), 0));
}

#[test]
fn only_the_device_itself_changes_its_keys() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let keys = |device: Id, recipient: &str| Body::DeviceKeys {
        device,
        recipient: recipient.to_owned(),
        attestation: None,
    };
    assert_eq!(
        org.try_append(&founder, keys(member.id(), PQ_AGE)),
        Err(Rejection::Unauthorized("change the keys of another device"))
    );
    assert_eq!(
        org.try_append(&member, keys(member.id(), AGE)),
        Err(Rejection::InvalidDevice)
    );
    assert_eq!(
        org.try_append(&member, keys(member.id(), "pgp key")),
        Err(Rejection::InvalidDevice)
    );
    assert_eq!(
        org.try_append(&member, keys(Id::random(), PQ_AGE)),
        Err(Rejection::UnknownDevice)
    );
    org.append(
        &member,
        Body::DeviceRevoke {
            device: member.id(),
        },
    );
    assert_eq!(
        org.try_append(&founder, keys(member.id(), PQ_AGE)),
        Err(Rejection::UnknownDevice)
    );
}

#[test]
fn required_post_quantum_wrappings_refuse_classic_recipients() {
    let founder = pq_dev(Id::random());
    let mut org = Org::with_settings(&founder, pq_settings());
    let classic = Dev::new(Id::random(), DeviceKind::Age);
    org.append(
        &founder,
        Body::MemberRole {
            user: classic.user(),
            role: RoleChange::Member,
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: classic.record.clone()
            }
        ),
        Err(Rejection::ClassicRecipient)
    );
    let browser = Dev::new(classic.user(), DeviceKind::Hpke);
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: browser.record.clone()
            }
        ),
        Err(Rejection::ClassicRecipient)
    );
    let mut xwing = Dev::new(classic.user(), DeviceKind::Hpke);
    xwing.record.recipient = b64(&[9; 1216]);
    org.append(
        &founder,
        Body::DeviceAdd {
            device: xwing.record.clone(),
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::RecoverySet {
                recipient: Some(AGE.to_owned())
            }
        ),
        Err(Rejection::ClassicRecipient)
    );
    org.append(
        &founder,
        Body::RecoverySet {
            recipient: Some(PQ_AGE.to_owned()),
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceKeys {
                device: founder.id(),
                recipient: AGE.to_owned(),
                attestation: None,
            }
        ),
        Err(Rejection::ClassicRecipient)
    );
}

#[test]
fn a_classic_founder_cannot_found_a_post_quantum_organization() {
    let founder = founder();
    let envelope = genesis(
        Id::random(),
        "Example",
        founder.record.clone(),
        pq_settings(),
        1_000,
        &founder.key,
    )
    .unwrap();
    assert_eq!(
        OrgLog::genesis(envelope).err(),
        Some(Rejection::ClassicRecipient)
    );
}

#[test]
fn requiring_post_quantum_wrappings_leaves_classic_devices_without_keys() {
    let founder = founder();
    let mut org = Org::new(&founder);
    let member = org.member(&founder, RoleChange::Member);
    let store = org.store(&founder);
    org.grant(
        &founder,
        store,
        Principal::User(member.user()),
        StoreRoleChange::Reader,
    );
    org.append(
        &founder,
        Body::RecoverySet {
            recipient: Some(AGE.to_owned()),
        },
    );
    assert_eq!(
        org.try_append(
            &founder,
            Body::OrgSettings {
                settings: pq_settings()
            }
        ),
        Err(Rejection::ClassicRecipient)
    );
    org.append(
        &founder,
        Body::RecoverySet {
            recipient: Some(PQ_AGE.to_owned()),
        },
    );
    org.append(
        &member,
        Body::DeviceKeys {
            device: member.id(),
            recipient: PQ_AGE.to_owned(),
            attestation: None,
        },
    );
    org.append(
        &founder,
        Body::OrgSettings {
            settings: pq_settings(),
        },
    );
    let entitled = org.log.state().entitled(store, org.time);
    assert!(entitled.full.contains(&member.id()));
    assert!(entitled.full.contains(&recovery_id(PQ_AGE)));
    assert!(!entitled.full.contains(&founder.id()));
    assert!(!entitled.names_only.contains(&founder.id()));
}

// Trials before signing

#[test]
fn a_trial_reaches_the_state_an_append_reaches() {
    let alice = founder();
    let mut org = Org::new(&alice);
    let bob = org.member(&alice, RoleChange::Member);
    org.time += 10;
    let entry = next_entry(
        &org.log,
        alice.id(),
        org.time,
        Body::MemberRole {
            user: bob.user(),
            role: RoleChange::Approver,
        },
    );
    let tried = org.log.trial(&entry, &[alice.id()]).unwrap();
    org.log
        .append(seal_entry(&entry, &alice.key).unwrap())
        .unwrap();
    assert_eq!(&tried, org.log.state());
}

#[test]
fn a_trial_refuses_what_an_append_refuses() {
    let (mut org, alice, carol) = two_admin_org();
    let bob = org.member(&alice, RoleChange::Member);
    org.time += 10;
    let entry = |author: &Dev, body| next_entry(&org.log, author.id(), org.time, body);
    let alice_only = entry(
        &alice,
        Body::MemberRole {
            user: bob.user(),
            role: RoleChange::Admin,
        },
    );
    for (entry, signers, rejection) in [
        (
            entry(
                &bob,
                Body::MemberRole {
                    user: bob.user(),
                    role: RoleChange::Admin,
                },
            ),
            vec![bob.id()],
            Rejection::Unauthorized("change roles"),
        ),
        (
            alice_only.clone(),
            vec![alice.id()],
            Rejection::SecondAdminRequired,
        ),
        (
            alice_only.clone(),
            vec![carol.id(), alice.id()],
            Rejection::AuthorNotFirstSigner,
        ),
        (
            alice_only.clone(),
            vec![alice.id(), alice.id()],
            Rejection::DuplicateSigner,
        ),
        (
            alice_only.clone(),
            vec![alice.id(), Id::random()],
            Rejection::InactiveSigner,
        ),
        (
            pasejo_protocol::log::Entry {
                seq: alice_only.seq + 1,
                ..alice_only.clone()
            },
            vec![alice.id()],
            Rejection::WrongSequence,
        ),
    ] {
        assert_eq!(org.log.trial(&entry, &signers), Err(rejection.clone()));
        let mut log = org.log.clone();
        let mut envelope = seal_entry(&entry, &alice.key).unwrap();
        envelope.signatures.clear();
        for signer in &signers {
            let key = [&alice, &bob, &carol]
                .into_iter()
                .find(|dev| dev.id() == *signer)
                .map_or_else(CompositeKey::generate, |dev| dev.key.clone());
            envelope
                .add_signature(Context::LogEntry, *signer, &key)
                .unwrap();
        }
        assert_eq!(log.append(envelope).map(|_| ()), Err(rejection));
    }
    assert!(
        org.log
            .trial(&alice_only, &[alice.id(), carol.id()])
            .is_ok()
    );
}

// Trusted SPIFFE domains and recorded machines

const DOMAIN: &str = "example.org";
const CI: &str = "spiffe://example.org/ci";

fn trust(domain: &str, trusted: bool) -> Body {
    Body::SpiffeTrust(SpiffeTrust {
        trust_domain: domain.parse().unwrap(),
        trusted,
    })
}

fn workload(user: Id, spiffe_id: Option<&str>, devices: &[&Dev]) -> Body {
    let mut devices: Vec<Hash> = devices.iter().map(|dev| dev.record.digest()).collect();
    devices.sort_unstable();
    Body::MemberWorkload(MemberWorkload {
        user,
        spiffe_id: spiffe_id.map(|id| id.parse().unwrap()),
        devices,
    })
}

fn add(dev: &Dev) -> Body {
    Body::DeviceAdd {
        device: dev.record.clone(),
    }
}

fn keys(dev: &Dev, recipient: &str) -> Body {
    Body::DeviceKeys {
        device: dev.id(),
        recipient: recipient.to_owned(),
        attestation: None,
    }
}

fn role(user: Id, role: RoleChange) -> Body {
    Body::MemberRole { user, role }
}

/// `dev` as its record reads once its recipient is `recipient`.
fn rekeyed(dev: &Dev, recipient: &str) -> Dev {
    let mut dev = dev.clone();
    dev.record.recipient = recipient.to_owned();
    dev
}

const OTHER_AGE: &str = "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg";

impl Org {
    /// Appends like `try_append_cosigned`, and checks that a trial of the
    /// same entry reaches the same verdict.
    fn attempt(&mut self, signers: &[&Dev], body: Body) -> Result<(), Rejection> {
        let mut envelope = self.envelope(signers[0], body);
        for cosigner in &signers[1..] {
            envelope
                .add_signature(Context::LogEntry, cosigner.id(), &cosigner.key)
                .unwrap();
        }
        let ids: Vec<Id> = signers.iter().map(|dev| dev.id()).collect();
        let tried = self.log.trial(&envelope.open().unwrap(), &ids);
        let appended = self.log.append(envelope).map(|_| ());
        match tried {
            Ok(state) => {
                assert_eq!(appended, Ok(()));
                assert_eq!(&state, self.log.state());
            }
            Err(rejection) => assert_eq!(appended, Err(rejection)),
        }
        appended
    }

    fn workload(&self, user: Id) -> &Workload {
        &self.log.state().workloads[&user]
    }
}

/// An organization trusting `DOMAIN`, with a machine recorded under `CI` that
/// has one listed device.
fn with_machine() -> (Org, Dev, Dev) {
    let admin = founder();
    let mut org = Org::new(&admin);
    let machine = org.member(&admin, RoleChange::Member);
    org.append(&admin, trust(DOMAIN, true));
    org.append(&admin, workload(machine.user(), Some(CI), &[&machine]));
    (org, admin, machine)
}

#[test]
fn a_device_digest_is_read_back_from_its_text_in_any_case_and_spacing() {
    let dev = founder();
    let digest = dev.record.digest();
    let text = digest_text(&digest);
    assert_eq!(text.len(), 64);
    assert!(text.starts_with(&dev.record.fingerprint().replace(' ', "")));
    assert_eq!(parse_digest(&text), Some(digest));
    let spaced = format!(" {} {}\n", text[..10].to_uppercase(), &text[10..]);
    assert_eq!(parse_digest(&spaced), Some(digest));
    for wrong in [
        "",
        &text[..62],
        &text[..63],
        &format!("{text}00"),
        &format!("{}g", &text[..63]),
        &format!("{}é", &text[..63]),
    ] {
        assert_eq!(parse_digest(wrong), None, "{wrong}");
    }
}

#[test]
fn a_log_without_spiffe_entries_has_no_spiffe_state() {
    let admin = founder();
    let mut org = Org::new(&admin);
    org.member(&admin, RoleChange::Member);
    let state = org.log.state();
    assert!(state.trust_domains.is_empty());
    assert!(state.workloads.is_empty());
    assert_eq!(state.spiffe_since, None);
}

#[test]
fn only_admins_trust_domains_and_record_machines() {
    let (mut org, admin, machine) = with_machine();
    let member = org.member(&admin, RoleChange::Member);
    let approver = org.member(&admin, RoleChange::Approver);
    for author in [&member, &approver, &machine] {
        for body in [trust("other.org", true), trust(DOMAIN, false)] {
            assert_eq!(
                org.attempt(&[author], body),
                Err(Rejection::Unauthorized("change trusted SPIFFE domains"))
            );
        }
        for body in [
            workload(member.user(), None, &[&member]),
            workload(machine.user(), None, &[&machine]),
        ] {
            assert_eq!(
                org.attempt(&[author], body),
                Err(Rejection::Unauthorized("record machine users"))
            );
        }
    }
    org.append(&admin, trust("other.org", true));
    org.append(&admin, workload(member.user(), None, &[&member]));
}

#[test]
fn the_first_spiffe_entry_stays_on_record() {
    let admin = founder();
    let mut org = Org::new(&admin);
    let machine = org.member(&admin, RoleChange::Member);
    let seq = org.log.state().next_seq;
    org.append(&admin, trust(DOMAIN, true));
    org.append(&admin, trust(DOMAIN, false));
    org.append(&admin, workload(machine.user(), None, &[&machine]));
    assert_eq!(org.log.state().spiffe_since, Some(seq));
}

#[test]
fn under_two_admin_every_spiffe_entry_needs_two_admins() {
    let (mut org, alice, carol) = two_admin_org();
    let machine = org.member(&alice, RoleChange::Member);
    for body in [
        trust(DOMAIN, true),
        workload(machine.user(), None, &[&machine]),
        workload(machine.user(), Some(CI), &[&machine]),
        workload(machine.user(), None, &[&machine]),
        trust(DOMAIN, false),
    ] {
        assert_eq!(
            org.attempt(&[&alice], body.clone()),
            Err(Rejection::SecondAdminRequired)
        );
        assert_eq!(
            org.attempt(&[&alice, &machine], body.clone()),
            Err(Rejection::SecondAdminRequired)
        );
        assert_eq!(org.attempt(&[&alice, &carol], body), Ok(()));
    }
    // A listed device needs one signature: both admins signed its digest.
    let next = Dev::new(machine.user(), DeviceKind::Age);
    let body = workload(machine.user(), None, &[&machine, &next]);
    assert_eq!(org.attempt(&[&alice, &carol], body), Ok(()));
    assert_eq!(org.attempt(&[&alice], add(&next)), Ok(()));
}

#[test]
fn a_refused_record_shows_before_the_second_signature_is_asked_for() {
    let (mut org, alice, _) = two_admin_org();
    let machine = org.member(&alice, RoleChange::Member);
    for (body, rejection) in [
        (
            workload(machine.user(), Some(CI), &[&machine]),
            Rejection::UntrustedDomain(DOMAIN.parse().unwrap()),
        ),
        (
            workload(machine.user(), None, &[]),
            Rejection::UnlistedDevice(machine.record.digest()),
        ),
        (
            workload(alice.user(), None, &[&alice]),
            Rejection::WorkloadRole,
        ),
        (workload(Id::random(), None, &[]), Rejection::UnknownUser),
    ] {
        assert_eq!(org.attempt(&[&alice], body), Err(rejection));
    }
}

#[test]
fn a_record_names_a_trusted_domain_and_an_id_nobody_else_has() {
    let (mut org, admin, machine) = with_machine();
    let second = org.member(&admin, RoleChange::Member);
    assert_eq!(
        org.attempt(
            &[&admin],
            workload(second.user(), Some("spiffe://other.org/ci"), &[&second])
        ),
        Err(Rejection::UntrustedDomain("other.org".parse().unwrap()))
    );
    assert_eq!(
        org.attempt(&[&admin], workload(second.user(), Some(CI), &[&second])),
        Err(Rejection::SpiffeIdInUse)
    );
    // Once the first machine gave the ID up, another one takes it.
    org.append(&admin, workload(machine.user(), None, &[&machine]));
    org.append(&admin, workload(second.user(), Some(CI), &[&second]));
}

#[test]
fn a_recorded_machine_stays_a_plain_member() {
    let (mut org, admin, machine) = with_machine();
    for (raised, name) in [
        (RoleChange::Admin, "admin"),
        (RoleChange::Approver, "approver"),
        (RoleChange::Auditor, "auditor"),
    ] {
        assert_eq!(
            org.attempt(&[&admin], role(machine.user(), raised)),
            Err(Rejection::WorkloadRole),
            "{name}"
        );
        let other = org.member(&admin, raised);
        assert_eq!(
            org.attempt(&[&admin], workload(other.user(), None, &[&other])),
            Err(Rejection::WorkloadRole),
            "{name}"
        );
    }
    org.append(&admin, role(machine.user(), RoleChange::Member));
    assert!(org.workload(machine.user()).bound_seq.is_some());
}

#[test]
fn under_two_admin_one_admin_removes_a_machine_and_is_told_why_it_cannot_rise() {
    let (mut org, alice, carol) = two_admin_org();
    let machine = org.member(&alice, RoleChange::Member);
    let body = workload(machine.user(), None, &[&machine]);
    assert_eq!(org.attempt(&[&alice, &carol], body), Ok(()));
    assert_eq!(
        org.attempt(&[&alice], role(machine.user(), RoleChange::Admin)),
        Err(Rejection::WorkloadRole)
    );
    assert_eq!(
        org.attempt(&[&alice], role(machine.user(), RoleChange::None)),
        Ok(())
    );
    assert!(!org.log.state().workloads.contains_key(&machine.user()));
}

#[test]
fn a_record_lists_every_active_device_of_the_machine() {
    let admin = founder();
    let mut org = Org::new(&admin);
    let machine = org.member(&admin, RoleChange::Member);
    let second = Dev::new(machine.user(), DeviceKind::Age);
    org.append(&machine, add(&second));
    assert_eq!(
        org.attempt(&[&admin], workload(machine.user(), None, &[&machine])),
        Err(Rejection::UnlistedDevice(second.record.digest()))
    );
    org.append(
        &admin,
        Body::DeviceRevoke {
            device: second.id(),
        },
    );
    org.append(&admin, workload(machine.user(), None, &[&machine]));
}

#[test]
fn a_user_whose_active_devices_share_a_digest_cannot_be_recorded() {
    let admin = founder();
    let mut org = Org::new(&admin);
    let machine = org.member(&admin, RoleChange::Member);
    let mut twin = machine.clone();
    twin.record.id = Id::random();
    org.append(&admin, add(&twin));
    assert_eq!(
        org.attempt(&[&admin], workload(machine.user(), None, &[&machine])),
        Err(Rejection::DuplicateDevice)
    );
    org.append(&admin, Body::DeviceRevoke { device: twin.id() });
    org.append(&admin, workload(machine.user(), None, &[&machine]));
}

#[test]
fn an_unlisted_device_of_a_machine_is_refused_whoever_signs_it() {
    let (mut org, admin, machine) = with_machine();
    let approver = org.member(&admin, RoleChange::Approver);
    let stolen = Dev::new(machine.user(), DeviceKind::Age);
    for author in [&admin, &approver] {
        assert_eq!(
            org.attempt(&[author], add(&stolen)),
            Err(Rejection::UnlistedDevice(stolen.record.digest()))
        );
    }
    org.append(
        &admin,
        workload(machine.user(), Some(CI), &[&machine, &stolen]),
    );
    org.append(&approver, add(&stolen));
}

#[test]
fn a_machine_cannot_add_even_a_listed_device_of_its_own() {
    let (mut org, admin, machine) = with_machine();
    let next = Dev::new(machine.user(), DeviceKind::Age);
    org.append(
        &admin,
        workload(machine.user(), Some(CI), &[&machine, &next]),
    );
    assert_eq!(
        org.attempt(&[&machine], add(&next)),
        Err(Rejection::Unauthorized("add devices of a recorded machine"))
    );
    org.append(&admin, add(&next));
}

#[test]
fn no_two_devices_of_a_machine_share_a_digest() {
    let (mut org, admin, machine) = with_machine();
    let mut twin = machine.clone();
    twin.record.id = Id::random();
    assert_eq!(
        org.attempt(&[&admin], add(&twin)),
        Err(Rejection::DuplicateDevice)
    );
}

#[test]
fn the_list_of_one_user_says_nothing_about_another_users_devices() {
    let (mut org, admin, machine) = with_machine();
    let person = org.member(&admin, RoleChange::Member);
    let own = Dev::new(person.user(), DeviceKind::Age);
    assert_eq!(org.attempt(&[&person], add(&own)), Ok(()));
    // The same keys under another user have the same digest.
    let mut twin = machine.clone();
    twin.record.id = Id::random();
    twin.record.user = person.user();
    assert_eq!(org.attempt(&[&admin], add(&twin)), Ok(()));
    org.append(&admin, Body::DeviceRevoke { device: twin.id() });
    assert!(
        org.workload(machine.user())
            .devices
            .contains(&machine.record.digest())
    );
}

#[test]
fn two_machines_may_each_list_and_have_a_device_with_the_same_digest() {
    let (mut org, admin, machine) = with_machine();
    let second = org.member(&admin, RoleChange::Member);
    let mut twin = machine.clone();
    twin.record.id = Id::random();
    twin.record.user = second.user();
    assert_eq!(twin.record.digest(), machine.record.digest());
    org.append(&admin, workload(second.user(), None, &[&second, &twin]));
    assert_eq!(org.attempt(&[&admin], add(&twin)), Ok(()));
    // Both records still list every active device of their user.
    for (user, devices) in [
        (second.user(), vec![&second, &twin]),
        (machine.user(), vec![&machine]),
    ] {
        assert_eq!(
            org.attempt(&[&admin], workload(user, None, &devices)),
            Ok(())
        );
    }
}

#[test]
fn a_machine_changes_its_keys_to_listed_ones_only() {
    let (mut org, admin, machine) = with_machine();
    let changed = rekeyed(&machine, OTHER_AGE);
    assert_eq!(
        org.attempt(&[&machine], keys(&machine, OTHER_AGE)),
        Err(Rejection::UnlistedDevice(changed.record.digest()))
    );
    org.append(
        &admin,
        workload(machine.user(), Some(CI), &[&machine, &changed]),
    );
    assert_eq!(org.attempt(&[&machine], keys(&machine, OTHER_AGE)), Ok(()));
    // The old keys are off the list, so the device cannot go back to them.
    assert_eq!(
        org.workload(machine.user()).devices,
        [changed.record.digest()].into()
    );
    assert_eq!(
        org.attempt(&[&changed], keys(&changed, AGE)),
        Err(Rejection::UnlistedDevice(machine.record.digest()))
    );
}

#[test]
fn a_machine_cannot_change_its_keys_to_those_of_its_other_device() {
    let (mut org, admin, machine) = with_machine();
    let changed = rekeyed(&machine, OTHER_AGE);
    let mut second = changed.clone();
    second.record.id = Id::random();
    org.append(
        &admin,
        workload(machine.user(), Some(CI), &[&machine, &changed]),
    );
    org.append(&admin, add(&second));
    assert_eq!(
        org.attempt(&[&machine], keys(&machine, OTHER_AGE)),
        Err(Rejection::DuplicateDevice)
    );
}

#[test]
fn a_revoked_device_returns_only_after_an_admin_lists_it_again() {
    let (mut org, admin, machine) = with_machine();
    org.append(
        &admin,
        Body::DeviceRevoke {
            device: machine.id(),
        },
    );
    assert!(org.workload(machine.user()).devices.is_empty());
    let mut again = machine.clone();
    again.record.id = Id::random();
    assert_eq!(
        org.attempt(&[&admin], add(&again)),
        Err(Rejection::UnlistedDevice(machine.record.digest()))
    );
    org.append(&admin, workload(machine.user(), Some(CI), &[&again]));
    org.append(&admin, add(&again));
}

#[test]
fn an_unbound_machine_keeps_its_devices_and_gets_no_unlisted_one() {
    let (mut org, admin, machine) = with_machine();
    org.append(&admin, workload(machine.user(), None, &[&machine]));
    assert_eq!(
        org.workload(machine.user()),
        &Workload {
            spiffe_id: None,
            devices: [machine.record.digest()].into(),
            bound_seq: None,
        }
    );
    assert!(org.log.state().active_device(machine.id()).is_some());
    let stolen = Dev::new(machine.user(), DeviceKind::Age);
    for author in [&admin, &machine] {
        assert!(org.attempt(&[author], add(&stolen)).is_err());
    }
}

#[test]
fn distrust_unbinds_every_id_of_the_domain_for_good() {
    let (mut org, admin, machine) = with_machine();
    org.append(&admin, trust("other.org", true));
    let other = org.member(&admin, RoleChange::Member);
    org.append(
        &admin,
        workload(other.user(), Some("spiffe://other.org/ci"), &[&other]),
    );
    org.append(&admin, trust(DOMAIN, false));
    for _ in 0..2 {
        let bound = org.workload(machine.user());
        assert_eq!((&bound.spiffe_id, bound.bound_seq), (&None, None));
        assert_eq!(bound.devices, [machine.record.digest()].into());
        assert!(org.workload(other.user()).bound_seq.is_some());
        org.append(&admin, trust(DOMAIN, true));
    }
}

#[test]
fn the_sequence_number_of_a_binding_changes_with_the_id_only() {
    let (mut org, admin, machine) = with_machine();
    let bound = org.workload(machine.user()).bound_seq;
    assert_eq!(bound, Some(org.log.state().next_seq - 1));
    let next = Dev::new(machine.user(), DeviceKind::Age);
    org.append(
        &admin,
        workload(machine.user(), Some(CI), &[&machine, &next]),
    );
    assert_eq!(org.workload(machine.user()).bound_seq, bound);
    let moved = Some("spiffe://example.org/deploy");
    org.append(&admin, workload(machine.user(), moved, &[&machine]));
    assert_eq!(
        org.workload(machine.user()).bound_seq,
        Some(org.log.state().next_seq - 1)
    );
    // The same ID bound again after an unbinding is a new binding.
    org.append(&admin, workload(machine.user(), None, &[&machine]));
    org.append(&admin, workload(machine.user(), moved, &[&machine]));
    assert_eq!(
        org.workload(machine.user()).bound_seq,
        Some(org.log.state().next_seq - 1)
    );
}

#[test]
fn removing_a_machine_deletes_its_record() {
    let (mut org, admin, machine) = with_machine();
    org.append(&admin, role(machine.user(), RoleChange::None));
    assert!(org.log.state().workloads.is_empty());
    // Joined again, it is an ordinary user until it is recorded again.
    org.append(&admin, role(machine.user(), RoleChange::Approver));
    let next = Dev::new(machine.user(), DeviceKind::Age);
    assert_eq!(org.attempt(&[&admin], add(&next)), Ok(()));
    let further = Dev::new(machine.user(), DeviceKind::Age);
    assert_eq!(org.attempt(&[&next], add(&further)), Ok(()));
}

#[test]
fn entries_that_change_nothing_are_admitted() {
    let (mut org, admin, machine) = with_machine();
    for body in [
        trust(DOMAIN, true),
        trust("other.org", false),
        workload(machine.user(), Some(CI), &[&machine]),
    ] {
        let before = org.log.state().clone();
        assert_eq!(org.attempt(&[&admin], body), Ok(()));
        let after = org.log.state();
        assert_eq!(after.trust_domains, before.trust_domains);
        assert_eq!(after.workloads, before.workloads);
    }
}

#[test]
fn a_device_list_has_one_spelling_and_at_most_64_devices() {
    let admin = founder();
    let mut org = Org::new(&admin);
    let user = Id::random();
    org.append(&admin, role(user, RoleChange::Member));
    let list = |devices: Vec<Hash>| {
        Body::MemberWorkload(MemberWorkload {
            user,
            spiffe_id: None,
            devices,
        })
    };
    let digests: Vec<Hash> = (0..=64).map(|byte| Hash([byte; 32])).collect();
    assert_eq!(MAX_WORKLOAD_DEVICES, 64);
    for malformed in [
        digests.clone(),
        vec![digests[1], digests[0]],
        vec![digests[1], digests[1]],
    ] {
        assert_eq!(
            org.attempt(&[&admin], list(malformed)),
            Err(Rejection::Malformed)
        );
    }
    assert_eq!(org.attempt(&[&admin], list(digests[..64].to_vec())), Ok(()));
    assert_eq!(org.attempt(&[&admin], list(Vec::new())), Ok(()));
}

#[test]
fn spiffe_entries_refuse_missing_unknown_and_uncanonical_fields() {
    let admin = founder();
    let mut org = Org::new(&admin);
    let user = Id::random();
    org.append(&admin, role(user, RoleChange::Member));
    org.append(&admin, trust(DOMAIN, true));
    let signed = |log: &OrgLog, kind: &str, body: serde_json::Value| {
        let state = log.state();
        let entry = json!({
            "org": state.org, "seq": state.next_seq, "prev": state.head,
            "time": 5_000, "author": admin.id(), "kind": kind, "body": body,
            "beside": "ignored as in every entry",
        });
        Envelope::seal(Context::LogEntry, &entry, admin.id(), &admin.key).unwrap()
    };
    for (kind, body) in [
        ("spiffe.trust", json!({"trust_domain": DOMAIN})),
        ("spiffe.trust", json!({"trusted": true})),
        (
            "spiffe.trust",
            json!({"trust_domain": DOMAIN, "trusted": true, "until": 7}),
        ),
        (
            "spiffe.trust",
            json!({"trust_domain": "Example.org", "trusted": true}),
        ),
        ("member.workload", json!({"user": user, "devices": []})),
        ("member.workload", json!({"user": user, "spiffe_id": null})),
        (
            "member.workload",
            json!({"user": user, "spiffe_id": null, "devices": [], "expires": 7}),
        ),
        (
            "member.workload",
            json!({"user": user, "spiffe_id": "spiffe://Example.org/ci", "devices": []}),
        ),
        (
            "member.workload",
            json!({"user": user, "spiffe_id": "spiffe://example.org", "devices": []}),
        ),
    ] {
        let envelope = signed(&org.log, kind, body.clone());
        assert_eq!(
            org.log.append(envelope),
            Err(Rejection::Malformed),
            "{kind} {body}"
        );
    }
    for (kind, body) in [
        (
            "spiffe.trust",
            json!({"trust_domain": DOMAIN, "trusted": true}),
        ),
        (
            "member.workload",
            json!({"user": user, "spiffe_id": null, "devices": []}),
        ),
        (
            "member.workload",
            json!({"user": user, "spiffe_id": CI, "devices": []}),
        ),
    ] {
        let envelope = signed(&org.log, kind, body.clone());
        let entry = org.log.append(envelope).expect(kind);
        assert_eq!(serde_json::to_value(&entry.body).unwrap()["body"], body);
    }
}

#[test]
fn a_log_with_recorded_machines_replays_to_the_same_state() {
    let (mut org, admin, machine) = with_machine();
    org.append(&admin, trust(DOMAIN, false));
    org.append(
        &admin,
        Body::DeviceRevoke {
            device: machine.id(),
        },
    );
    let replayed = OrgLog::replay(org.log.entries().iter().cloned()).unwrap();
    assert_eq!(replayed.state(), org.log.state());
}
