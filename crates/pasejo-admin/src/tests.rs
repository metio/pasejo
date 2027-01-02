// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::collections::BTreeMap;

use pasejo_protocol::api::{Action, ClientKind, Enrollment, ReplaceReason};
use pasejo_protocol::attestation::requirement::Shortfall;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::envelope::Signer;
use pasejo_protocol::log::{
    Approval, Body, MemberWorkload, OrgLog, PolicySetting, Principal, RoleChange, Settings,
    SpiffeTrust, StoreRoleChange, genesis, next_entry, seal_entry,
};
use pasejo_protocol::policy::{CalVer, ClientFacts, Policy, Protection, Scope, Source};
use pasejo_protocol::{Hash, Id, Millis, Rejection};
use serde_json::json;

use crate::actions::{Plan, SkipReason, plan};
use crate::view::WorkloadView;
use crate::workload::resolve;
use crate::{
    Actor, ChangeWarning, ClassicExposure, Draft, Operation, Refusal, Route, SettingsPatch,
    SettingsWarning, Signed, change_warnings, classic_exposure, draft, entry_warnings, finish,
    settings_warnings, sign, signature,
};

const TIME: Millis = 1_800_000_000_000;

/// An X25519 age recipient, which a classic key opens.
const CLASSIC_RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

struct Device {
    record: DeviceRecord,
    key: CompositeKey,
}

impl Device {
    fn new(user: Id) -> Self {
        let key = CompositeKey::generate();
        let record = DeviceRecord {
            id: Id::random(),
            user,
            kind: DeviceKind::Age,
            recipient: age::pq::Identity::generate().to_public().to_string(),
            signing_key: key.public_key(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        };
        Self { record, key }
    }

    fn id(&self) -> Id {
        self.record.id
    }
}

/// An organization with two admins (`a`, `b`), a member (`c`), a store
/// created by `a` and a team.
struct Org {
    log: OrgLog,
    a: Device,
    b: Device,
    c: Device,
    store: Id,
    team: Id,
}

impl Org {
    fn new() -> Self {
        let a = Device::new(Id::random());
        let envelope = genesis(
            Id::random(),
            "Acme",
            a.record.clone(),
            Settings::default(),
            TIME,
            &a.key,
        )
        .unwrap();
        let mut org = Self {
            log: OrgLog::genesis(envelope).unwrap(),
            b: Device::new(Id::random()),
            c: Device::new(Id::random()),
            a,
            store: Id::random(),
            team: Id::random(),
        };
        let (b, c) = (org.b.record.clone(), org.c.record.clone());
        org.append_by_a(Body::MemberRole {
            user: b.user,
            role: RoleChange::Admin,
        });
        org.append_by_a(Body::DeviceAdd { device: b });
        org.append_by_a(Body::MemberRole {
            user: c.user,
            role: RoleChange::Member,
        });
        org.append_by_a(Body::DeviceAdd { device: c });
        org.append_by_a(Body::StoreCreate { store: org.store });
        org.append_by_a(Body::TeamCreate {
            team: org.team,
            name: "Ops".into(),
        });
        org
    }

    fn append_by_a(&mut self, body: Body) {
        let entry = next_entry(&self.log, self.a.id(), TIME, body);
        self.log
            .append(seal_entry(&entry, &self.a.key).unwrap())
            .unwrap();
    }

    fn user(device: &Device) -> Id {
        device.record.user
    }
}

#[test]
fn own_pending_devices_are_the_same_persons_others() {
    use pasejo_protocol::api::Enrollment;

    let mut org = Org::new();
    let enrollment = |record: &DeviceRecord| Enrollment {
        device: record.clone(),
        fingerprint: record.fingerprint(),
        requested: TIME,
        user_name: String::new(),
        user_email: String::new(),
        user_machine: false,
    };
    let phone = Device::new(Org::user(&org.c));
    let stranger = Device::new(Id::random());
    let mut malformed = Device::new(Org::user(&org.c));
    malformed.record.label = "phone\u{1b}[2J".into();
    let enrollments =
        [&org.c, &phone, &stranger, &org.a, &malformed].map(|device| enrollment(&device.record));
    let own = |org: &Org, device: &Device| {
        crate::view::own_pending(org.log.state(), device.id(), &enrollments)
    };
    assert_eq!(own(&org, &org.c), [enrollment(&phone.record)]);
    assert!(own(&org, &org.b).is_empty());
    assert!(own(&org, &phone).is_empty(), "not active itself");
    org.append_by_a(Body::DeviceRevoke { device: org.c.id() });
    assert!(own(&org, &org.c).is_empty(), "revoked");
}

fn actor(device: &Device) -> Actor {
    Actor {
        device: device.id(),
        client: ClientFacts {
            kind: ClientKind::Cli,
            version: CalVer(2026, 12, 6),
            protection: Protection::File,
            machine: false,
        },
        now: TIME + 1,
    }
}

fn try_draft(org: &Org, by: &Device, operation: &Operation) -> Result<Draft, Refusal> {
    draft(&org.log, &Policy::default(), &actor(by), operation)
}

/// Drafts, signs and finishes `operation` by `by`, and returns the result.
fn complete(org: &Org, by: &Device, operation: &Operation) -> Result<Signed, Refusal> {
    let draft = try_draft(org, by, operation)?;
    finish(&org.log, &draft, sign(&draft, &by.key).unwrap())
}

/// Completes `operation` as an append and returns the extended log.
fn appended(org: &Org, by: &Device, operation: &Operation) -> OrgLog {
    match complete(org, by, operation).unwrap() {
        Signed::Append { envelope, log } => {
            let entry: pasejo_protocol::log::Entry = envelope.open().unwrap();
            assert_eq!(entry.body.kind(), operation.kind());
            *log
        }
        Signed::Propose { .. } => panic!("{operation:?} was proposed"),
    }
}

fn refused(org: &Org, by: &Device, operation: &Operation) -> Refusal {
    try_draft(org, by, operation).unwrap_err()
}

fn recipient() -> String {
    age::pq::Identity::generate().to_public().to_string()
}

#[test]
fn approving_a_device_adds_it() {
    let org = Org::new();
    let phone = Device::new(Org::user(&org.c));
    let log = appended(
        &org,
        &org.a,
        &Operation::ApproveDevice {
            device: phone.record.clone(),
        },
    );
    assert!(log.state().active_device(phone.id()).is_some());
}

#[test]
fn approving_a_device_of_a_stranger_is_refused() {
    let org = Org::new();
    let stranger = Id::random();
    let device = Device::new(stranger).record;
    assert_eq!(
        refused(&org, &org.a, &Operation::ApproveDevice { device }),
        Refusal::NotMember(stranger)
    );
}

#[test]
fn approving_a_device_without_the_required_attestation_is_refused() {
    let mut org = Org::new();
    org.append_by_a(Body::OrgPolicy {
        set: BTreeMap::from([(
            "attestation_required".to_owned(),
            PolicySetting {
                scope: Scope::Server,
                value: json!("hardware"),
            },
        )]),
        unset: Vec::new(),
    });
    let device = Device::new(Org::user(&org.c)).record;
    assert_eq!(
        refused(&org, &org.a, &Operation::ApproveDevice { device }),
        Refusal::Attestation(Shortfall::Missing)
    );
}

#[test]
fn approving_a_device_twice_is_refused_by_the_log() {
    let org = Org::new();
    let device = org.c.record.clone();
    assert_eq!(
        refused(&org, &org.a, &Operation::ApproveDevice { device }),
        Refusal::Log(Rejection::DuplicateIdentifier)
    );
}

#[test]
fn a_member_approves_no_device_of_another_user() {
    let org = Org::new();
    let device = Device::new(Org::user(&org.b)).record;
    assert_eq!(
        refused(&org, &org.c, &Operation::ApproveDevice { device }),
        Refusal::Log(Rejection::Unauthorized("add devices of other users"))
    );
}

fn paper(user: Id) -> DeviceRecord {
    DeviceRecord {
        protection: Some(Protection::Paper),
        label: "paper".into(),
        ..Device::new(user).record
    }
}

#[test]
fn an_admin_adds_a_paper_device_of_their_own() {
    let org = Org::new();
    let device = paper(Org::user(&org.a));
    let log = appended(
        &org,
        &org.a,
        &Operation::AddPaperDevice {
            device: device.clone(),
        },
    );
    assert!(log.state().active_device(device.id).is_some());
}

#[test]
fn a_member_adds_no_paper_device() {
    let org = Org::new();
    let device = paper(Org::user(&org.c));
    assert_eq!(
        refused(&org, &org.c, &Operation::AddPaperDevice { device }),
        Refusal::NotAdmin
    );
}

#[test]
fn a_paper_device_must_be_one() {
    let org = Org::new();
    let device = Device::new(Org::user(&org.a)).record;
    assert_eq!(
        refused(&org, &org.a, &Operation::AddPaperDevice { device }),
        Refusal::NotPaper
    );
}

#[test]
fn revoking_a_device_deactivates_it() {
    let org = Org::new();
    let log = appended(
        &org,
        &org.a,
        &Operation::RevokeDevice { device: org.c.id() },
    );
    assert!(log.state().active_device(org.c.id()).is_none());
}

#[test]
fn revoking_an_unknown_device_is_refused() {
    let org = Org::new();
    let device = Id::random();
    assert_eq!(
        refused(&org, &org.a, &Operation::RevokeDevice { device }),
        Refusal::UnknownDevice(device)
    );
}

#[test]
fn a_member_revokes_no_device_of_another_user() {
    let org = Org::new();
    assert_eq!(
        refused(
            &org,
            &org.c,
            &Operation::RevokeDevice { device: org.b.id() }
        ),
        Refusal::Log(Rejection::Unauthorized("revoke devices of other users"))
    );
}

#[test]
fn setting_a_role_changes_it() {
    let org = Org::new();
    let user = Org::user(&org.c);
    let log = appended(
        &org,
        &org.a,
        &Operation::SetRole {
            user,
            role: RoleChange::Approver,
        },
    );
    assert_eq!(
        log.state().members.get(&user),
        Some(&pasejo_protocol::log::Role::Approver)
    );
}

#[test]
fn the_last_admin_keeps_their_role() {
    let mut org = Org::new();
    org.append_by_a(Body::MemberRole {
        user: Org::user(&org.b),
        role: RoleChange::Member,
    });
    let user = Org::user(&org.a);
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::SetRole {
                user,
                role: RoleChange::Member
            }
        ),
        Refusal::Log(Rejection::LastAdmin)
    );
}

#[test]
fn a_member_changes_no_role() {
    let org = Org::new();
    let user = Org::user(&org.c);
    assert_eq!(
        refused(
            &org,
            &org.c,
            &Operation::SetRole {
                user,
                role: RoleChange::Admin
            }
        ),
        Refusal::Log(Rejection::Unauthorized("change roles"))
    );
}

#[test]
fn changing_settings_keeps_what_the_patch_leaves_out() {
    let org = Org::new();
    let log = appended(
        &org,
        &org.a,
        &Operation::ChangeSettings {
            settings: SettingsPatch {
                auto_join: Some(true),
                ..SettingsPatch::default()
            },
        },
    );
    assert_eq!(
        log.state().settings,
        Settings {
            auto_join: true,
            ..org.log.state().settings
        }
    );
}

#[test]
fn settings_that_change_nothing_are_refused() {
    let org = Org::new();
    let operation = Operation::ChangeSettings {
        settings: SettingsPatch {
            device_approval: Some(Approval::Manual),
            ..SettingsPatch::default()
        },
    };
    assert_eq!(refused(&org, &org.a, &operation), Refusal::Unchanged);
}

#[test]
fn turning_on_two_admins_is_proposed() {
    let org = Org::new();
    let operation = Operation::ChangeSettings {
        settings: SettingsPatch {
            two_admin: Some(true),
            ..SettingsPatch::default()
        },
    };
    let draft = try_draft(&org, &org.a, &operation).unwrap();
    assert_eq!(draft.route, Route::Propose);
    let signed = finish(&org.log, &draft, sign(&draft, &org.a.key).unwrap()).unwrap();
    let Signed::Propose { mut envelope } = signed else {
        panic!("not proposed");
    };
    // The second admin's co-signature makes the proposal append.
    envelope
        .add_signature(
            pasejo_protocol::envelope::Context::LogEntry,
            org.b.id(),
            &org.b.key,
        )
        .unwrap();
    let mut log = org.log.clone();
    log.append(envelope).unwrap();
    assert!(log.state().settings.two_admin);
}

#[test]
fn a_member_changes_no_settings() {
    let org = Org::new();
    let operation = Operation::ChangeSettings {
        settings: SettingsPatch {
            auto_join: Some(true),
            ..SettingsPatch::default()
        },
    };
    assert_eq!(
        refused(&org, &org.c, &operation),
        Refusal::Log(Rejection::Unauthorized("change settings"))
    );
}

#[test]
fn settings_warn_about_what_they_loosen() {
    let mut org = Org::new();
    let classic = DeviceRecord {
        recipient: CLASSIC_RECIPIENT.into(),
        ..Device::new(Org::user(&org.c)).record
    };
    org.append_by_a(Body::DeviceAdd { device: classic });
    let state = org.log.state();
    let loosened = Settings {
        device_approval: Approval::Automatic,
        offline_reads: true,
        pq_wrappings: true,
        ..state.settings
    };
    assert_eq!(
        settings_warnings(state, &loosened),
        [
            SettingsWarning::AutomaticApproval,
            SettingsWarning::OfflineReads,
            SettingsWarning::ClassicDevices { count: 1 },
        ]
    );
    assert_eq!(settings_warnings(state, &state.settings), []);
}

fn warnings(org: &Org, policy: &Policy, operation: &Operation) -> Vec<ChangeWarning> {
    change_warnings(org.log.state(), policy, operation)
}

fn change(settings: SettingsPatch) -> Operation {
    Operation::ChangeSettings { settings }
}

fn require_protection(level: &str) -> Operation {
    Operation::SetPolicy {
        set: BTreeMap::from([("key_protection".to_owned(), client(json!(level)))]),
    }
}

fn policy_of(level: &str) -> Policy {
    Policy::from_entries(
        &BTreeMap::from([("key_protection".to_owned(), (Scope::Client, json!(level)))]),
        Source::Operator,
    )
}

#[test]
fn a_settings_change_warns_about_what_it_loosens_only_when_it_does() {
    let mut org = Org::new();
    let classic = DeviceRecord {
        recipient: CLASSIC_RECIPIENT.into(),
        ..Device::new(Org::user(&org.c)).record
    };
    org.append_by_a(Body::DeviceAdd { device: classic });
    let loosened = change(SettingsPatch {
        device_approval: Some(Approval::Automatic),
        offline_reads: Some(true),
        pq_wrappings: Some(true),
        ..SettingsPatch::default()
    });
    let policy = Policy::default();
    assert_eq!(
        warnings(&org, &policy, &loosened),
        [
            ChangeWarning::AutomaticApproval,
            ChangeWarning::OfflineReads,
            ChangeWarning::ClassicDevices { count: 1 },
        ]
    );
    let settings = Settings {
        device_approval: Approval::Automatic,
        offline_reads: true,
        pq_wrappings: true,
        ..org.log.state().settings
    };
    org.append_by_a(Body::OrgSettings { settings });
    assert_eq!(warnings(&org, &policy, &loosened), []);
    let joining = change(SettingsPatch {
        auto_join: Some(true),
        ..SettingsPatch::default()
    });
    assert_eq!(warnings(&org, &policy, &joining), []);
}

#[test]
fn a_stricter_key_protection_counts_the_devices_it_leaves_short() {
    let mut org = Org::new();
    let phone = DeviceRecord {
        protection: Some(Protection::Hardware),
        ..Device::new(Org::user(&org.c)).record
    };
    let browser = DeviceRecord {
        protection: Some(Protection::Browser),
        ..Device::new(Org::user(&org.c)).record
    };
    org.append_by_a(Body::DeviceAdd { device: phone });
    org.append_by_a(Body::DeviceAdd { device: browser });
    let hardware = require_protection("hardware");
    assert_eq!(
        warnings(&org, &Policy::default(), &hardware),
        [ChangeWarning::ShortDevices { count: 3 }],
        "browsers receive no data keys and count as meeting every value"
    );
    org.append_by_a(Body::DeviceRevoke { device: org.c.id() });
    assert_eq!(
        warnings(&org, &Policy::default(), &hardware),
        [ChangeWarning::ShortDevices { count: 2 }],
        "a revoked device is not counted"
    );
    assert_eq!(
        warnings(&org, &policy_of("hardware"), &hardware),
        [],
        "the operator already requires it"
    );
    assert_eq!(
        warnings(&org, &policy_of("hardware"), &require_protection("any")),
        [],
        "a looser value leaves nobody short"
    );
    let clipboard = Operation::SetPolicy {
        set: BTreeMap::from([("clipboard_allowed".to_owned(), client(json!(false)))]),
    };
    assert_eq!(warnings(&org, &Policy::default(), &clipboard), []);
}

#[test]
fn a_change_nobody_can_cosign_warns() {
    let mut org = Org::new();
    let policy = Policy::default();
    let two_admin = |on| {
        change(SettingsPatch {
            two_admin: Some(on),
            ..SettingsPatch::default()
        })
    };
    assert_eq!(warnings(&org, &policy, &two_admin(true)), []);

    org.append_by_a(Body::DeviceAdd {
        device: DeviceRecord {
            protection: Some(Protection::Paper),
            ..Device::new(Org::user(&org.b)).record
        },
    });
    org.append_by_a(Body::DeviceRevoke { device: org.b.id() });
    let alone = [ChangeWarning::NoSecondAdmin];
    assert_eq!(
        warnings(&org, &policy, &two_admin(true)),
        alone,
        "the other admin holds a revoked and a paper device"
    );
    assert_eq!(warnings(&org, &policy, &two_admin(false)), []);
    let unset = Operation::UnsetPolicy {
        keys: vec!["export_allowed".into()],
    };
    assert_eq!(warnings(&org, &policy, &unset), []);
}

#[test]
fn while_two_admins_are_required_every_settings_or_policy_change_may_warn() {
    let mut org = Org::new();
    let settings = Settings {
        two_admin: true,
        ..org.log.state().settings
    };
    let entry = next_entry(&org.log, org.a.id(), TIME, Body::OrgSettings { settings });
    let mut envelope = seal_entry(&entry, &org.a.key).unwrap();
    envelope
        .add_signature(
            pasejo_protocol::envelope::Context::LogEntry,
            org.b.id(),
            &org.b.key,
        )
        .unwrap();
    org.log.append(envelope).unwrap();
    let policy = Policy::default();
    let unset = Operation::UnsetPolicy {
        keys: vec!["export_allowed".into()],
    };
    assert_eq!(warnings(&org, &policy, &unset), []);

    org.append_by_a(Body::DeviceRevoke { device: org.b.id() });
    let alone = [ChangeWarning::NoSecondAdmin];
    assert_eq!(warnings(&org, &policy, &unset), alone);
    assert_eq!(warnings(&org, &policy, &require_protection("any")), alone);
    let relaxed = change(SettingsPatch {
        two_admin: Some(false),
        ..SettingsPatch::default()
    });
    assert_eq!(warnings(&org, &policy, &relaxed), alone);
    let role = Operation::SetRole {
        user: Org::user(&org.c),
        role: RoleChange::Approver,
    };
    assert_eq!(warnings(&org, &policy, &role), []);
}

fn client(value: serde_json::Value) -> PolicySetting {
    PolicySetting {
        scope: Scope::Client,
        value,
    }
}

#[test]
fn setting_policies_records_them() {
    let org = Org::new();
    let log = appended(
        &org,
        &org.a,
        &Operation::SetPolicy {
            set: BTreeMap::from([
                ("clipboard_allowed".to_owned(), client(json!(false))),
                (
                    "allowed_networks".to_owned(),
                    PolicySetting {
                        scope: Scope::Server,
                        value: json!(["10.0.0.0/8"]),
                    },
                ),
            ]),
        },
    );
    assert!(log.state().policy.contains_key("clipboard_allowed"));
    assert!(log.state().policy.contains_key("allowed_networks"));
}

#[test]
fn policies_this_release_cannot_hold_are_refused() {
    let org = Org::new();
    for (key, value, refusal) in [
        (
            "Clipboard",
            json!(false),
            Refusal::InvalidPolicyKey("Clipboard".into()),
        ),
        (
            "org_future",
            json!(1),
            Refusal::UnknownPolicyKey("org_future".into()),
        ),
        (
            "unlock_max_seconds",
            json!(5),
            Refusal::InvalidPolicyValue("unlock_max_seconds".into()),
        ),
    ] {
        let operation = Operation::SetPolicy {
            set: BTreeMap::from([(key.to_owned(), client(value))]),
        };
        assert_eq!(refused(&org, &org.a, &operation), refusal, "{key}");
    }
}

#[test]
fn an_empty_policy_change_is_refused_by_the_log() {
    let org = Org::new();
    let operation = Operation::SetPolicy {
        set: BTreeMap::new(),
    };
    assert_eq!(
        refused(&org, &org.a, &operation),
        Refusal::Log(Rejection::Malformed)
    );
}

#[test]
fn unsetting_policies_removes_them() {
    let mut org = Org::new();
    org.append_by_a(Body::OrgPolicy {
        set: BTreeMap::from([("export_allowed".to_owned(), client(json!(false)))]),
        unset: Vec::new(),
    });
    let log = appended(
        &org,
        &org.a,
        &Operation::UnsetPolicy {
            keys: vec!["export_allowed".into()],
        },
    );
    assert!(!log.state().policy.contains_key("export_allowed"));
}

#[test]
fn unsetting_malformed_or_repeated_keys_is_refused() {
    let org = Org::new();
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::UnsetPolicy {
                keys: vec!["Bad-Key".into()]
            }
        ),
        Refusal::InvalidPolicyKey("Bad-Key".into())
    );
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::UnsetPolicy {
                keys: vec!["a".into(), "a".into()]
            }
        ),
        Refusal::RepeatedPolicyKey("a".into())
    );
}

#[test]
fn a_member_changes_no_policy() {
    let org = Org::new();
    let operation = Operation::SetPolicy {
        set: BTreeMap::from([("export_allowed".to_owned(), client(json!(false)))]),
    };
    assert_eq!(
        refused(&org, &org.c, &operation),
        Refusal::Log(Rejection::Unauthorized("change policies"))
    );
}

#[test]
fn creating_a_team_records_it() {
    let org = Org::new();
    let team = Id::random();
    let log = appended(
        &org,
        &org.a,
        &Operation::CreateTeam {
            team,
            name: "Dev".into(),
        },
    );
    assert_eq!(log.state().teams[&team].name, "Dev");
}

#[test]
fn a_team_name_is_taken_whatever_its_case() {
    let org = Org::new();
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::CreateTeam {
                team: Id::random(),
                name: "OPS".into()
            }
        ),
        Refusal::TeamExists("OPS".into())
    );
}

#[test]
fn a_synced_team_may_share_a_name() {
    let org = Org::new();
    let team = Id::random();
    let log = appended(
        &org,
        &org.a,
        &Operation::CreateSyncedTeam {
            team,
            name: "Ops".into(),
        },
    );
    assert_eq!(log.state().teams[&team].name, "Ops");
    assert_eq!(log.state().teams[&org.team].name, "Ops");
}

#[test]
fn team_names_and_identifiers_follow_the_log() {
    let org = Org::new();
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::CreateTeam {
                team: Id::random(),
                name: " ".into()
            }
        ),
        Refusal::Log(Rejection::InvalidName)
    );
    assert_eq!(
        refused(
            &org,
            &org.a,
            &Operation::CreateTeam {
                team: org.store,
                name: "Dev".into()
            }
        ),
        Refusal::Log(Rejection::DuplicateIdentifier)
    );
}

#[test]
fn team_membership_changes() {
    let org = Org::new();
    let user = Org::user(&org.c);
    let log = appended(
        &org,
        &org.a,
        &Operation::SetTeamMember {
            team: org.team,
            user,
            member: true,
        },
    );
    assert!(log.state().teams[&org.team].members.contains(&user));
}

#[test]
fn membership_of_unknown_teams_is_refused() {
    let org = Org::new();
    let operation = Operation::SetTeamMember {
        team: Id::random(),
        user: Org::user(&org.c),
        member: true,
    };
    assert_eq!(
        refused(&org, &org.a, &operation),
        Refusal::Log(Rejection::UnknownTeam)
    );
}

#[test]
fn deleting_a_team_removes_it_and_its_grants() {
    let mut org = Org::new();
    org.append_by_a(Body::StoreGrant {
        store: org.store,
        principal: Principal::Team(org.team),
        role: StoreRoleChange::Reader,
        expires: None,
    });
    let log = appended(&org, &org.a, &Operation::DeleteTeam { team: org.team });
    assert!(!log.state().teams.contains_key(&org.team));
    assert!(
        !log.state().stores[&org.store]
            .grants
            .contains_key(&Principal::Team(org.team))
    );
}

#[test]
fn deleting_an_unknown_team_is_refused() {
    let org = Org::new();
    let team = Id::random();
    assert_eq!(
        refused(&org, &org.a, &Operation::DeleteTeam { team }),
        Refusal::UnknownTeam(team)
    );
}

#[test]
fn a_member_deletes_no_team() {
    let org = Org::new();
    assert_eq!(
        refused(&org, &org.c, &Operation::DeleteTeam { team: org.team }),
        Refusal::Log(Rejection::Unauthorized("delete teams"))
    );
}

#[test]
fn a_store_admin_deletes_the_store() {
    let org = Org::new();
    let log = appended(&org, &org.a, &Operation::DeleteStore { store: org.store });
    assert!(log.state().stores[&org.store].deleted);
}

#[test]
fn a_deleted_or_unknown_store_is_not_deleted() {
    let org = Org::new();
    let log = appended(&org, &org.a, &Operation::DeleteStore { store: org.store });
    let deleted = Org { log, ..org };
    assert_eq!(
        refused(
            &deleted,
            &deleted.a,
            &Operation::DeleteStore {
                store: deleted.store
            }
        ),
        Refusal::UnknownStore(deleted.store)
    );
    let store = Id::random();
    assert_eq!(
        refused(&deleted, &deleted.a, &Operation::DeleteStore { store }),
        Refusal::UnknownStore(store)
    );
}

#[test]
fn only_a_store_admin_deletes_a_store() {
    let org = Org::new();
    assert_eq!(
        refused(&org, &org.c, &Operation::DeleteStore { store: org.store }),
        Refusal::Log(Rejection::Unauthorized("delete this store"))
    );
}

#[test]
fn deleting_a_store_needs_a_second_admin_under_two_admin() {
    let mut org = Org::new();
    let settings = Settings {
        two_admin: true,
        ..org.log.state().settings
    };
    let entry = next_entry(&org.log, org.a.id(), TIME, Body::OrgSettings { settings });
    let mut envelope = seal_entry(&entry, &org.a.key).unwrap();
    envelope
        .add_signature(
            pasejo_protocol::envelope::Context::LogEntry,
            org.b.id(),
            &org.b.key,
        )
        .unwrap();
    org.log.append(envelope).unwrap();
    let draft = try_draft(&org, &org.a, &Operation::DeleteStore { store: org.store }).unwrap();
    assert_eq!(draft.route, Route::Propose);
}

#[test]
fn members_list_roles_devices_and_teams() {
    let mut org = Org::new();
    let c = Org::user(&org.c);
    org.append_by_a(Body::TeamMember {
        team: org.team,
        user: c,
        member: true,
    });
    let alpha = Id::random();
    org.append_by_a(Body::TeamCreate {
        team: alpha,
        name: "alpha".into(),
    });
    org.append_by_a(Body::TeamMember {
        team: alpha,
        user: c,
        member: true,
    });
    let members = crate::view::members(org.log.state());
    assert_eq!(members.len(), 3);
    assert!(
        members[..2]
            .iter()
            .all(|member| member.role == pasejo_protocol::log::Role::Admin)
    );
    let member = members.iter().find(|member| member.user == c).unwrap();
    assert_eq!(member.role, pasejo_protocol::log::Role::Member);
    assert_eq!(member.devices, vec![org.c.id()]);
    // Teams follow their names, without regard to case.
    assert_eq!(member.teams, vec![alpha, org.team]);
    let teams = crate::view::teams(org.log.state());
    assert_eq!(
        teams
            .iter()
            .map(|team| team.name.as_str())
            .collect::<Vec<_>>(),
        ["alpha", "Ops"]
    );
    assert_eq!(teams[1].members, vec![c]);
}

#[test]
fn a_revoked_device_leaves_the_member_view() {
    let org = Org::new();
    let log = appended(
        &org,
        &org.a,
        &Operation::RevokeDevice { device: org.c.id() },
    );
    let members = crate::view::members(log.state());
    let member = members
        .iter()
        .find(|member| member.user == Org::user(&org.c))
        .unwrap();
    assert_eq!(member.devices, Vec::<pasejo_protocol::Id>::new());
}

#[test]
fn granting_a_store_role_records_it() {
    let org = Org::new();
    let principal = Principal::Team(org.team);
    let log = appended(
        &org,
        &org.a,
        &Operation::GrantStore {
            store: org.store,
            principal,
            role: StoreRoleChange::Reader,
            expires: Some(TIME + 60_000),
        },
    );
    assert!(
        log.state().stores[&org.store]
            .grants
            .contains_key(&principal)
    );
}

#[test]
fn grants_on_unknown_stores_or_expired_grants_are_refused() {
    let org = Org::new();
    let grant = |store, expires| Operation::GrantStore {
        store,
        principal: Principal::User(Org::user(&org.c)),
        role: StoreRoleChange::Reader,
        expires,
    };
    assert_eq!(
        refused(&org, &org.a, &grant(Id::random(), None)),
        Refusal::Log(Rejection::UnknownStore)
    );
    assert_eq!(
        refused(&org, &org.a, &grant(org.store, Some(TIME))),
        Refusal::Log(Rejection::ExpiryInPast)
    );
}

#[test]
fn setting_the_recovery_recipient_records_it() {
    let org = Org::new();
    let recipient = recipient();
    let log = appended(
        &org,
        &org.a,
        &Operation::SetRecovery {
            recipient: Some(recipient.clone()),
        },
    );
    assert_eq!(log.state().recovery.as_deref(), Some(recipient.as_str()));
}

fn set_recovery(recipient: Option<&str>) -> Operation {
    Operation::SetRecovery {
        recipient: recipient.map(ToOwned::to_owned),
    }
}

#[test]
fn a_recovery_recipient_that_does_not_decode_is_refused() {
    let org = Org::new();
    let mut mistyped = recipient();
    let last = if mistyped.pop() == Some('q') {
        'p'
    } else {
        'q'
    };
    mistyped.push(last);
    for refused_recipient in ["not-a-recipient", "age1pq1nonsense", &mistyped] {
        assert_eq!(
            refused(&org, &org.a, &set_recovery(Some(refused_recipient))),
            Refusal::Log(Rejection::InvalidRecovery),
            "{refused_recipient}"
        );
    }
}

#[test]
fn the_recovery_recipient_is_replaced_and_removed_but_not_set_again() {
    let mut org = Org::new();
    let nothing = set_recovery(None);
    assert_eq!(refused(&org, &org.a, &nothing), Refusal::Unchanged);

    let (first, second) = (recipient(), recipient());
    org.log = appended(&org, &org.a, &set_recovery(Some(&first)));
    let same = set_recovery(Some(&first));
    assert_eq!(refused(&org, &org.a, &same), Refusal::Unchanged);
    org.log = appended(&org, &org.a, &set_recovery(Some(&second)));
    assert_eq!(org.log.state().recovery, Some(second));
    org.log = appended(&org, &org.a, &nothing);
    assert_eq!(org.log.state().recovery, None);
}

#[test]
fn a_recovery_recipient_waits_for_the_second_admin_where_two_are_required() {
    let mut org = Org::new();
    let settings = Settings {
        two_admin: true,
        ..org.log.state().settings
    };
    let entry = next_entry(&org.log, org.a.id(), TIME, Body::OrgSettings { settings });
    let mut envelope = seal_entry(&entry, &org.a.key).unwrap();
    envelope
        .add_signature(
            pasejo_protocol::envelope::Context::LogEntry,
            org.b.id(),
            &org.b.key,
        )
        .unwrap();
    org.log.append(envelope).unwrap();
    let draft = try_draft(&org, &org.a, &set_recovery(Some(&recipient()))).unwrap();
    assert_eq!(draft.route, Route::Propose);
}

fn outdated() -> Policy {
    Policy {
        min_client_version: Some(CalVer(2099, 1, 1)),
        ..Policy::default()
    }
}

#[test]
fn the_policy_forbids_outdated_clients_every_change() {
    let org = Org::new();
    let operation = Operation::RevokeDevice { device: org.c.id() };
    let Err(Refusal::Policy(denial)) = draft(&org.log, &outdated(), &actor(&org.a), &operation)
    else {
        panic!("not denied");
    };
    assert_eq!(denial.key, "min_client_version");
}

#[test]
fn an_operation_check_comes_before_the_policy() {
    let org = Org::new();
    let device = Id::random();
    assert_eq!(
        draft(
            &org.log,
            &outdated(),
            &actor(&org.a),
            &Operation::RevokeDevice { device }
        ),
        Err(Refusal::UnknownDevice(device))
    );
}

#[test]
fn drafts_are_signed_over_their_message() {
    let org = Org::new();
    let draft = try_draft(
        &org,
        &org.a,
        &Operation::RevokeDevice { device: org.c.id() },
    )
    .unwrap();
    assert_eq!(draft.payload, serde_json::to_vec(&draft.entry).unwrap());
    assert_eq!(
        draft.message,
        pasejo_protocol::envelope::Context::LogEntry.message(&draft.payload)
    );
    assert_eq!(draft.entry.seq, org.log.state().next_seq);
    assert_eq!(draft.entry.time, TIME + 1);
}

#[test]
fn signature_halves_signed_apart_finish_a_draft() {
    let org = Org::new();
    let draft = try_draft(
        &org,
        &org.a,
        &Operation::RevokeDevice { device: org.c.id() },
    )
    .unwrap();
    let halves = signature(
        &org.a.key.sign_ml_dsa(&draft.message).unwrap(),
        &org.a.key.sign_ecdsa(&draft.message).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        finish(&org.log, &draft, halves).unwrap(),
        Signed::Append { .. }
    ));
}

#[test]
fn a_signature_by_another_key_is_refused() {
    let org = Org::new();
    for operation in [
        Operation::RevokeDevice { device: org.c.id() },
        Operation::ChangeSettings {
            settings: SettingsPatch {
                two_admin: Some(true),
                ..SettingsPatch::default()
            },
        },
    ] {
        let draft = try_draft(&org, &org.a, &operation).unwrap();
        assert_eq!(
            finish(&org.log, &draft, sign(&draft, &org.b.key).unwrap()).unwrap_err(),
            Refusal::BadSignature,
            "{:?}",
            draft.route
        );
    }
}

#[test]
fn a_draft_the_log_moved_past_is_refused_and_drafted_again() {
    let mut org = Org::new();
    let operation = Operation::RevokeDevice { device: org.c.id() };
    let stale = try_draft(&org, &org.a, &operation).unwrap();
    org.append_by_a(Body::TeamCreate {
        team: Id::random(),
        name: "Dev".into(),
    });
    assert_eq!(
        finish(&org.log, &stale, sign(&stale, &org.a.key).unwrap()).unwrap_err(),
        Refusal::Log(Rejection::WrongSequence)
    );
    assert!(matches!(
        complete(&org, &org.a, &operation).unwrap(),
        Signed::Append { .. }
    ));
}

#[test]
fn a_redraft_rechecks_what_the_log_changed() {
    let mut org = Org::new();
    let operation = Operation::RevokeDevice { device: org.c.id() };
    try_draft(&org, &org.a, &operation).unwrap();
    org.append_by_a(Body::DeviceRevoke { device: org.c.id() });
    assert_eq!(
        refused(&org, &org.a, &operation),
        Refusal::UnknownDevice(org.c.id())
    );
}

#[test]
fn operations_cross_bindings_as_json() {
    let operation = Operation::GrantStore {
        store: Id::random(),
        principal: Principal::User(Id::random()),
        role: StoreRoleChange::Writer,
        expires: None,
    };
    let json = serde_json::to_value(&operation).unwrap();
    assert_eq!(json["operation"], "grant_store");
    assert_eq!(
        serde_json::from_value::<Operation>(json).unwrap(),
        operation
    );
}

#[test]
fn admins_learn_what_still_relies_on_classic_keys() {
    let mut org = Org::new();
    assert_eq!(
        classic_exposure(org.log.state()),
        Some(ClassicExposure::Admitted)
    );

    let classic = DeviceRecord {
        recipient: CLASSIC_RECIPIENT.into(),
        ..Device::new(Org::user(&org.c)).record
    };
    org.append_by_a(Body::DeviceAdd { device: classic });
    org.append_by_a(Body::RecoverySet {
        recipient: Some(CLASSIC_RECIPIENT.into()),
    });
    assert_eq!(
        classic_exposure(org.log.state()),
        Some(ClassicExposure::Keys { count: 2 })
    );

    org.append_by_a(Body::RecoverySet {
        recipient: Some(recipient()),
    });
    assert_eq!(
        classic_exposure(org.log.state()),
        Some(ClassicExposure::Keys { count: 1 })
    );
}

#[test]
fn an_organization_requiring_post_quantum_wrappings_is_not_exposed() {
    let org = Org::new();
    let log = appended(
        &org,
        &org.a,
        &Operation::ChangeSettings {
            settings: SettingsPatch {
                pq_wrappings: Some(true),
                ..SettingsPatch::default()
            },
        },
    );
    assert_eq!(classic_exposure(log.state()), None);
}

#[test]
fn a_member_creates_a_store_and_administers_it() {
    let org = Org::new();
    let store = Id::random();
    let log = appended(&org, &org.c, &Operation::CreateStore { store });
    let state = log.state();
    assert!(state.stores.contains_key(&store));
    assert!(
        state
            .store_users(store, TIME + 1)
            .contains(&Org::user(&org.c))
    );
}

#[test]
fn a_stranger_creates_no_store() {
    let mut org = Org::new();
    let stranger = Device::new(Id::random());
    let operation = Operation::CreateStore {
        store: Id::random(),
    };
    // Only members have active devices.
    assert_eq!(
        refused(&org, &stranger, &operation),
        Refusal::Log(Rejection::InactiveSigner)
    );
    org.append_by_a(Body::MemberRole {
        user: Org::user(&stranger),
        role: RoleChange::Member,
    });
    org.append_by_a(Body::DeviceAdd {
        device: stranger.record.clone(),
    });
    appended(&org, &stranger, &operation);
}

#[test]
fn a_store_identifier_is_taken_once() {
    let org = Org::new();
    assert_eq!(
        refused(&org, &org.c, &Operation::CreateStore { store: org.store }),
        Refusal::Log(Rejection::DuplicateIdentifier)
    );
}

#[test]
fn the_policy_forbids_outdated_clients_creating_stores() {
    let org = Org::new();
    let operation = Operation::CreateStore {
        store: Id::random(),
    };
    let Err(Refusal::Policy(denial)) = draft(&org.log, &outdated(), &actor(&org.a), &operation)
    else {
        panic!("not denied");
    };
    assert_eq!(denial.key, "min_client_version");
}

mod stores {
    use pasejo_protocol::api::{Action, Enrollment, Rotation, RotationItem};
    use pasejo_protocol::device::DeviceKind;
    use pasejo_protocol::log::{Body, Principal, StoreRoleChange};
    use pasejo_protocol::passkey::PasskeyLookup;
    use pasejo_protocol::store::{IndexEntry, IndexPlain, LookupPlain};
    use pasejo_protocol::{Hash, Id};

    use super::{CLASSIC_RECIPIENT, Device, Org, TIME};
    use crate::stores::{
        ClassicKey, EntryKind, Exposed, exposed, needs_lookup, purge_blockers, store_of,
    };

    fn classic(user: Id, label: &str) -> Device {
        let mut device = Device::new(user);
        device.record.recipient = CLASSIC_RECIPIENT.into();
        device.record.label = label.into();
        device
    }

    /// `org` with a classic device of `c`, who reads the store.
    fn with_classic_reader(org: &mut Org, kind: DeviceKind) -> Id {
        let mut device = classic(Org::user(&org.c), "old phone");
        device.record.kind = kind;
        if kind == DeviceKind::Hpke {
            // An HPKE device's recipient is a 32-byte X25519 key.
            device.record.recipient = pasejo_protocol::encoding::b64(&[7; 32]);
        }
        let id = device.id();
        org.append_by_a(Body::DeviceAdd {
            device: device.record,
        });
        org.append_by_a(Body::StoreGrant {
            store: org.store,
            principal: Principal::User(Org::user(&org.c)),
            role: StoreRoleChange::Reader,
            expires: None,
        });
        id
    }

    #[test]
    fn an_all_post_quantum_store_has_no_blockers() {
        let org = Org::new();
        assert!(purge_blockers(org.log.state(), org.store, TIME).is_empty());
    }

    #[test]
    fn a_classic_device_with_full_keys_blocks_the_purge() {
        let mut org = Org::new();
        let device = with_classic_reader(&mut org, DeviceKind::Age);
        assert_eq!(
            purge_blockers(org.log.state(), org.store, TIME),
            vec![ClassicKey::Device {
                device,
                label: "old phone".into()
            }]
        );
    }

    #[test]
    fn a_classic_device_with_names_only_blocks_the_purge() {
        let mut org = Org::new();
        let device = with_classic_reader(&mut org, DeviceKind::Hpke);
        assert_eq!(
            purge_blockers(org.log.state(), org.store, TIME),
            vec![ClassicKey::Device {
                device,
                label: "old phone".into()
            }]
        );
    }

    #[test]
    fn a_revoked_classic_device_blocks_nothing() {
        let mut org = Org::new();
        let device = with_classic_reader(&mut org, DeviceKind::Age);
        org.append_by_a(Body::DeviceRevoke { device });
        assert!(purge_blockers(org.log.state(), org.store, TIME).is_empty());
    }

    #[test]
    fn a_classic_recovery_recipient_blocks_the_purge() {
        let mut org = Org::new();
        org.append_by_a(Body::RecoverySet {
            recipient: Some(CLASSIC_RECIPIENT.into()),
        });
        assert_eq!(
            purge_blockers(org.log.state(), org.store, TIME),
            vec![ClassicKey::Recovery]
        );
    }

    #[test]
    fn only_store_actions_belong_to_a_store() {
        let store = Id::random();
        let user = Id::random();
        assert_eq!(
            store_of(&Action::RotateEpoch { store, epoch: 1 }),
            Some(store)
        );
        assert_eq!(
            store_of(&Action::WrapKeys {
                store,
                epoch: 1,
                devices: vec![]
            }),
            Some(store)
        );
        let device = Device::new(user).record;
        for action in [
            Action::ApproveDevice {
                enrollment: Box::new(Enrollment {
                    fingerprint: device.fingerprint(),
                    device,
                    requested: TIME,
                    user_name: String::new(),
                    user_email: String::new(),
                    user_machine: false,
                }),
            },
            Action::JoinMember {
                user,
                name: String::new(),
                email: String::new(),
            },
            Action::RemoveMember { user },
            Action::SyncTeam {
                team: Id::random(),
                name: String::new(),
                exists: true,
                add: vec![],
                remove: vec![],
            },
            Action::RevokeExpired {
                store,
                principal: Principal::User(user),
            },
            Action::RevokeGrant {
                store,
                principal: Principal::User(user),
                review: Id::random(),
            },
            Action::CosignCheckpoint { seq: 1 },
            Action::ReplaceDevice {
                device: Id::random(),
                user,
                reason: pasejo_protocol::api::ReplaceReason::default(),
            },
        ] {
            assert_eq!(store_of(&action), None, "{action:?}");
        }
    }

    fn entry(id: Id) -> IndexEntry {
        IndexEntry {
            id,
            version: 1,
            hash: Hash([0; 32]),
        }
    }

    struct Fixture {
        index: IndexPlain,
        fetched: Id,
        unfetched: Id,
        rewritten: Id,
        passkey: Id,
        lost: Id,
    }

    fn fixture() -> Fixture {
        let [fetched, unfetched, rewritten, passkey, lost] = [(); 5].map(|()| Id::random());
        let mut index = IndexPlain::default();
        index.secrets.insert("fetched".into(), entry(fetched));
        index.secrets.insert("unfetched".into(), entry(unfetched));
        index.otp.insert("rewritten".into(), entry(rewritten));
        index.passkeys.insert("login".into(), entry(passkey));
        Fixture {
            index,
            fetched,
            unfetched,
            rewritten,
            passkey,
            lost,
        }
    }

    fn rotation(fixture: &Fixture, ended: Option<u64>) -> Rotation {
        let item = |id, fetched, rewritten| RotationItem {
            id,
            fetched,
            rewritten,
        };
        Rotation {
            user: Id::random(),
            ended,
            items: vec![
                item(fixture.fetched, true, false),
                item(fixture.unfetched, false, false),
                item(fixture.rewritten, true, true),
                item(fixture.passkey, false, false),
                item(fixture.lost, true, false),
            ],
        }
    }

    #[test]
    fn exposed_lists_fetched_entries_every_passkey_and_lost_names() {
        let fixture = fixture();
        assert!(needs_lookup(&fixture.index));
        let lookup = LookupPlain {
            secrets: std::collections::BTreeMap::new(),
            passkeys: std::collections::BTreeMap::from([(
                "login".into(),
                PasskeyLookup {
                    rp_id: "example.com".into(),
                    user_name: "alice".into(),
                    credential_id: "AA".into(),
                },
            )]),
        };
        let listed = exposed(
            &rotation(&fixture, Some(TIME)),
            &fixture.index,
            Some(&lookup),
        );
        assert_eq!(
            listed,
            vec![
                Exposed {
                    kind: Some(EntryKind::Secret),
                    id: fixture.fetched,
                    name: Some("fetched".into()),
                    rp_id: None,
                },
                Exposed {
                    kind: Some(EntryKind::Passkey),
                    id: fixture.passkey,
                    name: Some("login".into()),
                    rp_id: Some("example.com".into()),
                },
                Exposed {
                    kind: None,
                    id: fixture.lost,
                    name: None,
                    rp_id: None,
                },
            ]
        );
    }

    #[test]
    fn exposed_lists_passkeys_without_a_lookup_object() {
        let fixture = fixture();
        let listed = exposed(&rotation(&fixture, Some(TIME)), &fixture.index, None);
        let passkey = listed
            .iter()
            .find(|item| item.id == fixture.passkey)
            .unwrap();
        assert_eq!(passkey.rp_id, None);
        assert_eq!(passkey.name.as_deref(), Some("login"));
    }

    #[test]
    fn exposed_lists_nothing_while_access_lasts() {
        let fixture = fixture();
        assert!(exposed(&rotation(&fixture, None), &fixture.index, None).is_empty());
        assert!(!needs_lookup(&IndexPlain::default()));
    }
}

fn enrollment(device: &Device) -> Action {
    Action::ApproveDevice {
        enrollment: Box::new(Enrollment {
            device: device.record.clone(),
            fingerprint: "what the server claims".into(),
            requested: TIME,
            user_name: String::new(),
            user_email: String::new(),
            user_machine: false,
        }),
    }
}

#[test]
fn an_enrollment_waits_for_a_person_unless_approval_is_automatic() {
    let mut org = Org::new();
    let phone = Device::new(Org::user(&org.c));
    let action = enrollment(&phone);
    assert_eq!(
        plan(org.log.state(), &action),
        Plan::Approve(Box::new(phone.record.clone()))
    );
    org.append_by_a(Body::OrgSettings {
        settings: Settings {
            device_approval: Approval::Automatic,
            ..org.log.state().settings
        },
    });
    assert_eq!(
        plan(org.log.state(), &action),
        Plan::Changes(vec![Operation::ApproveDevice {
            device: phone.record,
        }])
    );
}

#[test]
fn an_enrollment_of_a_stranger_or_a_known_device_is_skipped() {
    let org = Org::new();
    let stranger = Device::new(Id::random());
    assert_eq!(
        plan(org.log.state(), &enrollment(&stranger)),
        Plan::Skip(SkipReason::NotMember)
    );
    assert_eq!(
        plan(org.log.state(), &enrollment(&org.c)),
        Plan::Skip(SkipReason::Done)
    );
}

#[test]
fn membership_actions_become_roles() {
    let org = Org::new();
    let user = Id::random();
    let join = Action::JoinMember {
        user,
        name: "Ada".into(),
        email: String::new(),
    };
    for (action, role) in [
        (join, RoleChange::Member),
        (Action::RemoveMember { user }, RoleChange::None),
    ] {
        assert_eq!(
            plan(org.log.state(), &action),
            Plan::Changes(vec![Operation::SetRole { user, role }])
        );
    }
}

#[test]
fn a_team_sync_creates_a_missing_team_before_its_members() {
    let org = Org::new();
    let (team, added, removed) = (Id::random(), Id::random(), Id::random());
    let sync = |exists| Action::SyncTeam {
        team,
        name: "Dev".into(),
        exists,
        add: vec![added],
        remove: vec![removed],
    };
    let members = [(added, true), (removed, false)]
        .map(|(user, member)| Operation::SetTeamMember { team, user, member });
    assert_eq!(
        plan(org.log.state(), &sync(true)),
        Plan::Changes(members.to_vec())
    );
    let create = Operation::CreateSyncedTeam {
        team,
        name: "Dev".into(),
    };
    assert_eq!(
        plan(org.log.state(), &sync(false)),
        Plan::Changes(std::iter::once(create).chain(members).collect())
    );
}

#[test]
fn expired_and_reviewed_grants_are_removed() {
    let org = Org::new();
    let principal = Principal::Team(org.team);
    let removal = Plan::Changes(vec![Operation::GrantStore {
        store: org.store,
        principal,
        role: StoreRoleChange::None,
        expires: None,
    }]);
    let expired = Action::RevokeExpired {
        store: org.store,
        principal,
    };
    let reviewed = Action::RevokeGrant {
        store: org.store,
        principal,
        review: Id::random(),
    };
    assert_eq!(plan(org.log.state(), &expired), removal);
    assert_eq!(plan(org.log.state(), &reviewed), removal);
}

#[test]
fn key_checkpoint_and_replacement_actions_are_no_changes_of_the_log() {
    let org = Org::new();
    let store = org.store;
    let device = org.c.id();
    for (action, planned) in [
        (Action::RotateEpoch { store, epoch: 1 }, Plan::NeedsKeys),
        (
            Action::WrapKeys {
                store,
                epoch: 0,
                devices: vec![device],
            },
            Plan::NeedsKeys,
        ),
        (Action::CosignCheckpoint { seq: 7 }, Plan::Cosign { seq: 7 }),
        (
            Action::ReplaceDevice {
                device,
                user: Org::user(&org.c),
                reason: ReplaceReason::KeyProtection,
            },
            Plan::Skip(SkipReason::ReplaceDevice { device }),
        ),
    ] {
        assert_eq!(plan(org.log.state(), &action), planned);
    }
}

mod consequences {
    use pasejo_protocol::device::DeviceKind;
    use pasejo_protocol::encoding::Hash;
    use pasejo_protocol::envelope::Context;
    use pasejo_protocol::log::StoreRole;
    use pasejo_protocol::wrapping::hpke_keypair;

    use super::*;
    use crate::Consequence::{
        self, KeysRetired, KeysWanted, StoreAdminsExpire, StoreWithoutAdmin, TeamAccess,
    };

    const LATER: Option<Millis> = Some(TIME + 60_000);

    fn user(device: &Device) -> Principal {
        Principal::User(Org::user(device))
    }

    fn grant(
        store: Id,
        principal: Principal,
        role: StoreRoleChange,
        expires: Option<Millis>,
    ) -> Operation {
        Operation::GrantStore {
            store,
            principal,
            role,
            expires,
        }
    }

    const fn set_role(user: Id, role: RoleChange) -> Operation {
        Operation::SetRole { user, role }
    }

    fn of(org: &Org, by: &Device, operation: &Operation) -> Vec<Consequence> {
        let draft = try_draft(org, by, operation).unwrap();
        crate::consequences(&org.log, &draft, TIME + 1)
    }

    /// Makes `operation` by `a` part of the log.
    fn make(org: &mut Org, operation: &Operation) {
        org.log = appended(org, &org.a, operation);
    }

    /// Starts the next epoch of `store` for every entitled device.
    fn epoch(org: &mut Org, store: Id) {
        let state = org.log.state();
        let entitled = state.entitled(store, TIME);
        let epoch = state.stores[&store].epochs.len() as u64;
        org.append_by_a(Body::StoreEpoch {
            store,
            epoch,
            names_commit: Hash([1; 32]),
            data_commit: Hash([2; 32]),
            full: entitled.full.into_iter().collect(),
            names_only: entitled.names_only.into_iter().collect(),
        });
    }

    /// The organization of the other tests, its store with keys.
    fn org() -> Org {
        let mut org = Org::new();
        let store = org.store;
        epoch(&mut org, store);
        org
    }

    fn two_admin(org: &mut Org) {
        let settings = Settings {
            two_admin: true,
            ..org.log.state().settings
        };
        let entry = next_entry(&org.log, org.a.id(), TIME, Body::OrgSettings { settings });
        let mut envelope = seal_entry(&entry, &org.a.key).unwrap();
        envelope
            .add_signature(Context::LogEntry, org.b.id(), &org.b.key)
            .unwrap();
        org.log.append(envelope).unwrap();
    }

    #[test]
    fn a_new_reader_wants_keys_and_a_removed_one_retires_them() {
        let mut org = org();
        let store = org.store;
        let reader = grant(store, user(&org.c), StoreRoleChange::Reader, None);
        assert_eq!(of(&org, &org.a, &reader), [KeysWanted { store }]);
        make(&mut org, &reader);
        let removal = grant(store, user(&org.c), StoreRoleChange::None, None);
        assert_eq!(of(&org, &org.a, &removal), [KeysRetired { store }]);
    }

    #[test]
    fn a_store_without_an_epoch_has_no_keys_to_retire() {
        let mut org = Org::new();
        let store = org.store;
        let operation = grant(store, user(&org.c), StoreRoleChange::Reader, None);
        make(&mut org, &operation);
        let removal = grant(store, user(&org.c), StoreRoleChange::None, None);
        assert_eq!(of(&org, &org.a, &removal), []);
    }

    #[test]
    fn writer_to_reader_and_a_second_permanent_admin_bring_about_nothing() {
        let mut org = org();
        let store = org.store;
        let operation = grant(store, user(&org.c), StoreRoleChange::Writer, None);
        make(&mut org, &operation);
        for role in [StoreRoleChange::Reader, StoreRoleChange::Admin] {
            let operation = grant(store, user(&org.c), role, None);
            assert_eq!(of(&org, &org.a, &operation), [], "{role:?}");
        }
    }

    #[test]
    fn the_only_admins_expiry_is_announced() {
        let org = org();
        let store = org.store;
        let operation = grant(store, user(&org.a), StoreRoleChange::Admin, LATER);
        assert_eq!(of(&org, &org.a, &operation), [StoreAdminsExpire { store }]);
    }

    #[test]
    fn expiring_admins_are_announced_only_for_a_change_of_the_stores_grants() {
        let mut org = org();
        let store = org.store;
        let operation = grant(store, user(&org.a), StoreRoleChange::Admin, LATER);
        make(&mut org, &operation);
        let auditor = set_role(Org::user(&org.c), RoleChange::Approver);
        assert_eq!(of(&org, &org.a, &auditor), []);
        let reader = grant(store, user(&org.b), StoreRoleChange::Reader, None);
        assert!(of(&org, &org.a, &reader).contains(&StoreAdminsExpire { store }));
    }

    #[test]
    fn an_admin_grant_to_an_empty_team_leaves_the_store_without_an_admin() {
        let mut org = org();
        let (store, team) = (org.store, org.team);
        make(
            &mut org,
            &grant(store, Principal::Team(team), StoreRoleChange::Admin, None),
        );
        let step_down = grant(store, user(&org.a), StoreRoleChange::None, None);
        assert_eq!(
            of(&org, &org.a, &step_down),
            [StoreWithoutAdmin { store }, KeysRetired { store }]
        );
        make(&mut org, &step_down);
        // Whatever else changes on its grants, the store still has none.
        let reader = grant(store, user(&org.c), StoreRoleChange::Reader, None);
        assert!(of(&org, &org.b, &reader).contains(&StoreWithoutAdmin { store }));
        let rescue = grant(store, user(&org.b), StoreRoleChange::Admin, None);
        assert_eq!(of(&org, &org.b, &rescue), [KeysWanted { store }]);
    }

    #[test]
    fn a_team_keeps_the_access_a_direct_grant_loses() {
        let mut org = org();
        let (store, team, member) = (org.store, org.team, Org::user(&org.c));
        make(
            &mut org,
            &Operation::SetTeamMember {
                team,
                user: member,
                member: true,
            },
        );
        make(
            &mut org,
            &grant(store, Principal::Team(team), StoreRoleChange::Writer, None),
        );
        let operation = grant(store, user(&org.c), StoreRoleChange::Admin, None);
        make(&mut org, &operation);
        let access = TeamAccess {
            store,
            user: member,
            role: StoreRole::Writer,
        };
        for role in [StoreRoleChange::Reader, StoreRoleChange::None] {
            let operation = grant(store, user(&org.c), role, None);
            assert_eq!(of(&org, &org.a, &operation), [access.clone()], "{role:?}");
        }
        let writer = grant(store, user(&org.c), StoreRoleChange::Writer, None);
        assert_eq!(of(&org, &org.a, &writer), []);
    }

    #[test]
    fn removing_a_member_names_every_store_left_without_an_admin() {
        let mut org = org();
        let (first, second) = (org.store, Id::random());
        org.append_by_a(Body::StoreCreate { store: second });
        epoch(&mut org, second);
        let found = of(&org, &org.b, &set_role(Org::user(&org.a), RoleChange::None));
        for store in [first, second] {
            assert!(found.contains(&StoreWithoutAdmin { store }));
            assert!(found.contains(&KeysRetired { store }));
        }
        assert_eq!(found.len(), 4);
    }

    #[test]
    fn a_proposal_is_judged_as_if_another_admin_had_signed_it() {
        let mut org = org();
        let store = org.store;
        two_admin(&mut org);
        let operation = set_role(Org::user(&org.c), RoleChange::Admin);
        let draft = try_draft(&org, &org.a, &operation).unwrap();
        assert_eq!(draft.route, Route::Propose);
        assert_eq!(of(&org, &org.a, &operation), [KeysWanted { store }]);

        let revocation = Operation::RevokeDevice { device: org.b.id() };
        make(&mut org, &revocation);
        assert_eq!(of(&org, &org.a, &operation), [], "nobody could co-sign");
    }

    #[test]
    fn an_auditor_reads_the_names_of_every_store() {
        let mut org = org();
        let store = org.store;
        let auditor = set_role(Org::user(&org.c), RoleChange::Auditor);
        assert_eq!(of(&org, &org.a, &auditor), [KeysWanted { store }]);
        make(&mut org, &auditor);
        let member = set_role(Org::user(&org.c), RoleChange::Member);
        assert_eq!(of(&org, &org.a, &member), [KeysRetired { store }]);
        // Names first, then the data key as well.
        let reader = grant(store, user(&org.c), StoreRoleChange::Reader, None);
        assert_eq!(of(&org, &org.a, &reader), [KeysWanted { store }]);
    }

    #[test]
    fn a_browser_device_wants_names_keys_once() {
        let mut org = org();
        let store = org.store;
        let mut browser = Device::new(Org::user(&org.c));
        browser.record.kind = DeviceKind::Hpke;
        browser.record.recipient = pasejo_protocol::encoding::b64(&hpke_keypair().1);
        let revocation = Operation::RevokeDevice { device: org.c.id() };
        make(&mut org, &revocation);
        make(
            &mut org,
            &Operation::ApproveDevice {
                device: browser.record.clone(),
            },
        );
        let auditor = set_role(Org::user(&org.c), RoleChange::Auditor);
        assert_eq!(of(&org, &org.a, &auditor), [KeysWanted { store }]);
        make(&mut org, &auditor);
        let reader = grant(store, user(&org.c), StoreRoleChange::Reader, None);
        assert_eq!(of(&org, &org.a, &reader), []);
    }

    #[test]
    fn a_deleted_store_has_no_consequences() {
        let org = org();
        let operation = Operation::DeleteStore { store: org.store };
        assert_eq!(of(&org, &org.a, &operation), []);
    }
}

const CI: &str = "spiffe://example.org/ci";

fn bind(user: Id, spiffe_id: Option<&str>, add: &[Hash], remove: &[Hash]) -> Operation {
    Operation::BindWorkload {
        user,
        spiffe_id: spiffe_id.map(str::to_owned),
        add: add.to_vec(),
        remove: remove.to_vec(),
    }
}

fn trust(domain: &str) -> Operation {
    Operation::TrustDomain {
        trust_domain: domain.into(),
    }
}

fn distrust(domain: &str) -> Operation {
    Operation::DistrustDomain {
        trust_domain: domain.into(),
    }
}

/// An organization trusting `example.org`, where `c` is a machine with the
/// ID [`CI`] and its one device listed.
fn with_machine() -> Org {
    let mut org = Org::new();
    org.append_by_a(Body::SpiffeTrust(SpiffeTrust {
        trust_domain: "example.org".parse().unwrap(),
        trusted: true,
    }));
    org.append_by_a(Body::MemberWorkload(MemberWorkload {
        user: Org::user(&org.c),
        spiffe_id: Some(CI.parse().unwrap()),
        devices: vec![org.c.record.digest()],
    }));
    org
}

#[test]
fn domains_are_trusted_and_distrusted_once() {
    let mut org = Org::new();
    let domain = "example.org".parse().unwrap();
    assert_eq!(
        refused(&org, &org.a, &distrust("example.org")),
        Refusal::Unchanged
    );
    org.log = appended(&org, &org.a, &trust(" example.org\n"));
    assert!(org.log.state().trust_domains.contains(&domain));
    assert_eq!(crate::view::trust_domains(org.log.state()), [domain]);
    assert_eq!(
        refused(&org, &org.a, &trust("example.org")),
        Refusal::Unchanged
    );
    org.log = appended(&org, &org.a, &distrust("example.org"));
    assert!(org.log.state().trust_domains.is_empty());
}

#[test]
fn text_that_is_not_canonical_is_refused() {
    let org = Org::new();
    for typed in ["Example.org", "spiffe://example.org", ""] {
        let refusal = Refusal::InvalidTrustDomain(typed.to_owned());
        assert_eq!(refused(&org, &org.a, &trust(typed)), refusal);
        assert_eq!(refused(&org, &org.a, &distrust(typed)), refusal);
    }
    for typed in [
        "example.org/ci",
        "spiffe://example.org",
        "spiffe://Example.org/ci",
    ] {
        assert_eq!(
            refused(
                &org,
                &org.a,
                &bind(Org::user(&org.c), Some(typed), &[], &[])
            ),
            Refusal::InvalidSpiffeId(typed.to_owned())
        );
    }
}

#[test]
fn a_machine_is_recorded_changed_and_unbound() {
    let mut org = Org::new();
    let user = Org::user(&org.c);
    let (first, second) = (org.c.record.digest(), Hash::of(b"second"));
    org.log = appended(&org, &org.a, &trust("example.org"));
    org.log = appended(
        &org,
        &org.a,
        &bind(user, Some(&format!(" {CI} ")), &[first], &[]),
    );
    let bound_seq = Some(org.log.state().next_seq - 1);
    let workload = |org: &Org| {
        crate::view::members(org.log.state())
            .into_iter()
            .find(|member| member.user == user)
            .unwrap()
            .workload
            .unwrap()
    };
    let view = |devices: &[Hash]| {
        let mut devices = devices.to_vec();
        devices.sort_unstable();
        WorkloadView {
            spiffe_id: Some(CI.parse().unwrap()),
            devices,
            bound_seq,
        }
    };
    assert_eq!(workload(&org), view(&[first]));
    org.log = appended(&org, &org.a, &bind(user, None, &[second], &[]));
    assert_eq!(workload(&org), view(&[first, second]), "the ID stays");
    org.log = appended(&org, &org.a, &bind(user, None, &[], &[second]));
    assert_eq!(workload(&org), view(&[first]));
    org.log = appended(&org, &org.a, &Operation::UnbindWorkload { user });
    let unbound = workload(&org);
    assert_eq!((unbound.spiffe_id, unbound.bound_seq), (None, None));
    assert_eq!(unbound.devices, [first]);
}

#[test]
fn a_machine_is_recorded_before_it_has_a_device_or_an_id() {
    let mut org = Org::new();
    let user = Id::random();
    org.append_by_a(Body::MemberRole {
        user,
        role: RoleChange::Member,
    });
    let log = appended(&org, &org.a, &bind(user, None, &[], &[]));
    assert!(log.state().workloads.contains_key(&user));
}

#[test]
fn records_that_change_nothing_or_name_wrong_devices_are_refused() {
    let mut org = with_machine();
    let user = Org::user(&org.c);
    let (listed, other) = (org.c.record.digest(), Hash::of(b"other"));
    for (operation, refusal) in [
        (bind(user, None, &[], &[]), Refusal::Unchanged),
        (bind(user, Some(CI), &[], &[]), Refusal::Unchanged),
        (
            bind(user, None, &[listed], &[]),
            Refusal::ListedDevice(listed),
        ),
        (
            bind(user, None, &[other, other], &[]),
            Refusal::ListedDevice(other),
        ),
        (
            bind(user, None, &[], &[other]),
            Refusal::UnlistedDevice(other),
        ),
        (
            bind(user, None, &[], &[listed]),
            Refusal::Log(Rejection::UnlistedDevice(listed)),
        ),
        (
            bind(user, Some("spiffe://other.org/ci"), &[], &[]),
            Refusal::Log(Rejection::UntrustedDomain("other.org".parse().unwrap())),
        ),
        (
            bind(Org::user(&org.b), None, &[org.b.record.digest()], &[]),
            Refusal::Log(Rejection::WorkloadRole),
        ),
        (
            Operation::UnbindWorkload {
                user: Org::user(&org.b),
            },
            Refusal::NotWorkload(Org::user(&org.b)),
        ),
    ] {
        assert_eq!(refused(&org, &org.a, &operation), refusal, "{operation:?}");
    }
    org.log = appended(&org, &org.a, &Operation::UnbindWorkload { user });
    assert_eq!(
        refused(&org, &org.a, &Operation::UnbindWorkload { user }),
        Refusal::Unchanged
    );
}

#[test]
fn a_redraft_lists_no_device_revoked_in_between() {
    let mut org = with_machine();
    let user = Org::user(&org.c);
    let (first, second) = (org.c.record.digest(), Hash::of(b"second"));
    let operation = bind(user, None, &[second], &[]);
    let stale = try_draft(&org, &org.a, &operation).unwrap();
    org.append_by_a(Body::DeviceRevoke { device: org.c.id() });
    let signature = sign(&stale, &org.a.key).unwrap();
    assert!(finish(&org.log, &stale, signature).is_err());
    org.log = appended(&org, &org.a, &operation);
    let devices = &org.log.state().workloads[&user].devices;
    assert!(devices.contains(&second) && !devices.contains(&first));
    assert_eq!(
        refused(&org, &org.a, &bind(user, None, &[first], &[])),
        Refusal::RevokedDevice(first)
    );
}

#[test]
fn a_device_revoked_while_its_machine_is_first_recorded_is_not_listed() {
    let mut org = Org::new();
    let digest = org.c.record.digest();
    org.append_by_a(Body::DeviceRevoke { device: org.c.id() });
    assert_eq!(
        refused(&org, &org.a, &bind(Org::user(&org.c), None, &[digest], &[])),
        Refusal::RevokedDevice(digest)
    );
}

#[test]
fn a_digest_fingerprint_or_approval_code_names_a_device_of_the_machine() {
    let org = Org::new();
    let user = Org::user(&org.c);
    let waiting = Device::new(user).record;
    let stranger = Device::new(Id::random()).record;
    let enrollments = [&waiting, &stranger].map(|device| Enrollment {
        device: device.clone(),
        fingerprint: device.fingerprint(),
        requested: TIME,
        user_name: String::new(),
        user_email: String::new(),
        user_machine: true,
    });
    let named = |typed: &str| resolve(org.log.state(), &enrollments, user, typed);
    for device in [&org.c.record, &waiting] {
        for typed in [
            pasejo_protocol::device::digest_text(&device.digest()),
            device.fingerprint(),
            device.approval_code().to_lowercase(),
        ] {
            assert_eq!(named(&typed), Ok(device.digest()), "{typed}");
        }
    }
    let unknown = Hash::of(b"a device that has not enrolled");
    assert_eq!(
        named(&pasejo_protocol::device::digest_text(&unknown)),
        Ok(unknown)
    );
    for typed in [stranger.fingerprint(), org.a.record.approval_code()] {
        assert_eq!(named(&typed), Err(Refusal::UnknownFingerprint(typed)));
    }
}

#[test]
fn an_unlisted_device_of_a_machine_is_skipped_and_refused() {
    let mut org = with_machine();
    let device = Device::new(Org::user(&org.c));
    let digest = device.record.digest();
    let approve = Operation::ApproveDevice {
        device: device.record.clone(),
    };
    for approval in [Approval::Manual, Approval::Automatic] {
        org.append_by_a(Body::OrgSettings {
            settings: Settings {
                device_approval: approval,
                ..Settings::default()
            },
        });
        assert_eq!(
            plan(org.log.state(), &enrollment(&device)),
            Plan::Skip(SkipReason::UnlistedDevice { digest })
        );
        assert_eq!(
            refused(&org, &org.a, &approve),
            Refusal::UnlistedDevice(digest)
        );
    }
    org.log = appended(&org, &org.a, &bind(Org::user(&org.c), None, &[digest], &[]));
    assert_eq!(
        plan(org.log.state(), &enrollment(&device)),
        Plan::Changes(vec![approve.clone()])
    );
    org.append_by_a(Body::OrgSettings {
        settings: Settings::default(),
    });
    assert_eq!(
        plan(org.log.state(), &enrollment(&device)),
        Plan::Approve(Box::new(device.record.clone()))
    );
    appended(&org, &org.a, &approve);
}

#[test]
fn machine_changes_warn_about_older_releases_and_missing_second_admins() {
    let mut org = Org::new();
    let user = Org::user(&org.c);
    let policy = Policy::default();
    let operations = [
        trust("example.org"),
        distrust("example.org"),
        bind(user, None, &[org.c.record.digest()], &[]),
        Operation::UnbindWorkload { user },
    ];
    for operation in &operations {
        assert_eq!(
            warnings(&org, &policy, operation),
            [ChangeWarning::OlderReleases]
        );
    }
    let removal = Operation::SetRole {
        user,
        role: RoleChange::None,
    };
    assert!(warnings(&org, &policy, &removal).is_empty());
    org.log = with_machine_in(&org);
    for operation in &operations {
        assert!(warnings(&org, &policy, operation).is_empty());
    }
    assert_eq!(
        warnings(&org, &policy, &removal),
        [ChangeWarning::DropsWorkload]
    );
    let demotion = Operation::SetRole {
        user,
        role: RoleChange::Member,
    };
    assert!(warnings(&org, &policy, &demotion).is_empty());
    require_two_admins(&mut org);
    org.append_by_a(Body::DeviceRevoke { device: org.b.id() });
    for operation in &operations {
        assert_eq!(
            warnings(&org, &policy, operation),
            [ChangeWarning::NoSecondAdmin]
        );
    }
}

#[test]
fn a_co_signer_reads_the_warnings_the_author_read() {
    let policy = Policy::default();
    let removal = |org: &Org| Operation::SetRole {
        user: Org::user(&org.c),
        role: RoleChange::None,
    };
    let agree = |org: &Org, operation: &Operation, expected: &[ChangeWarning]| {
        let entry = try_draft(org, &org.a, operation).unwrap().entry;
        let warned = entry_warnings(org.log.state(), &entry.body);
        assert_eq!(warned, expected, "{operation:?}");
        assert_eq!(warned, warnings(org, &policy, operation), "{operation:?}");
    };
    let org = Org::new();
    let record = bind(Org::user(&org.c), None, &[org.c.record.digest()], &[]);
    agree(&org, &trust("example.org"), &[ChangeWarning::OlderReleases]);
    agree(&org, &record, &[ChangeWarning::OlderReleases]);
    agree(&org, &removal(&org), &[]);
    let org = with_machine();
    let user = Org::user(&org.c);
    for operation in [
        trust("other.org"),
        distrust("example.org"),
        bind(user, None, &[Hash::of(b"second")], &[]),
        Operation::UnbindWorkload { user },
    ] {
        agree(&org, &operation, &[]);
    }
    agree(&org, &removal(&org), &[ChangeWarning::DropsWorkload]);
}

/// The log of `org` after `c` became a recorded machine.
fn with_machine_in(org: &Org) -> OrgLog {
    appended(
        org,
        &org.a,
        &bind(Org::user(&org.c), None, &[org.c.record.digest()], &[]),
    )
}

/// Turns `two_admin` on, signed by both admins.
fn require_two_admins(org: &mut Org) {
    let settings = Settings {
        two_admin: true,
        ..Settings::default()
    };
    let entry = next_entry(&org.log, org.a.id(), TIME, Body::OrgSettings { settings });
    let mut envelope = seal_entry(&entry, &org.a.key).unwrap();
    let cosigned = pasejo_protocol::envelope::sign(
        pasejo_protocol::envelope::Context::LogEntry,
        &envelope.payload.0,
        &org.b.key,
    )
    .unwrap();
    envelope
        .signatures
        .push(pasejo_protocol::envelope::Signature {
            device: org.b.id(),
            signature: pasejo_protocol::encoding::Bytes(cosigned),
        });
    org.log.append(envelope).unwrap();
}

#[test]
fn machine_changes_are_proposed_where_two_admins_are_required() {
    let mut org = with_machine();
    let user = Org::user(&org.c);
    require_two_admins(&mut org);
    for operation in [
        trust("other.org"),
        distrust("example.org"),
        bind(user, None, &[Hash::of(b"second")], &[]),
        Operation::UnbindWorkload { user },
    ] {
        assert_eq!(
            try_draft(&org, &org.a, &operation).unwrap().route,
            Route::Propose
        );
    }
    assert_eq!(
        refused(
            &org,
            &org.a,
            &bind(user, Some("spiffe://other.org/ci"), &[], &[])
        ),
        Refusal::Log(Rejection::UntrustedDomain("other.org".parse().unwrap())),
        "the co-signer never sees an entry the log refuses"
    );
}
