// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Scenario tests of hybrid signatures in the membership log: hybrid
//! genesis, the switch to hybrid signatures, devices adding their ML-DSA
//! key, the anchor members pin, and index versions after the switch.

#![allow(clippy::unwrap_used)]

use ed25519_dalek::SigningKey;
use pasejo_protocol::crypto::{EpochKeys, data_commitment, names_commitment};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Fixed, Id};
use pasejo_protocol::envelope::{Context, Envelope, HybridKey, Signer};
use pasejo_protocol::hybrid::MlDsaKey;
use pasejo_protocol::log::{
    Body, OrgLog, Principal, Rejection, RoleChange, Settings, StoreRoleChange, genesis, next_entry,
    seal_entry,
};
use pasejo_protocol::store::{IndexPayload, sign_index};
use pasejo_protocol::{Bytes, Error};
use rand_core::OsRng;

const AGE: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

/// A device signing key: Ed25519, plus ML-DSA-65 once the device is hybrid.
struct Key {
    ed25519: SigningKey,
    ml_dsa: Option<MlDsaKey>,
}

impl Signer for Key {
    fn verifying_key(&self) -> [u8; 32] {
        self.ed25519.verifying_key().to_bytes()
    }

    fn sign_message(&self, message: &[u8]) -> Result<[u8; 64], Error> {
        Signer::sign_message(&self.ed25519, message)
    }

    fn ml_dsa_key(&self) -> Option<Vec<u8>> {
        self.ml_dsa.as_ref().map(MlDsaKey::public_key)
    }

    fn sign_ml_dsa(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.ml_dsa
            .as_ref()
            .map(|key| key.sign(message))
            .ok_or_else(|| Error::Signing("classic".into()))
    }
}

struct Dev {
    record: DeviceRecord,
    key: Key,
}

impl Dev {
    fn new(user: Id, hybrid: bool) -> Self {
        let key = Key {
            ed25519: SigningKey::generate(&mut OsRng),
            ml_dsa: hybrid.then(MlDsaKey::generate),
        };
        Self {
            record: DeviceRecord {
                id: Id::random(),
                user,
                kind: DeviceKind::Age,
                recipient: AGE.to_owned(),
                signing_key: Fixed(key.verifying_key()),
                ml_dsa_key: key.ml_dsa_key().map(Bytes),
                label: "device".into(),
                protection: None,
                attestation: None,
            },
            key,
        }
    }

    const fn id(&self) -> Id {
        self.record.id
    }

    /// Takes on a new ML-DSA key, as the device does once its
    /// `device.signing` entry is accepted.
    fn upgrade(&mut self, key: MlDsaKey) {
        self.record.ml_dsa_key = Some(Bytes(key.public_key()));
        self.key.ml_dsa = Some(key);
    }
}

struct Org {
    log: OrgLog,
    time: u64,
}

impl Org {
    fn new(founder: &Dev, settings: Settings) -> Self {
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

    fn envelope(&mut self, author: &Dev, key: &dyn Signer, body: Body) -> Envelope {
        self.time += 10;
        let entry = next_entry(&self.log, author.id(), self.time, body);
        seal_entry(&entry, key).unwrap()
    }

    fn try_append(&mut self, author: &Dev, body: Body) -> Result<(), Rejection> {
        let envelope = self.envelope(author, &author.key, body);
        self.log.append(envelope).map(|_| ())
    }

    fn append(&mut self, author: &Dev, body: Body) {
        self.try_append(author, body).expect("entry accepted");
    }

    fn member(&mut self, admin: &Dev, role: RoleChange, hybrid: bool) -> Dev {
        let device = Dev::new(Id::random(), hybrid);
        self.append(
            admin,
            Body::MemberRole {
                user: device.record.user,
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

    /// Adds `device`'s new ML-DSA key through a `device.signing` entry.
    fn try_upgrade(&mut self, device: &mut Dev) -> Result<(), Rejection> {
        let ml_dsa = MlDsaKey::generate();
        let signer = Key {
            ed25519: device.key.ed25519.clone(),
            ml_dsa: Some(MlDsaKey::from_seed(&ml_dsa.seed())),
        };
        let body = Body::DeviceSigning {
            device: device.id(),
            ml_dsa_key: Bytes(ml_dsa.public_key()),
        };
        let envelope = self.envelope(device, &signer, body);
        self.log.append(envelope)?;
        device.upgrade(ml_dsa);
        Ok(())
    }
}

#[test]
fn a_hybrid_genesis_anchors_the_log_at_its_first_entry() {
    let founder = Dev::new(Id::random(), true);
    let org = Org::new(&founder, Settings::default());
    assert!(org.log.entries()[0].signatures[0].hybrid());
    assert_eq!(org.log.state().hybrid_since, Some(0));
    assert_eq!(org.log.anchor(), Some((0, org.log.genesis_hash())));
    let replayed = OrgLog::replay(org.log.entries().iter().cloned()).unwrap();
    assert_eq!(replayed.anchor(), org.log.anchor());
}

#[test]
fn a_hybrid_genesis_with_the_ml_dsa_half_stripped_is_rejected() {
    let founder = Dev::new(Id::random(), true);
    let mut envelope = genesis(
        Id::random(),
        "Example",
        founder.record.clone(),
        Settings::default(),
        1_000,
        &founder.key,
    )
    .unwrap();
    envelope.signatures[0].ml_dsa = None;
    assert!(matches!(
        OrgLog::genesis(envelope),
        Err(Rejection::BadSignature)
    ));
}

#[test]
fn a_classic_genesis_has_no_anchor() {
    let founder = Dev::new(Id::random(), false);
    let org = Org::new(&founder, Settings::default());
    assert_eq!(org.log.state().hybrid_since, None);
    assert_eq!(org.log.anchor(), None);
}

#[test]
fn a_hybrid_organization_refuses_classic_devices_and_classic_signatures() {
    let founder = Dev::new(Id::random(), true);
    let mut org = Org::new(&founder, Settings::default());
    let member = org.member(&founder, RoleChange::Member, true);
    let classic = Dev::new(member.record.user, false);
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceAdd {
                device: classic.record.clone()
            }
        ),
        Err(Rejection::ClassicSignature)
    );
    let envelope = org.envelope(
        &founder,
        &founder.key.ed25519,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert_eq!(org.log.append(envelope), Err(Rejection::BadSignature));
}

#[test]
fn an_admin_switches_a_classic_organization_to_hybrid_signatures() {
    let mut founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    let mut member = org.member(&founder, RoleChange::Member, false);
    assert_eq!(
        org.try_append(&founder, Body::OrgHybrid {}),
        Err(Rejection::ClassicSignature)
    );
    org.try_upgrade(&mut founder).unwrap();
    assert!(org.log.state().devices[&founder.id()].record.hybrid());
    assert_eq!(
        org.try_append(&member, Body::OrgHybrid {}),
        Err(Rejection::ClassicSignature)
    );
    org.try_upgrade(&mut member).unwrap();
    assert_eq!(
        org.try_append(&member, Body::OrgHybrid {}),
        Err(Rejection::Unauthorized("require hybrid signatures"))
    );
    org.append(&founder, Body::OrgHybrid {});
    let seq = org.log.state().next_seq - 1;
    assert_eq!(org.log.state().hybrid_since, Some(seq));
    assert_eq!(org.log.anchor().map(|(at, _)| at), Some(seq));
    assert_eq!(org.log.anchor().map(|(_, hash)| hash), Some(org.log.head()));
    assert_eq!(
        org.try_append(&founder, Body::OrgHybrid {}),
        Err(Rejection::AlreadyHybrid)
    );
    org.append(
        &member,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let replayed = OrgLog::replay(org.log.entries().iter().cloned()).unwrap();
    assert_eq!(replayed.anchor(), org.log.anchor());
}

#[test]
fn after_the_switch_classic_devices_can_no_longer_sign() {
    let mut founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    let member = org.member(&founder, RoleChange::Member, false);
    org.try_upgrade(&mut founder).unwrap();
    org.append(&founder, Body::OrgHybrid {});
    assert_eq!(
        org.try_append(
            &member,
            Body::StoreCreate {
                store: Id::random()
            }
        ),
        Err(Rejection::ClassicSignature)
    );
    let mut late = member;
    assert_eq!(org.try_upgrade(&mut late), Err(Rejection::InvalidDevice));
    let replacement = Dev::new(late.record.user, true);
    org.append(
        &founder,
        Body::DeviceAdd {
            device: replacement.record.clone(),
        },
    );
    org.append(
        &replacement,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
}

#[test]
fn a_device_adds_only_its_own_ml_dsa_key_and_proves_possession() {
    let founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    let member = org.member(&founder, RoleChange::Member, false);
    let key = MlDsaKey::generate();
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceSigning {
                device: member.id(),
                ml_dsa_key: Bytes(key.public_key()),
            }
        ),
        Err(Rejection::Unauthorized(
            "add the signing key of another device"
        ))
    );
    let wrong = Key {
        ed25519: member.key.ed25519.clone(),
        ml_dsa: Some(MlDsaKey::generate()),
    };
    let envelope = org.envelope(
        &member,
        &wrong,
        Body::DeviceSigning {
            device: member.id(),
            ml_dsa_key: Bytes(key.public_key()),
        },
    );
    assert_eq!(org.log.append(envelope), Err(Rejection::BadSignature));
    let classic = org.envelope(
        &member,
        &member.key,
        Body::DeviceSigning {
            device: member.id(),
            ml_dsa_key: Bytes(key.public_key()),
        },
    );
    assert_eq!(org.log.append(classic), Err(Rejection::BadSignature));
    let short = Key {
        ed25519: member.key.ed25519.clone(),
        ml_dsa: Some(MlDsaKey::from_seed(&key.seed())),
    };
    let envelope = org.envelope(
        &member,
        &short,
        Body::DeviceSigning {
            device: member.id(),
            ml_dsa_key: Bytes(key.public_key()[1..].to_vec()),
        },
    );
    assert_eq!(org.log.append(envelope), Err(Rejection::BadSignature));
}

#[test]
fn a_hybrid_device_cannot_replace_its_ml_dsa_key() {
    let mut founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    org.try_upgrade(&mut founder).unwrap();
    let key = MlDsaKey::generate();
    assert_eq!(
        org.try_append(
            &founder,
            Body::DeviceSigning {
                device: founder.id(),
                ml_dsa_key: Bytes(key.public_key()),
            }
        ),
        Err(Rejection::InvalidDevice)
    );
}

#[test]
fn with_two_admins_required_the_switch_needs_both() {
    let mut founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    let mut second = org.member(&founder, RoleChange::Admin, false);
    let mut settings = org.envelope(
        &founder,
        &founder.key,
        Body::OrgSettings {
            settings: Settings {
                two_admin: true,
                ..Settings::default()
            },
        },
    );
    settings.add_signature(Context::LogEntry, second.id(), &second.key.ed25519);
    org.log.append(settings).unwrap();
    org.try_upgrade(&mut founder).unwrap();
    org.try_upgrade(&mut second).unwrap();
    assert_eq!(
        org.try_append(&founder, Body::OrgHybrid {}),
        Err(Rejection::SecondAdminRequired)
    );
    let mut envelope = org.envelope(&founder, &founder.key, Body::OrgHybrid {});
    envelope
        .try_add_signature(Context::LogEntry, second.id(), &second.key)
        .unwrap();
    org.log.append(envelope).unwrap();
}

fn epoch(org: &Org, store: Id) -> Body {
    let keys = EpochKeys::generate();
    let state = org.log.state();
    let entitled = state.entitled(store, org.time + 10);
    Body::StoreEpoch {
        store,
        epoch: 0,
        names_commit: names_commitment(store, 0, &keys.names),
        data_commit: data_commitment(store, 0, keys.data().unwrap()),
        full: entitled.full.into_iter().collect(),
        names_only: entitled.names_only.into_iter().collect(),
    }
}

fn index(org: &Org, store: Id) -> IndexPayload {
    IndexPayload {
        store,
        version: 1,
        prev: None,
        epoch: 0,
        log_head: org.log.head(),
        time: org.time,
        index: Bytes(vec![1]),
        lookup_hash: None,
        changed: vec![],
        deleted: vec![],
    }
}

#[test]
fn index_versions_written_after_the_switch_need_a_hybrid_author() {
    let mut founder = Dev::new(Id::random(), false);
    let mut org = Org::new(&founder, Settings::default());
    let writer = org.member(&founder, RoleChange::Member, false);
    let store = Id::random();
    org.append(&founder, Body::StoreCreate { store });
    org.append(
        &founder,
        Body::StoreGrant {
            store,
            principal: Principal::User(writer.record.user),
            role: StoreRoleChange::Writer,
            expires: None,
        },
    );
    let body = epoch(&org, store);
    org.append(&founder, body);
    let before = index(&org, store);
    let classic_before = sign_index(&before, writer.id(), &writer.key).unwrap();
    org.log.check_index(&classic_before).unwrap();
    org.try_upgrade(&mut founder).unwrap();
    org.append(&founder, Body::OrgHybrid {});
    org.log.check_index(&classic_before).unwrap();
    let after = index(&org, store);
    let classic_after = sign_index(&after, writer.id(), &writer.key).unwrap();
    assert!(org.log.check_index(&classic_after).is_err());
    let hybrid_after = sign_index(&after, founder.id(), &founder.key).unwrap();
    org.log.check_index(&hybrid_after).unwrap();
    let mut stripped = hybrid_after;
    stripped.signatures[0].ml_dsa = None;
    assert_eq!(org.log.check_index(&stripped), Err(Error::Signature));
}

#[test]
fn a_pin_holds_only_for_the_entry_at_its_position() {
    let founder = Dev::new(Id::random(), true);
    let mut org = Org::new(&founder, Settings::default());
    org.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let (seq, hash) = org.log.anchor().unwrap();
    org.log.check_pin(seq, &hash).unwrap();
    assert!(org.log.check_pin(1, &hash).is_err());
    assert!(org.log.check_pin(9, &hash).is_err());
}

#[test]
fn hybrid_keys_from_the_envelope_module_found_organizations() {
    let key = HybridKey::generate();
    let public = key.public();
    let record = DeviceRecord {
        id: Id::random(),
        user: Id::random(),
        kind: DeviceKind::Age,
        recipient: AGE.to_owned(),
        signing_key: public.ed25519,
        ml_dsa_key: public.ml_dsa,
        label: "laptop".into(),
        protection: None,
        attestation: None,
    };
    let envelope = genesis(Id::random(), "Org", record, Settings::default(), 1, &key).unwrap();
    assert_eq!(
        OrgLog::genesis(envelope).unwrap().state().hybrid_since,
        Some(0)
    );
}
