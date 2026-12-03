// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An organization log to test rules against.

use ed25519_dalek::SigningKey;
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::Fixed;
use pasejo_protocol::envelope::Envelope;
use pasejo_protocol::log::{Body, OrgLog, RoleChange, Settings, genesis, next_entry, seal_entry};
use pasejo_protocol::{Id, Millis};
use rand_core::OsRng;

pub const TIME: Millis = 1_800_000_000_000;

/// An organization with its founder's device, which signs every entry.
pub struct Org {
    pub log: OrgLog,
    pub key: SigningKey,
    pub founder: Id,
    pub device: Id,
}

impl Org {
    pub fn new() -> Self {
        let key = SigningKey::generate(&mut OsRng);
        let founder = Id::random();
        let device = Id::random();
        let envelope = genesis(
            Id::random(),
            "Acme",
            record(device, founder, &key),
            Settings::default(),
            TIME,
            &key,
        )
        .unwrap();
        Self {
            log: OrgLog::genesis(envelope).unwrap(),
            key,
            founder,
            device,
        }
    }

    /// Seals the next entry without appending it.
    pub fn seal(&self, body: Body) -> Envelope {
        seal_entry(&next_entry(&self.log, self.device, TIME, body), &self.key).unwrap()
    }

    pub fn append(&mut self, body: Body) -> Envelope {
        let envelope = self.seal(body);
        self.log.append(envelope.clone()).unwrap();
        envelope
    }

    pub fn add_member(&mut self) -> Id {
        let user = Id::random();
        self.append(Body::MemberRole {
            user,
            role: RoleChange::Member,
        });
        user
    }
}

/// A device record of `user` with `key`.
pub fn record(id: Id, user: Id, key: &SigningKey) -> DeviceRecord {
    DeviceRecord {
        ml_dsa_key: None,
        id,
        user,
        kind: DeviceKind::Age,
        recipient: "age1test".into(),
        signing_key: Fixed(key.verifying_key().to_bytes()),
        label: "laptop".into(),
        protection: None,
        attestation: None,
    }
}
