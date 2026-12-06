// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An organization log to test rules against.

use crate::composite::CompositeKey;
use crate::device::{DeviceKind, DeviceRecord};
use crate::envelope::{Envelope, Signer as _};
use crate::log::{Body, OrgLog, RoleChange, Settings, genesis, next_entry, seal_entry};
use crate::{Id, Millis};

pub const TIME: Millis = 1_800_000_000_000;

/// An organization with its founder's device, which signs every entry.
pub struct Org {
    pub log: OrgLog,
    pub key: CompositeKey,
    pub founder: Id,
    pub device: Id,
}

impl Org {
    pub fn new() -> Self {
        Self::with(Settings::default())
    }

    pub fn with(settings: Settings) -> Self {
        let key = CompositeKey::generate();
        let founder = Id::random();
        let device = Id::random();
        let record = DeviceRecord {
            id: device,
            user: founder,
            kind: DeviceKind::Age,
            recipient: "age1test".into(),
            signing_key: key.public_key(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        };
        let envelope = genesis(Id::random(), "Acme", record, settings, TIME, &key).unwrap();
        Self {
            log: OrgLog::genesis(envelope).unwrap(),
            key,
            founder,
            device,
        }
    }

    /// Appends an entry signed by the founder's device at `time`.
    pub fn append_at(&mut self, time: Millis, body: Body) -> Envelope {
        let entry = next_entry(&self.log, self.device, time, body);
        let envelope = seal_entry(&entry, &self.key).unwrap();
        self.log.append(envelope.clone()).unwrap();
        envelope
    }

    pub fn append(&mut self, body: Body) -> Envelope {
        self.append_at(TIME, body)
    }

    pub fn add_member_at(&mut self, time: Millis) -> Id {
        let user = Id::random();
        self.append_at(
            time,
            Body::MemberRole {
                user,
                role: RoleChange::Member,
            },
        );
        user
    }

    pub fn add_member(&mut self) -> Id {
        self.add_member_at(TIME)
    }
}
