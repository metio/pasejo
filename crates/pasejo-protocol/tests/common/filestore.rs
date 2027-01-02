// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A file store as its honest writers keep it, for the tests of its log and
//! of its index.

#![allow(dead_code)]

use std::cell::RefCell;

use pasejo_protocol::Bytes;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::{Chain, EpochKeys, data_commitment, names_commitment, seal_chain};
use pasejo_protocol::device::{DeviceKind, DeviceRecord};
use pasejo_protocol::encoding::{Hash, Id};
use pasejo_protocol::envelope::{Envelope, Signer as _};
use pasejo_protocol::filestore::index::{Index, judge};
use pasejo_protocol::filestore::sealed::{
    self, Genesis, HeldKeys, LogPin, Opened, Reader, Refusal, open, sealing_epoch,
};
use pasejo_protocol::filestore::verified::Verified;
use pasejo_protocol::filestore::{StoreIds, found};
use pasejo_protocol::log::{
    Body, OrgLog, Principal, RoleChange, StoreRoleChange, next_entry, seal_entry,
};
use pasejo_protocol::store::{IndexEntry, IndexPayload, IndexPlain, seal_index, sign_index};

pub const PQ: &str = "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
pub const CLASSIC: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
pub const TIME: u64 = 1_800_000_000_000;

#[derive(Clone)]
pub struct Dev {
    pub record: DeviceRecord,
    pub key: CompositeKey,
}

impl Dev {
    pub fn new(user: Id) -> Self {
        let key = CompositeKey::generate();
        Self {
            record: DeviceRecord {
                id: Id::random(),
                user,
                kind: DeviceKind::Age,
                recipient: PQ.into(),
                signing_key: key.public_key(),
                label: "device".into(),
                protection: None,
                attestation: None,
            },
            key,
        }
    }

    pub fn id(&self) -> Id {
        self.record.id
    }

    pub fn user(&self) -> Id {
        self.record.user
    }
}

/// An index version and the file that holds it.
#[derive(Clone)]
pub struct Written {
    pub hash: Hash,
    pub payload: IndexPayload,
    pub envelope: Envelope,
    pub file: Vec<u8>,
}

/// The replayed log, the keys of every epoch, the chain links and the
/// sealed files. A clone is a copy that other devices write to apart.
#[derive(Clone)]
pub struct Store {
    pub ids: StoreIds,
    pub log: OrgLog,
    pub keys: Vec<EpochKeys>,
    pub held: Vec<HeldKeys>,
    pub links: Vec<(u64, Chain)>,
    pub files: Vec<Vec<u8>>,
    pub time: u64,
    pub verified: RefCell<Verified>,
}

pub fn settings(store: &Store) -> Body {
    Body::OrgSettings {
        settings: store.log.state().settings,
    }
}

pub fn remove(user: Id) -> Body {
    Body::MemberRole {
        user,
        role: RoleChange::None,
    }
}

pub fn add(device: &Dev) -> Body {
    Body::DeviceAdd {
        device: device.record.clone(),
    }
}

pub fn revoke(device: &Dev) -> Body {
    Body::DeviceRevoke {
        device: device.id(),
    }
}

impl Store {
    pub fn found(founder: &Dev) -> Self {
        let ids = StoreIds {
            org: Id::random(),
            store: Id::random(),
        };
        let founding = found(ids, "Family", founder.record.clone(), TIME, &founder.key).unwrap();
        let log = OrgLog::replay(founding.entries.clone()).unwrap();
        let files = founding
            .entries
            .iter()
            .map(|envelope| sealed::seal(ids, 0, &founding.keys, envelope).unwrap())
            .collect();
        Self {
            ids,
            log,
            held: vec![HeldKeys {
                epoch: 0,
                keys: founding.keys.clone(),
            }],
            keys: vec![founding.keys],
            links: Vec::new(),
            files,
            time: TIME,
            verified: RefCell::default(),
        }
    }

    pub fn envelope(&mut self, author: &Dev, body: Body) -> Envelope {
        self.time += 10;
        let entry = next_entry(&self.log, author.id(), self.time, body);
        seal_entry(&entry, &author.key).unwrap()
    }

    /// Appends a signed entry and seals it under the epoch the rule names.
    pub fn push(&mut self, envelope: Envelope) -> Vec<u8> {
        self.log.append(envelope.clone()).unwrap();
        let epoch = sealing_epoch(self.log.state(), self.ids.store);
        let file = sealed::seal(self.ids, epoch, &self.keys[epoch as usize], &envelope).unwrap();
        self.files.push(file.clone());
        file
    }

    pub fn append(&mut self, author: &Dev, body: Body) -> Vec<u8> {
        let envelope = self.envelope(author, body);
        self.push(envelope)
    }

    /// Seals an envelope the log does not take in, under the current keys.
    pub fn seal(&self, envelope: &Envelope) -> Vec<u8> {
        let epoch = self.keys.len() - 1;
        sealed::seal(self.ids, epoch as u64, &self.keys[epoch], envelope).unwrap()
    }

    /// Rotates to fresh keys entitled as the log says, writing the chain
    /// link before the entry.
    pub fn rotate(&mut self, admin: &Dev) -> Vec<u8> {
        self.rotate_to(admin, EpochKeys::generate())
    }

    pub fn rotate_to(&mut self, admin: &Dev, keys: EpochKeys) -> Vec<u8> {
        let epoch = self.keys.len() as u64;
        let store = self.ids.store;
        self.links.push((
            epoch,
            seal_chain(store, epoch, &keys, &self.keys[epoch as usize - 1]).unwrap(),
        ));
        let entitled = self.log.state().entitled(store, self.time + 10);
        let body = Body::StoreEpoch {
            store,
            epoch,
            names_commit: names_commitment(store, epoch, &keys.names),
            data_commit: data_commitment(store, epoch, keys.data().unwrap()),
            full: entitled.full.into_iter().collect(),
            names_only: entitled.names_only.into_iter().collect(),
        };
        self.held = vec![HeldKeys {
            epoch,
            keys: keys.clone(),
        }];
        self.keys.push(keys);
        self.append(admin, body)
    }

    pub fn grant(&mut self, admin: &Dev, user: Id, role: StoreRoleChange) -> Vec<u8> {
        let store = self.ids.store;
        self.append(
            admin,
            Body::StoreGrant {
                store,
                principal: Principal::User(user),
                role,
                expires: None,
            },
        )
    }

    /// Adds a member with one device and a store grant.
    pub fn member(&mut self, admin: &Dev, role: StoreRoleChange) -> Dev {
        self.person(admin, RoleChange::Member, role)
    }

    pub fn person(&mut self, admin: &Dev, org: RoleChange, role: StoreRoleChange) -> Dev {
        let device = Dev::new(Id::random());
        self.append(
            admin,
            Body::MemberRole {
                user: device.user(),
                role: org,
            },
        );
        self.append(admin, add(&device));
        if role != StoreRoleChange::None {
            self.grant(admin, device.user(), role);
        }
        device
    }

    pub fn reader(&self, device: Id) -> Reader<'_> {
        Reader {
            ids: self.ids,
            device,
            held: &self.held,
            links: &self.links,
            genesis: Genesis::Pinned(self.log.genesis_hash()),
            pin: None,
        }
    }

    pub fn open_as(&self, device: Id) -> Result<Opened, Refusal> {
        self.open_files(device, &self.files)
    }

    pub fn open_files(&self, device: Id, files: &[Vec<u8>]) -> Result<Opened, Refusal> {
        self.open_with(&self.reader(device), files)
    }

    pub fn open_pinned(
        &self,
        device: Id,
        pin: LogPin,
        files: &[Vec<u8>],
    ) -> Result<Opened, Refusal> {
        let mut reader = self.reader(device);
        reader.pin = Some(pin);
        self.open_with(&reader, files)
    }

    pub fn open_with(&self, reader: &Reader<'_>, files: &[Vec<u8>]) -> Result<Opened, Refusal> {
        open(
            reader,
            &mut self.verified.borrow_mut(),
            files.iter().map(Vec::as_slice),
        )
    }

    /// The pin of a device that accepted the log as it is now.
    pub fn pin(&self) -> LogPin {
        LogPin {
            seq: self.log.state().next_seq - 1,
            hash: self.log.head(),
        }
    }

    pub fn payload(&self, parents: &[&Written], plain: &IndexPlain) -> IndexPayload {
        let epoch = self.keys.len() as u64 - 1;
        let mut parents = parents.to_vec();
        parents.sort_by_key(|parent| (std::cmp::Reverse(parent.payload.version), parent.hash));
        let version = parents.first().map_or(0, |parent| parent.payload.version) + 1;
        let mut merges: Vec<Hash> = parents.iter().skip(1).map(|parent| parent.hash).collect();
        merges.sort();
        let names = &self.keys[epoch as usize].names;
        IndexPayload {
            store: self.ids.store,
            version,
            prev: parents.first().map(|parent| parent.hash),
            merges,
            epoch,
            log_head: self.log.head(),
            time: TIME,
            index: Bytes(seal_index(self.ids.store, epoch, version, names, plain).unwrap()),
            lookup_hash: None,
            changed: Vec::new(),
            deleted: Vec::new(),
        }
    }

    /// An index version by `author` at the log head, built on `parents`.
    pub fn write(&self, author: &Dev, parents: &[&Written], plain: &IndexPlain) -> Written {
        sign(author, self.payload(parents, plain))
    }

    /// Opens the log without a pin and judges `versions` against it.
    pub fn judged(&self, versions: &[&Written]) -> Index {
        let device = self.founder();
        let opened = self.open_as(device).unwrap();
        self.judged_by(&opened, versions)
    }

    pub fn judged_by(&self, opened: &Opened, versions: &[&Written]) -> Index {
        judge(
            opened,
            &mut self.verified.borrow_mut(),
            versions.iter().map(|version| version.file.as_slice()),
        )
    }

    /// The founder's first device.
    pub fn founder(&self) -> Id {
        self.log.entries()[0].signers().next().unwrap()
    }
}

pub fn sign(author: &Dev, payload: IndexPayload) -> Written {
    let envelope = sign_index(&payload, author.id(), &author.key).unwrap();
    Written {
        hash: envelope.hash(),
        payload,
        file: serde_json::to_vec(&envelope).unwrap(),
        envelope,
    }
}

pub fn founded() -> (Dev, Store) {
    let founder = Dev::new(Id::random());
    let store = Store::found(&founder);
    (founder, store)
}

pub fn without(files: &[Vec<u8>], dropped: &[&Vec<u8>]) -> Vec<Vec<u8>> {
    files
        .iter()
        .filter(|file| !dropped.contains(file))
        .cloned()
        .collect()
}

/// The files of two copies of a store, each once.
pub fn union(a: &Store, b: &Store) -> Vec<Vec<u8>> {
    let mut files = a.files.clone();
    files.extend(
        b.files
            .iter()
            .filter(|file| !a.files.contains(file))
            .cloned(),
    );
    files
}

/// Every permutation of `items`, by Heap's algorithm.
pub fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    fn heap<T: Clone>(k: usize, items: &mut Vec<T>, out: &mut Vec<Vec<T>>) {
        if k <= 1 {
            out.push(items.clone());
            return;
        }
        for i in 0..k {
            heap(k - 1, items, out);
            let j = if k % 2 == 0 { i } else { 0 };
            items.swap(j, k - 1);
        }
    }
    let mut out = Vec::new();
    heap(items.len(), &mut items.to_vec(), &mut out);
    out
}

/// Thirty fixed shuffles of `items`, by Fisher-Yates over an LCG.
pub fn shuffles<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    (0..30)
        .map(|_| {
            let mut items = items.to_vec();
            for i in (1..items.len()).rev() {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                items.swap(i, (seed >> 33) as usize % (i + 1));
            }
            items
        })
        .collect()
}

/// An index entry told apart by `mark`.
pub fn entry(id: Id, version: u64, mark: u8) -> IndexEntry {
    IndexEntry {
        id,
        version,
        hash: Hash([mark; 32]),
    }
}

/// An index with the secrets `names`.
pub fn plain(secrets: &[(&str, &IndexEntry)]) -> IndexPlain {
    IndexPlain {
        secrets: secrets
            .iter()
            .map(|(name, entry)| ((*name).to_owned(), (*entry).clone()))
            .collect(),
        ..IndexPlain::default()
    }
}
