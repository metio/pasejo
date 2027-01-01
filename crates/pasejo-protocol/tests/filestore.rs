// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The sealed log of file stores: founding, bootstrapping a device from the
//! keys of one epoch, keyholders, and what a repository writer, a former
//! member or a key holder without rights can and cannot make a reader
//! accept.

use std::collections::BTreeMap;

use pasejo_protocol::Bytes;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::{Chain, EpochKeys, data_commitment, names_commitment, seal_chain};
use pasejo_protocol::device::{DeviceKind, DeviceRecord, keyholder_id};
use pasejo_protocol::encoding::{Hash, Id};
use pasejo_protocol::envelope::{Envelope, Signer as _};
use pasejo_protocol::filestore::sealed::{
    self, Genesis, Opened, Reader, Refusal, Skip, open, sealing_epoch,
};
use pasejo_protocol::filestore::{StoreIds, found};
use pasejo_protocol::log::{
    Body, Entry, OrgLog, Principal, Rejection, RoleChange, StoreRoleChange, next_entry, seal_entry,
};
use pasejo_protocol::store::{IndexPayload, Pin, check_chain, sign_index};

const PQ: &str = "age1pq1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
const CLASSIC: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";
const TIME: u64 = 1_800_000_000_000;

#[derive(Clone)]
struct Dev {
    record: DeviceRecord,
    key: CompositeKey,
}

impl Dev {
    fn new(user: Id) -> Self {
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

    fn id(&self) -> Id {
        self.record.id
    }

    fn user(&self) -> Id {
        self.record.user
    }
}

/// A file store as its honest writers keep it: the replayed log, the keys
/// of every epoch, the chain links and the sealed files.
struct Store {
    ids: StoreIds,
    log: OrgLog,
    keys: Vec<EpochKeys>,
    chain: BTreeMap<u64, Chain>,
    files: Vec<Vec<u8>>,
    time: u64,
}

impl Store {
    fn found(founder: &Dev) -> Self {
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
            keys: vec![founding.keys],
            chain: BTreeMap::new(),
            files,
            time: TIME,
        }
    }

    fn envelope(&mut self, author: &Dev, body: Body) -> Envelope {
        self.time += 10;
        let entry = next_entry(&self.log, author.id(), self.time, body);
        seal_entry(&entry, &author.key).unwrap()
    }

    /// Appends a signed entry and seals it under the epoch the rule names.
    fn push(&mut self, envelope: Envelope) -> Vec<u8> {
        self.log.append(envelope.clone()).unwrap();
        let epoch = sealing_epoch(self.log.state(), self.ids.store);
        let file = sealed::seal(self.ids, epoch, &self.keys[epoch as usize], &envelope).unwrap();
        self.files.push(file.clone());
        file
    }

    fn append(&mut self, author: &Dev, body: Body) -> Vec<u8> {
        let envelope = self.envelope(author, body);
        self.push(envelope)
    }

    fn epoch(&self) -> u64 {
        self.keys.len() as u64 - 1
    }

    /// Rotates to fresh keys entitled as the log says, writing the chain
    /// link before the entry.
    fn rotate(&mut self, admin: &Dev) -> Vec<u8> {
        let keys = EpochKeys::generate();
        let epoch = self.keys.len() as u64;
        let store = self.ids.store;
        self.chain.insert(
            epoch,
            seal_chain(store, epoch, &keys, &self.keys[epoch as usize - 1]).unwrap(),
        );
        let entitled = self.log.state().entitled(store, self.time + 10);
        let body = Body::StoreEpoch {
            store,
            epoch,
            names_commit: names_commitment(store, epoch, &keys.names),
            data_commit: data_commitment(store, epoch, keys.data().unwrap()),
            full: entitled.full.into_iter().collect(),
            names_only: entitled.names_only.into_iter().collect(),
        };
        self.keys.push(keys);
        self.append(admin, body)
    }

    /// Adds a member with one device and a store grant.
    fn member(&mut self, admin: &Dev, role: StoreRoleChange) -> Dev {
        let device = Dev::new(Id::random());
        self.append(
            admin,
            Body::MemberRole {
                user: device.user(),
                role: RoleChange::Member,
            },
        );
        self.append(
            admin,
            Body::DeviceAdd {
                device: device.record.clone(),
            },
        );
        self.append(
            admin,
            Body::StoreGrant {
                store: self.ids.store,
                principal: Principal::User(device.user()),
                role,
                expires: None,
            },
        );
        device
    }

    fn reader(&self, device: Id) -> Reader<'_> {
        Reader {
            ids: self.ids,
            device,
            epoch: self.epoch(),
            keys: &self.keys[self.keys.len() - 1],
            chain: &self.chain,
            genesis: Genesis::Pinned(self.log.genesis_hash()),
        }
    }

    fn open_as(&self, device: Id) -> Result<Opened, Refusal> {
        open(&self.reader(device), self.files.iter().map(Vec::as_slice))
    }

    fn open_files(&self, device: Id, files: &[Vec<u8>]) -> Result<Opened, Refusal> {
        open(&self.reader(device), files.iter().map(Vec::as_slice))
    }
}

fn founded() -> (Dev, Store) {
    let founder = Dev::new(Id::random());
    let store = Store::found(&founder);
    (founder, store)
}

fn without(files: &[Vec<u8>], dropped: &[&Vec<u8>]) -> Vec<Vec<u8>> {
    files
        .iter()
        .filter(|file| !dropped.contains(file))
        .cloned()
        .collect()
}

/// Every permutation of `items`, by Heap's algorithm.
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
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

// Founding and bootstrap

#[test]
fn a_founded_store_opens_for_its_founder() {
    let (founder, store) = founded();
    let opened = store.open_as(founder.id()).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.log.state().next_seq, 3);
    assert_eq!(opened.keys, store.keys);
    assert_eq!(opened.genesis, store.log.genesis_hash());
    assert!(opened.skipped.is_empty());
    assert!(opened.log.state().settings.pq_wrappings);
}

#[test]
fn first_contact_returns_the_genesis_to_pin() {
    let (founder, store) = founded();
    let mut reader = store.reader(founder.id());
    reader.genesis = Genesis::FirstUse;
    let opened = open(&reader, store.files.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(opened.genesis, store.log.genesis_hash());
}

#[test]
fn founding_refuses_a_classic_founder() {
    let mut founder = Dev::new(Id::random());
    founder.record.recipient = CLASSIC.into();
    let ids = StoreIds {
        org: Id::random(),
        store: Id::random(),
    };
    let founding = found(ids, "Family", founder.record.clone(), TIME, &founder.key).unwrap();
    assert!(matches!(
        OrgLog::replay(founding.entries),
        Err((0, Rejection::ClassicRecipient))
    ));
}

#[test]
fn a_member_added_later_bootstraps_from_the_current_epoch_through_the_chain() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    store.rotate(&founder);
    store.append(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    store.rotate(&founder);
    let opened = store.open_as(member.id()).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.keys.len(), 3);
    assert_eq!(opened.keys, store.keys);
}

#[test]
fn names_only_keys_open_the_log() {
    let (founder, mut store) = founded();
    store.rotate(&founder);
    let names = store.keys[1].names_only();
    let mut reader = store.reader(founder.id());
    reader.keys = &names;
    let opened = open(&reader, store.files.iter().map(Vec::as_slice)).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert!(opened.keys.iter().all(|keys| keys.data.is_none()));
}

#[test]
fn entries_seal_under_the_epoch_they_leave_current() {
    let (founder, mut store) = founded();
    for file in &store.files {
        assert_eq!(sealed::epoch_of(file).unwrap(), 0);
    }
    let rotation = store.rotate(&founder);
    assert_eq!(sealed::epoch_of(&rotation).unwrap(), 1);
    let after = store.append(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    assert_eq!(sealed::epoch_of(&after).unwrap(), 1);
    // Keys of epoch 0 alone no longer read the rotation entry.
    assert!(sealed::unseal(store.ids, &store.keys[0], &rotation).is_err());
}

#[test]
fn the_verdict_does_not_depend_on_file_order_or_duplicates() {
    let (founder, mut store) = founded();
    store.rotate(&founder);
    let mut files = store.files.clone();
    files.push(files[1].clone());
    files.push(vec![0xff; 40]);
    let expected = store.open_files(founder.id(), &files).unwrap();
    for order in permutations(&files) {
        let opened = store.open_files(founder.id(), &order).unwrap();
        assert_eq!(opened.log.head(), expected.log.head());
        assert_eq!(opened.skipped, expected.skipped);
    }
}

#[test]
fn a_reseal_of_the_same_entry_counts_once() {
    let (founder, mut store) = founded();
    let envelope = store.envelope(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    store.push(envelope.clone());
    let again = sealed::seal(store.ids, 0, &store.keys[0], &envelope).unwrap();
    let mut files = store.files.clone();
    files.push(again);
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.skipped.len(), 1);
    assert_eq!(opened.skipped[0].reason, Skip::Duplicate);
}

// Keyholders

#[test]
fn a_keyholder_opens_the_log_with_its_wrapped_keys() {
    let (founder, mut store) = founded();
    store.append(
        &founder,
        Body::KeyholderAdd {
            store: store.ids.store,
            recipient: PQ.into(),
            label: "safe".into(),
        },
    );
    let keyholder = keyholder_id(store.ids.store, PQ);
    assert!(
        store
            .log
            .state()
            .entitled(store.ids.store, store.time)
            .full
            .contains(&keyholder)
    );
    store.rotate(&founder);
    assert!(
        store
            .log
            .epoch(store.ids.store, 1)
            .unwrap()
            .full
            .contains(&keyholder)
    );
    assert!(store.open_as(keyholder).is_ok());
    store.append(
        &founder,
        Body::KeyholderRemove {
            store: store.ids.store,
            keyholder,
        },
    );
    assert_eq!(store.open_as(keyholder).unwrap_err(), Refusal::NotEntitled);
}

#[test]
fn keyholders_never_sign() {
    let (founder, mut store) = founded();
    store.append(
        &founder,
        Body::KeyholderAdd {
            store: store.ids.store,
            recipient: PQ.into(),
            label: "safe".into(),
        },
    );
    let keyholder = keyholder_id(store.ids.store, PQ);
    let key = CompositeKey::generate();
    let entry = next_entry(
        &store.log,
        keyholder,
        store.time + 10,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    let envelope = seal_entry(&entry, &key).unwrap();
    assert_eq!(
        store.log.clone().append(envelope),
        Err(Rejection::InactiveSigner)
    );
}

#[test]
fn keyholder_rules() {
    let (founder, mut store) = founded();
    let writer = store.member(&founder, StoreRoleChange::Writer);
    let id = store.ids.store;
    let add = |recipient: &str, label: &str| Body::KeyholderAdd {
        store: id,
        recipient: recipient.into(),
        label: label.into(),
    };
    let try_append = |store: &mut Store, author: &Dev, body: Body| {
        let envelope = store.envelope(author, body);
        store.log.clone().append(envelope)
    };
    assert_eq!(
        try_append(&mut store, &writer, add(PQ, "safe")),
        Err(Rejection::Unauthorized("add keyholders to this store"))
    );
    assert_eq!(
        try_append(&mut store, &founder, add(CLASSIC, "safe")),
        Err(Rejection::ClassicRecipient)
    );
    assert_eq!(
        try_append(&mut store, &founder, add("not-a-recipient", "safe")),
        Err(Rejection::InvalidDevice)
    );
    assert_eq!(
        try_append(&mut store, &founder, add(PQ, " ")),
        Err(Rejection::InvalidName)
    );
    let other_store = Body::KeyholderAdd {
        store: Id::random(),
        recipient: PQ.into(),
        label: "safe".into(),
    };
    assert_eq!(
        try_append(&mut store, &founder, other_store),
        Err(Rejection::UnknownStore)
    );
    store.append(&founder, add(PQ, "safe"));
    assert_eq!(
        try_append(&mut store, &founder, add(PQ, "again")),
        Err(Rejection::DuplicateIdentifier)
    );
    let remove = |keyholder| Body::KeyholderRemove {
        store: id,
        keyholder,
    };
    assert_eq!(
        try_append(&mut store, &writer, remove(keyholder_id(id, PQ))),
        Err(Rejection::Unauthorized("remove keyholders of this store"))
    );
    assert_eq!(
        try_append(&mut store, &founder, remove(Id::random())),
        Err(Rejection::UnknownKeyholder)
    );
    store.append(&founder, remove(keyholder_id(id, PQ)));
    assert!(
        store
            .log
            .state()
            .keyholder(id, keyholder_id(id, PQ))
            .is_none()
    );
}

#[test]
fn keyholder_identifiers_depend_on_store_and_recipient() {
    let (a, b) = (Id::random(), Id::random());
    assert_eq!(keyholder_id(a, PQ), keyholder_id(a, PQ));
    assert_ne!(keyholder_id(a, PQ), keyholder_id(b, PQ));
    assert_ne!(keyholder_id(a, PQ), keyholder_id(a, CLASSIC));
    assert_ne!(
        keyholder_id(a, PQ),
        pasejo_protocol::device::recovery_id(PQ)
    );
}

// What forgers can and cannot do

#[test]
fn files_without_the_store_keys_are_unreadable_and_change_nothing() {
    let (founder, store) = founded();
    let other = EpochKeys::generate();
    let envelope = store.log.entries()[1].clone();
    let mut files = store.files.clone();
    files.push(vec![0; 3]);
    files.push(vec![0; 2000]);
    files.push(sealed::seal(store.ids, 0, &other, &envelope).unwrap());
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.skipped.len(), 3);
    assert!(opened.skipped.iter().all(|s| s.reason == Skip::Unreadable));
    assert!(opened.unreadable());
}

#[test]
fn a_forged_entry_by_a_key_holder_without_rights_is_skipped() {
    let (founder, mut store) = founded();
    let reader = store.member(&founder, StoreRoleChange::Reader);
    let head = store.log.head();
    let intruder = Dev::new(reader.user());
    // A reader holds the keys and seals an entry adding a device for
    // another user, which the log refuses.
    let mut stranger = Dev::new(Id::random());
    stranger.record.user = founder.user();
    let forged = store.envelope(
        &reader,
        Body::DeviceAdd {
            device: stranger.record.clone(),
        },
    );
    // An entry claiming the founder as author, signed by another key.
    let entry = next_entry(
        &store.log,
        founder.id(),
        store.time + 10,
        Body::DeviceAdd {
            device: intruder.record.clone(),
        },
    );
    let impostor = seal_entry(&entry, &intruder.key).unwrap();
    // A genuine entry whose payload was changed after signing.
    let genuine = store.envelope(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    let mut tampered = genuine;
    let last = tampered.payload.0.len() - 2;
    tampered.payload.0[last] ^= 1;
    let mut files = store.files.clone();
    for envelope in [&forged, &impostor, &tampered] {
        files.push(sealed::seal(store.ids, 0, &store.keys[0], envelope).unwrap());
    }
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), head);
    let reasons: Vec<&Skip> = opened.skipped.iter().map(|s| &s.reason).collect();
    assert_eq!(reasons.len(), 3, "{reasons:?}");
    assert!(reasons.iter().any(|r| matches!(
        r,
        Skip::Rejected {
            rejection: Rejection::Unauthorized(_),
            ..
        }
    )));
    assert!(reasons.iter().any(|r| matches!(
        r,
        Skip::Rejected {
            rejection: Rejection::BadSignature,
            ..
        }
    )));
    assert!(
        reasons
            .iter()
            .all(|r| matches!(r, Skip::Rejected { .. } | Skip::Malformed))
    );
}

#[test]
fn a_forged_genesis_is_refused_against_the_pin_and_taken_only_on_first_contact() {
    let (founder, store) = founded();
    // A repository writer founds a log of their own under the same
    // identifiers and hands the reader keys to it.
    let attacker = Dev::new(Id::random());
    let fake = found(
        store.ids,
        "Family",
        attacker.record.clone(),
        TIME,
        &attacker.key,
    )
    .unwrap();
    let mut files = store.files.clone();
    for envelope in &fake.entries {
        files.push(sealed::seal(store.ids, 0, &fake.keys, envelope).unwrap());
    }
    let empty = BTreeMap::new();
    let mut reader = Reader {
        ids: store.ids,
        device: attacker.id(),
        epoch: 0,
        keys: &fake.keys,
        chain: &empty,
        genesis: Genesis::Pinned(store.log.genesis_hash()),
    };
    let refused = open(&reader, files.iter().map(Vec::as_slice)).unwrap_err();
    assert_eq!(refused, Refusal::GenesisMismatch);
    reader.genesis = Genesis::FirstUse;
    let taken = open(&reader, files.iter().map(Vec::as_slice)).unwrap();
    assert_ne!(taken.genesis, store.log.genesis_hash());
    // The genuine reader is unaffected by the fake files.
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap().log.head(),
        store.log.head()
    );
}

#[test]
fn keys_that_are_not_the_stores_fail_the_commitment_even_when_they_decrypt() {
    // A former member knows the plaintext entries and re-seals all of them
    // under keys of their own. Signatures and the pinned genesis hold, so
    // the replay succeeds, and the commitment check refuses the keys.
    let (founder, store) = founded();
    let substitute = EpochKeys::generate();
    let files: Vec<Vec<u8>> = store
        .log
        .entries()
        .iter()
        .map(|envelope| sealed::seal(store.ids, 0, &substitute, envelope).unwrap())
        .collect();
    let empty = BTreeMap::new();
    let reader = Reader {
        ids: store.ids,
        device: founder.id(),
        epoch: 0,
        keys: &substitute,
        chain: &empty,
        genesis: Genesis::Pinned(store.log.genesis_hash()),
    };
    assert_eq!(
        open(&reader, files.iter().map(Vec::as_slice)).unwrap_err(),
        Refusal::Commitment { epoch: 0 }
    );
}

#[test]
fn a_device_the_log_does_not_entitle_is_refused() {
    let (_, store) = founded();
    assert_eq!(
        store.open_as(Id::random()).unwrap_err(),
        Refusal::NotEntitled
    );
}

#[test]
fn an_entry_sealed_under_an_older_epoch_does_not_count() {
    let (founder, mut store) = founded();
    store.rotate(&founder);
    let head = store.log.head();
    let envelope = store.envelope(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    let mut files = store.files.clone();
    files.push(sealed::seal(store.ids, 0, &store.keys[0], &envelope).unwrap());
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), head);
    assert_eq!(opened.skipped.len(), 1);
    assert!(matches!(opened.skipped[0].reason, Skip::WrongEpoch { .. }));
}

#[test]
fn a_second_store_in_the_log_is_refused() {
    let (founder, mut store) = founded();
    store.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert_eq!(
        store.open_as(founder.id()).unwrap_err(),
        Refusal::ForeignStore
    );
}

#[test]
fn a_missing_chain_link_or_rotation_refuses() {
    let (founder, mut store) = founded();
    let rotation = store.rotate(&founder);
    let mut broken = store.chain.clone();
    broken.clear();
    let mut reader = store.reader(founder.id());
    reader.chain = &broken;
    assert!(matches!(
        open(&reader, store.files.iter().map(Vec::as_slice)),
        Err(Refusal::Keys(_))
    ));
    let files = without(&store.files, &[&rotation]);
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap_err(),
        Refusal::MissingEpoch { epoch: 1 }
    );
}

// Forks, withheld entries and rollbacks

#[test]
fn two_valid_entries_at_one_position_refuse_in_every_file_order() {
    let (founder, mut store) = founded();
    let second = Dev::new(founder.user());
    let base = store.log.clone();
    let a = store.envelope(
        &founder,
        Body::DeviceAdd {
            device: second.record.clone(),
        },
    );
    let b = store.envelope(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    // Both name the same predecessor; next_entry used the same log.
    assert_eq!(
        a.open::<Entry>().unwrap().seq,
        b.open::<Entry>().unwrap().seq
    );
    assert_eq!(store.log.head(), base.head());
    let mut files = store.files.clone();
    for envelope in [&a, &b] {
        files.push(sealed::seal(store.ids, 0, &store.keys[0], envelope).unwrap());
    }
    let mut heads = vec![a.hash(), b.hash()];
    heads.sort();
    let expected = Refusal::Forked { seq: 3, heads };
    for order in permutations(&files) {
        assert_eq!(
            store.open_files(founder.id(), &order).unwrap_err(),
            expected
        );
    }
}

#[test]
fn a_removed_member_can_still_sign_a_valid_removal_at_the_position_of_their_removal() {
    // The precondition of the removals-first fork rule's weakness: after
    // their removal, a member signs, at the position of the entry that
    // removed them, an entry revoking one of their own devices. The log
    // admits it there, and it carries a removal just like the honest
    // branch. A tie between two branches carrying removals is decided by
    // hash, which the removed member can grind. Opening refuses the fork
    // instead of resolving it.
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    let spare = Dev::new(member.user());
    store.append(
        &member,
        Body::DeviceAdd {
            device: spare.record.clone(),
        },
    );
    let before = store.log.clone();
    let removal = store.append(
        &founder,
        Body::MemberRole {
            user: member.user(),
            role: RoleChange::None,
        },
    );
    store.rotate(&founder);
    store.append(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    let seq = before.state().next_seq;
    let entry = next_entry(
        &before,
        member.id(),
        store.time + 1_000_000,
        Body::DeviceRevoke { device: spare.id() },
    );
    let late = seal_entry(&entry, &member.key).unwrap();
    assert!(before.clone().append(late.clone()).is_ok());
    let removal_hash = store.log.entries()[usize::try_from(seq).unwrap()].hash();
    assert_eq!(Hash::of(&removal), Hash::of(&store.files[seq as usize]));
    let mut files = store.files.clone();
    files.push(sealed::seal(store.ids, 0, &store.keys[0], &late).unwrap());
    let mut heads = vec![removal_hash, late.hash()];
    heads.sort();
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap_err(),
        Refusal::Forked { seq, heads }
    );
}

#[test]
fn a_dropped_removal_with_later_entries_kept_is_detected() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    let revoke = store.append(
        &founder,
        Body::DeviceRevoke {
            device: member.id(),
        },
    );
    let revoke_seq = store.log.state().next_seq - 1;
    store.rotate(&founder);
    let files = without(&store.files, &[&revoke]);
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap_err(),
        Refusal::Withheld {
            seq: revoke_seq + 1,
            signer: founder.id(),
        }
    );
}

#[test]
fn a_rollback_to_an_older_head_fails_the_pin_of_a_device_that_saw_the_newer_one() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    let revoke = store.append(
        &founder,
        Body::DeviceRevoke {
            device: member.id(),
        },
    );
    let later = store.append(
        &founder,
        Body::OrgSettings {
            settings: store.log.state().settings,
        },
    );
    let pinned_seq = store.log.state().next_seq - 1;
    let pinned = store.log.head();
    let files = without(&store.files, &[&revoke, &later]);
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert!(opened.log.check_pin(pinned_seq, &pinned).is_err());
    let complete = store.open_as(founder.id()).unwrap();
    assert!(complete.log.check_pin(pinned_seq, &pinned).is_ok());
}

#[test]
fn a_replayed_old_index_version_fails_the_index_pin() {
    let (founder, store) = founded();
    let payload = |version: u64, prev: Option<Hash>| IndexPayload {
        store: store.ids.store,
        version,
        prev,
        merges: Vec::new(),
        epoch: 0,
        log_head: store.log.head(),
        time: TIME,
        index: Bytes(vec![1; 8]),
        lookup_hash: None,
        changed: Vec::new(),
        deleted: Vec::new(),
    };
    let first = sign_index(&payload(1, None), founder.id(), &founder.key).unwrap();
    let second = sign_index(&payload(2, Some(first.hash())), founder.id(), &founder.key).unwrap();
    let pin = Pin {
        version: 2,
        hash: second.hash(),
    };
    let old = store.log.check_index(&first).unwrap();
    assert!(check_chain(&first, &old, store.ids.store, Some(pin)).is_err());
    let current = store.log.check_index(&second).unwrap();
    assert!(check_chain(&second, &current, store.ids.store, Some(pin)).is_ok());
}
