// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The sealed log of file stores: founding, bootstrapping a device from the
//! keys of one epoch, keyholders, and what a repository writer, a former
//! member or a key holder without rights can and cannot make a reader
//! accept.

#[path = "common/filestore.rs"]
mod common;

use common::*;
use pasejo_protocol::Bytes;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::{Chain, EpochKeys, seal_chain};
use pasejo_protocol::device::{keyholder_id, recovery_id};
use pasejo_protocol::encoding::{Hash, Id};
use pasejo_protocol::envelope::{Context, Envelope};
use pasejo_protocol::filestore::entries::{EntryRefusal, check_entry, rotation_due};
use pasejo_protocol::filestore::sealed::{
    self, Genesis, Head, HeldKeys, LogPin, Reader, Refusal, Skip,
};
use pasejo_protocol::filestore::verified::Verified;
use pasejo_protocol::filestore::{StoreIds, found};
use pasejo_protocol::log::{
    Body, Entry, OrgLog, Principal, Rejection, RoleChange, StoreRoleChange, next_entry, seal_entry,
};
use pasejo_protocol::store::{
    IndexEntry, IndexPayload, ObjectPlain, Pin, check_chain, seal_object, sign_index,
};

fn hashes(heads: &[Head]) -> Vec<Hash> {
    let mut hashes: Vec<Hash> = heads.iter().map(|head| head.hash).collect();
    hashes.sort();
    hashes
}

fn sorted(mut hashes: Vec<Hash>) -> Vec<Hash> {
    hashes.sort();
    hashes
}

fn held(epoch: u64, keys: &EpochKeys) -> HeldKeys {
    HeldKeys {
        epoch,
        keys: keys.clone(),
    }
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
    let opened = store.open_with(&reader, &store.files).unwrap();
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
    let names = [held(1, &store.keys[1].names_only())];
    let mut reader = store.reader(founder.id());
    reader.held = &names;
    let opened = store.open_with(&reader, &store.files).unwrap();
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
    let junk = vec![0xff; 40];
    let mut few = store.files.clone();
    few.push(junk.clone());
    store.member(&founder, StoreRoleChange::Writer);
    store.rotate(&founder);
    let refused = store.envelope(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let mut many = store.files.clone();
    many.extend([junk, store.seal(&refused), many[1].clone(), many[4].clone()]);
    for (files, orders) in [(&few, permutations(&few)), (&many, shuffles(&many))] {
        let reader = store.reader(founder.id());
        let only_first = [held(0, &store.keys[0])];
        let reader = Reader {
            held: if files.len() == 4 {
                &only_first
            } else {
                reader.held
            },
            ..reader
        };
        let expected = store.open_with(&reader, files).unwrap();
        for order in orders {
            let opened = store.open_with(&reader, &order).unwrap();
            assert_eq!(opened.log.head(), expected.log.head());
            assert_eq!(opened.skipped, expected.skipped);
        }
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
fn everybody_who_reads_a_store_counts_as_a_reader() {
    let (founder, mut store) = founded();
    let id = store.ids.store;
    let readers = |store: &Store| store.log.state().store_readers(id, store.time);
    assert_eq!(readers(&store), 1);
    store.member(&founder, StoreRoleChange::Reader);
    store.member(&founder, StoreRoleChange::None);
    assert_eq!(readers(&store), 2);
    store.append(
        &founder,
        Body::KeyholderAdd {
            store: id,
            recipient: PQ.into(),
            label: "safe".into(),
        },
    );
    assert_eq!(readers(&store), 3);
    assert_eq!(store.log.state().store_readers(Id::random(), TIME), 0);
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
fn a_keyholder_and_a_device_never_share_an_identifier() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    let id = store.ids.store;
    let keyholder = keyholder_id(id, PQ);
    let hold = || Body::KeyholderAdd {
        store: id,
        recipient: PQ.into(),
        label: "safe".into(),
    };
    let mut twin = Dev::new(member.user());
    twin.record.id = keyholder;
    let refused = |store: &mut Store, author: &Dev, body: Body| {
        let envelope = store.envelope(author, body);
        store.log.clone().append(envelope).unwrap_err()
    };
    let team = || Body::TeamCreate {
        team: keyholder,
        name: "twin".into(),
    };

    // The device first.
    let mut other = store.clone();
    other.append(&member, add(&twin));
    assert_eq!(
        refused(&mut other, &founder, hold()),
        Rejection::DuplicateIdentifier
    );

    // The keyholder first, now and after it was removed.
    store.append(&founder, hold());
    assert_eq!(
        refused(&mut store, &member, add(&twin)),
        Rejection::DuplicateIdentifier
    );
    store.append(
        &founder,
        Body::KeyholderRemove {
            store: id,
            keyholder,
        },
    );
    let second = Body::StoreCreate { store: keyholder };
    for (author, body) in [(&member, add(&twin)), (&founder, team()), (&member, second)] {
        assert_eq!(
            refused(&mut store, author, body),
            Rejection::DuplicateIdentifier
        );
    }
    let due = rotation_due(&store.log, id).unwrap();
    assert!(due.holders.iter().eq([&keyholder]));
    // The same recipient may hold keys again.
    store.append(&founder, hold());
    assert_eq!(rotation_due(&store.log, id), None);
}

#[test]
fn a_device_named_like_the_recovery_recipient_hides_no_rotation() {
    let (founder, mut store) = founded();
    let id = store.ids.store;
    let recover = |recipient: &str| Body::RecoverySet {
        recipient: Some(recipient.into()),
    };
    store.append(&founder, recover(PQ));
    let mut twin = Dev::new(founder.user());
    twin.record.id = recovery_id(PQ);
    store.append(&founder, add(&twin));
    assert_eq!(rotation_due(&store.log, id), None);
    store.append(&founder, recover(&PQ.replace("qqqqqqqq", "pppppppp")));
    let due = rotation_due(&store.log, id).unwrap();
    assert!(due.holders.iter().eq([&twin.id()]));
    store.rotate(&founder);
    assert_eq!(rotation_due(&store.log, id), None);
}

/// A store whose member has one device, named like `PQ` as a recovery
/// recipient, that held keys before `PQ` was set.
fn recovery_set_after_its_twin() -> (Dev, Dev, Store) {
    let (founder, mut store) = founded();
    let mut twin = Dev::new(Id::random());
    twin.record.id = recovery_id(PQ);
    store.append(
        &founder,
        Body::MemberRole {
            user: twin.user(),
            role: RoleChange::Member,
        },
    );
    store.append(&founder, add(&twin));
    store.grant(&founder, twin.user(), StoreRoleChange::Reader);
    store.append(
        &founder,
        Body::RecoverySet {
            recipient: Some(PQ.into()),
        },
    );
    assert_eq!(rotation_due(&store.log, store.ids.store), None);
    (founder, twin, store)
}

#[test]
fn a_revoked_device_named_like_the_recovery_recipient_makes_a_rotation_due() {
    let (founder, twin, mut store) = recovery_set_after_its_twin();
    store.append(&founder, revoke(&twin));
    let due = rotation_due(&store.log, store.ids.store).unwrap();
    assert!(due.holders.iter().eq([&twin.id()]));
    store.rotate(&founder);
    assert_eq!(rotation_due(&store.log, store.ids.store), None);
}

#[test]
fn a_removed_member_whose_device_is_named_like_the_recovery_recipient_makes_a_rotation_due() {
    let (founder, twin, mut store) = recovery_set_after_its_twin();
    store.append(&founder, remove(twin.user()));
    let due = rotation_due(&store.log, store.ids.store).unwrap();
    assert!(due.holders.iter().eq([&twin.id()]));
    store.rotate(&founder);
    assert_eq!(rotation_due(&store.log, store.ids.store), None);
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
    let keys = [held(0, &fake.keys)];
    let mut reader = Reader {
        device: attacker.id(),
        held: &keys,
        ..store.reader(attacker.id())
    };
    let refused = store.open_with(&reader, &files).unwrap_err();
    assert_eq!(refused, Refusal::GenesisMismatch);
    reader.genesis = Genesis::FirstUse;
    let taken = store.open_with(&reader, &files).unwrap();
    assert_ne!(taken.genesis, store.log.genesis_hash());
    // The genuine reader is unaffected by the fake files.
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap().log.head(),
        store.log.head()
    );
}

#[test]
fn first_contact_refuses_two_genesis_entries_and_one_of_another_store() {
    let (founder, mut store) = founded();
    let genesis = |ids: StoreIds| {
        let other = Dev::new(Id::random());
        let fake = found(ids, "Family", other.record.clone(), TIME, &other.key).unwrap();
        store.seal(&fake.entries[0])
    };
    let twin = genesis(store.ids);
    let foreign = genesis(StoreIds {
        org: Id::random(),
        ..store.ids
    });
    let open = |files: &[Vec<u8>]| {
        let mut reader = store.reader(founder.id());
        reader.genesis = Genesis::FirstUse;
        store.open_with(&reader, files).unwrap_err()
    };
    assert_eq!(
        open(&[store.files.as_slice(), &[twin]].concat()),
        Refusal::AmbiguousGenesis
    );
    assert_eq!(open(&[foreign]), Refusal::NoGenesis);
    // The genesis belongs under epoch 0, whoever seals it again.
    store.rotate(&founder);
    let mut files = store.files.clone();
    files[0] = store.seal(&store.log.entries()[0]);
    assert_eq!(
        store.open_files(founder.id(), &files).unwrap_err(),
        Refusal::NoGenesis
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
    let keys = [held(0, &substitute)];
    let mut reader = store.reader(founder.id());
    reader.held = &keys;
    assert_eq!(
        store.open_with(&reader, &files).unwrap_err(),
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
fn a_second_store_is_skipped_and_the_log_goes_on() {
    let (founder, mut store) = founded();
    let reader = store.member(&founder, StoreRoleChange::Reader);
    // Any member may create stores as far as the log is concerned.
    let second = store.envelope(
        &reader,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    assert!(store.log.clone().append(second.clone()).is_ok());
    let junk = store.seal(&second);
    store.append(&founder, settings(&store.clone()));
    let mut files = store.files.clone();
    files.push(junk.clone());
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.skipped.len(), 1);
    assert_eq!(opened.skipped[0].file, Hash::of(&junk));
    assert!(matches!(
        opened.skipped[0].reason,
        Skip::Refused {
            refusal: EntryRefusal::SecondStore,
            ..
        }
    ));
}

#[test]
fn a_missing_chain_link_refuses_and_a_missing_rotation_is_reported() {
    let (founder, mut store) = founded();
    let before = store.log.head();
    let rotation = store.rotate(&founder);
    let mut reader = store.reader(founder.id());
    reader.links = &[];
    assert_eq!(
        store.open_with(&reader, &store.files).unwrap_err(),
        Refusal::MissingKeys { epoch: 0 }
    );
    let opened = store.open_as(founder.id()).unwrap();
    assert!(opened.ahead.is_empty());
    let files = without(&store.files, &[&rotation]);
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), before);
    assert_eq!(opened.ahead, [1]);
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
    let expected = store.open_files(founder.id(), &files).unwrap_err();
    let Refusal::Forked { heads } = &expected else {
        panic!("{expected:?}");
    };
    assert_eq!(hashes(heads), sorted(vec![a.hash(), b.hash()]));
    assert!(
        heads
            .iter()
            .all(|head| head.seq == 3 && head.author == founder.id())
    );
    assert!(heads.iter().any(|head| head.file == Hash::of(&files[3])));
    for order in shuffles(&files) {
        assert_eq!(
            store.open_files(founder.id(), &order).unwrap_err(),
            expected
        );
    }
}

/// A store whose log went on after some position, and an entry somebody
/// signed at that position.
struct Fork {
    founder: Dev,
    /// The branch of the honest writers.
    honest: Store,
    late: Vec<u8>,
    late_hash: Hash,
    /// The position both branches part at.
    seq: u64,
}

impl Fork {
    /// Signs `body` as `author` after `before`, a copy of the store from
    /// when the log ended there.
    fn new(founder: &Dev, honest: Store, mut before: Store, author: &Dev, body: Body) -> Self {
        let seq = before.log.state().next_seq;
        before.time = honest.time + 1_000_000;
        let late = before.append(author, body);
        Self {
            founder: founder.clone(),
            honest,
            late,
            late_hash: before.log.head(),
            seq,
        }
    }

    /// The fork refuses a device without a pin beyond it, and a device that
    /// pinned the honest branch stays there and names the foreign entry.
    fn check(&self) {
        let (founder, honest) = (self.founder.id(), &self.honest);
        let mut files = honest.files.clone();
        files.push(self.late.clone());
        let expected = sorted(vec![honest.log.head(), self.late_hash]);
        let before = LogPin {
            seq: self.seq - 1,
            hash: honest.log.entries()[self.seq as usize - 1].hash(),
        };
        for refused in [
            honest.open_files(founder, &files).unwrap_err(),
            honest.open_pinned(founder, before, &files).unwrap_err(),
        ] {
            let Refusal::Forked { heads } = refused else {
                panic!("{refused:?}");
            };
            assert_eq!(hashes(&heads), expected);
        }
        for seq in [self.seq, honest.pin().seq] {
            let pin = LogPin {
                seq,
                hash: honest.log.entries()[seq as usize].hash(),
            };
            let opened = honest.open_pinned(founder, pin, &files).unwrap();
            assert_eq!(opened.log.head(), honest.log.head());
            assert_eq!(opened.foreign.len(), 1);
            assert_eq!(opened.foreign[0].hash, self.late_hash);
            assert_eq!(opened.foreign[0].seq, self.seq);
            assert_eq!(opened.foreign[0].files, [Hash::of(&self.late)]);
        }
        // The fork ends with the file.
        assert!(honest.open_as(founder).unwrap().foreign.is_empty());
    }
}

#[test]
fn a_removed_member_gains_nothing_by_signing_at_the_position_of_their_removal() {
    // A member may revoke a device of their own, so after their removal
    // they can still sign a valid removal at its position. A rule that put
    // removals first and broke ties by hash would let them win.
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    let spare = Dev::new(member.user());
    store.append(&member, add(&spare));
    let before = store.clone();
    store.append(&founder, remove(member.user()));
    store.rotate(&founder);
    store.append(&founder, settings(&store.clone()));
    Fork::new(&founder, store, before, &member, revoke(&spare)).check();
}

#[test]
fn a_removed_admin_gains_nothing_by_an_addition_at_the_position_of_their_removal() {
    let (founder, mut store) = founded();
    let admin = store.person(&founder, RoleChange::Admin, StoreRoleChange::Admin);
    let before = store.clone();
    store.append(&founder, remove(admin.user()));
    store.rotate(&founder);
    let accomplice = Body::MemberRole {
        user: Id::random(),
        role: RoleChange::Member,
    };
    Fork::new(&founder, store, before, &admin, accomplice).check();
}

#[test]
fn a_member_without_admin_rights_cannot_undo_a_later_removal() {
    // Under a rule that prefers the branch removing the other one's author,
    // Carol's second device would win by revoking her first one, which
    // signed the genuine entry.
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.member(&founder, StoreRoleChange::Writer);
    let second = Dev::new(first.user());
    store.append(&first, add(&second));
    let before = store.clone();
    store.append(&first, add(&Dev::new(first.user())));
    store.append(&founder, remove(bob.user()));
    Fork::new(&founder, store, before, &second, revoke(&first)).check();
}

#[test]
fn one_admin_cannot_undo_two_admin() {
    let (founder, mut store) = founded();
    let other = store.person(&founder, RoleChange::Admin, StoreRoleChange::Admin);
    let before = store.clone();
    store.append(&founder, settings(&store.clone()));
    let mut two = store.log.state().settings;
    two.two_admin = true;
    let mut envelope = store.envelope(&founder, Body::OrgSettings { settings: two });
    envelope
        .add_signature(
            pasejo_protocol::envelope::Context::LogEntry,
            other.id(),
            &other.key,
        )
        .unwrap();
    store.push(envelope);
    Fork::new(&founder, store, before, &other, revoke(&founder)).check();
}

#[test]
fn two_rotations_at_one_position_are_a_fork_for_a_device_that_holds_both_keys() {
    let (founder, mut store) = founded();
    let other = store.member(&founder, StoreRoleChange::Admin);
    let (mut a, mut b) = (store.clone(), store);
    a.rotate(&founder);
    b.rotate(&other);
    let files = union(&a, &b);
    let both = [held(1, &a.keys[1]), held(1, &b.keys[1])];
    let links: Vec<(u64, Chain)> = a.links.iter().chain(&b.links).cloned().collect();
    let mut reader = a.reader(founder.id());
    reader.held = &both;
    reader.links = &links;
    let refused = a.open_with(&reader, &files).unwrap_err();
    let Refusal::Forked { heads } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(hashes(&heads), sorted(vec![a.log.head(), b.log.head()]));
    for store in [&a, &b] {
        reader.pin = Some(store.pin());
        let opened = store.open_with(&reader, &files).unwrap();
        assert_eq!(opened.log.head(), store.log.head());
        assert_eq!(opened.keys, store.keys);
        assert_eq!(opened.foreign.len(), 1);
    }
    // Without the wrapping of the other rotation, its entry stays closed.
    let opened = a.open_files(founder.id(), &files).unwrap();
    assert!(opened.unreadable());
    assert_eq!(opened.log.head(), a.log.head());
}

#[test]
fn a_device_that_pinned_a_withdrawn_entry_moves_only_by_naming_the_new_head() {
    let (founder, mut store) = founded();
    let before = store.clone();
    let withdrawn = store.append(&founder, add(&Dev::new(founder.user())));
    let pin = store.pin();
    let mut settled = before;
    settled.append(&founder, settings(&settled.clone()));
    assert!(!settled.files.contains(&withdrawn));
    let refused = settled
        .open_pinned(founder.id(), pin, &settled.files)
        .unwrap_err();
    let Refusal::PinGone { heads, .. } = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(hashes(&heads), [settled.log.head()]);
    let moved = pasejo_protocol::filestore::index::Pins::moved_to(heads[0].pin());
    let opened = settled
        .open_pinned(founder.id(), moved.log, &settled.files)
        .unwrap();
    assert_eq!(opened.pin(), settled.pin());
}

#[test]
fn what_follows_a_foreign_entry_is_foreign_and_not_withheld() {
    let (founder, mut store) = founded();
    let mut other = store.clone();
    store.append(&founder, settings(&store.clone()));
    let first = other.append(&founder, add(&Dev::new(founder.user())));
    let second = other.append(&founder, settings(&other.clone()));
    // An entry the foreign branch itself refuses, and one built on that.
    let mut beyond = other.clone();
    let refused = beyond.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    let after = beyond.append(&founder, settings(&beyond.clone()));
    let mut files = union(&store, &beyond);
    let opened = store
        .open_pinned(founder.id(), store.pin(), &files)
        .unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.foreign.len(), 4);
    let root = opened.foreign[0].hash;
    let mut named: Vec<Hash> = opened
        .branch(root)
        .iter()
        .flat_map(|entry| entry.files.clone())
        .collect();
    named.sort();
    assert_eq!(
        named,
        sorted(
            [&first, &second, &refused, &after]
                .map(|file| Hash::of(file))
                .to_vec()
        )
    );
    // Taking away what the report names ends the fork.
    files.retain(|file| !named.contains(&Hash::of(file)));
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert!(opened.foreign.is_empty());
    assert!(opened.branch(root).is_empty());
}

#[test]
fn an_entry_built_on_a_refused_one_counts_as_withheld() {
    let (founder, mut store) = founded();
    let mut wrong = store.clone();
    wrong.append(
        &founder,
        Body::StoreCreate {
            store: Id::random(),
        },
    );
    wrong.append(&founder, settings(&wrong.clone()));
    store.append(&founder, settings(&store.clone()));
    let refused = store
        .open_files(founder.id(), &union(&store, &wrong))
        .unwrap_err();
    assert!(
        matches!(refused, Refusal::Withheld { seq: 4, .. }),
        "{refused:?}"
    );
}

/// The next entry of `store` with a `value` at the JSON pointer `field`
/// that no release knows.
fn newer(store: &Store, author: &Dev, body: Body, field: &str, value: &str) -> Envelope {
    let time = store.log.state().last_time + 1;
    let entry = next_entry(&store.log, author.id(), time, body);
    let mut json = serde_json::to_value(&entry).unwrap();
    *json.pointer_mut(field).unwrap() = value.into();
    Envelope::seal(Context::LogEntry, &json, author.id(), &author.key).unwrap()
}

/// An entry by `author` after `prev`, which the log of `store` lacks.
fn after(store: &Store, author: &Dev, prev: &Envelope, ahead: u64) -> Envelope {
    let time = store.log.state().last_time + 1 + ahead;
    let mut entry = next_entry(&store.log, author.id(), time, settings(store));
    entry.prev = Some(prev.hash());
    entry.seq += ahead;
    seal_entry(&entry, &author.key).unwrap()
}

#[test]
fn an_entry_of_a_newer_release_and_what_follows_it_are_told_from_junk() {
    let (founder, store) = founded();
    let role = Body::MemberRole {
        user: Id::random(),
        role: RoleChange::Member,
    };
    let guest = Dev::new(Id::random());
    for (body, field, value) in [
        (settings(&store), "/kind", "org.future"),
        (role, "/body/role", "viewer"),
    ] {
        let first = newer(&store, &founder, body, field, value);
        let second = after(&store, &guest, &first, 1);
        let third = after(&store, &guest, &second, 2);
        let seq = store.log.state().next_seq;
        let mut unsigned = first.clone();
        unsigned.signatures.clear();
        let mut elsewhere: serde_json::Value = first.open().unwrap();
        elsewhere["org"] = serde_json::to_value(Id::random()).unwrap();
        let elsewhere =
            Envelope::seal(Context::LogEntry, &elsewhere, founder.id(), &founder.key).unwrap();
        let expected = [
            (&first, Skip::Newer),
            (&second, Skip::AfterNewer { seq: seq + 1 }),
            (&third, Skip::AfterNewer { seq: seq + 2 }),
            (&unsigned, Skip::Malformed),
            (&elsewhere, Skip::Malformed),
        ]
        .map(|(envelope, skip)| (store.seal(envelope), skip));
        let mut files = store.files.clone();
        files.extend(expected.iter().map(|(file, _)| file.clone()));
        let opened = store.open_files(founder.id(), &files).unwrap();
        assert!(opened.newer() && !opened.unreadable());
        let sifted = sealed::sift(
            &store.reader(founder.id()),
            &mut Verified::default(),
            files.iter().map(Vec::as_slice),
        );
        for skipped in [&opened.skipped, &sifted] {
            assert_eq!(skipped.len(), expected.len());
            for (file, skip) in &expected {
                let found = skipped.iter().find(|one| one.file == Hash::of(file));
                assert_eq!(&found.unwrap().reason, skip);
            }
        }

        // A follower of a device the log knows, and a pin on either entry,
        // as after going back to an older release.
        let known = after(&store, &founder, &second, 2);
        let mut with_known = files.clone();
        with_known.push(store.seal(&known));
        assert_eq!(
            store.open_files(founder.id(), &with_known).unwrap_err(),
            Refusal::NewerRelease { seq: seq + 2 }
        );
        for (seq, pinned) in [(seq, &first), (seq + 1, &second)] {
            let pin = LogPin {
                seq,
                hash: pinned.hash(),
            };
            let refused = store.open_pinned(founder.id(), pin, &files).unwrap_err();
            assert_eq!(refused, Refusal::NewerRelease { seq });
        }
    }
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
            file: Hash::of(&files[revoke_seq as usize]),
        }
    );
}

#[test]
fn a_dangling_entry_nobody_signed_refuses_nothing() {
    // A reader names the founder's device as the author and signs with a key
    // of their own.
    let (founder, store) = founded();
    let mut ahead = store.clone();
    ahead.append(&founder, settings(&store));
    let entry = next_entry(&ahead.log, founder.id(), ahead.time, settings(&store));
    let forged = seal_entry(&entry, &CompositeKey::generate()).unwrap();
    let mut files = store.files.clone();
    files.push(store.seal(&forged));
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
    assert_eq!(opened.skipped.len(), 1);
    assert_eq!(opened.skipped[0].reason, Skip::Unchained { seq: entry.seq });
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
    let pin = store.pin();
    let files = without(&store.files, &[&revoke, &later]);
    assert!(store.open_files(founder.id(), &files).is_ok());
    let refused = store.open_pinned(founder.id(), pin, &files).unwrap_err();
    assert!(
        matches!(&refused, Refusal::PinGone { pin: gone, heads } if *gone == pin && heads.len() == 1),
        "{refused:?}"
    );
    assert!(store.open_pinned(founder.id(), pin, &store.files).is_ok());
    // With the pinned entry there and the one before it gone, the log has a
    // hole rather than another end.
    let hole = without(&store.files, &[&revoke]);
    assert!(matches!(
        store.open_pinned(founder.id(), pin, &hole).unwrap_err(),
        Refusal::Withheld { .. }
    ));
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

// Keys

/// Junk wrappings and links for every epoch up to one past the log's.
fn junk(store: &Store) -> (Vec<HeldKeys>, Vec<(u64, Chain)>) {
    let mut keys = Vec::new();
    let mut links = Vec::new();
    for epoch in 0..=store.keys.len() as u64 {
        for _ in 0..2 {
            keys.push(held(epoch, &EpochKeys::generate()));
        }
        if let Some(genuine) = store.keys.get(epoch as usize) {
            // The store's names key next to a data key that is not.
            keys.push(held(
                epoch,
                &EpochKeys {
                    names: genuine.names.clone(),
                    data: EpochKeys::generate().data,
                },
            ));
            // A link only a holder of the keys can make, to other keys.
            if epoch > 0 {
                let other = EpochKeys::generate();
                let link = seal_chain(store.ids.store, epoch, genuine, &other).unwrap();
                links.push((epoch, link));
            }
        }
        let (from, to) = (EpochKeys::generate(), EpochKeys::generate());
        links.push((
            epoch.max(1),
            seal_chain(store.ids.store, epoch.max(1), &from, &to).unwrap(),
        ));
    }
    (keys, links)
}

#[test]
fn junk_wrappings_and_links_change_no_verdict() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    store.rotate(&founder);
    store.append(&founder, revoke(&member));
    store.rotate(&founder);
    let clean = store.open_as(founder.id()).unwrap();
    let (mut keys, mut links) = junk(&store);
    for genuine_first in [true, false] {
        if genuine_first {
            keys.extend(store.held.clone());
            links.extend(store.links.clone());
        } else {
            keys.rotate_right(1);
            links.rotate_right(2);
        }
        let mut reader = store.reader(founder.id());
        reader.held = &keys;
        reader.links = &links;
        let opened = store.open_with(&reader, &store.files).unwrap();
        assert_eq!(opened.log.head(), clean.log.head());
        assert_eq!(opened.keys, store.keys);
        assert_eq!(opened.skipped, clean.skipped);
        assert_eq!(opened.ahead, [3]);
    }
}

#[test]
fn a_false_data_key_alone_is_refused() {
    let (founder, store) = founded();
    let keys = [held(
        0,
        &EpochKeys {
            names: store.keys[0].names.clone(),
            data: EpochKeys::generate().data,
        },
    )];
    let mut reader = store.reader(founder.id());
    reader.held = &keys;
    assert_eq!(
        store.open_with(&reader, &store.files).unwrap_err(),
        Refusal::Commitment { epoch: 0 }
    );
}

#[test]
fn a_log_without_an_epoch_is_refused() {
    let (founder, store) = founded();
    assert_eq!(
        store
            .open_files(founder.id(), &store.files[..2])
            .unwrap_err(),
        Refusal::NoEpoch
    );
}

#[test]
fn full_keys_win_over_names_only_ones() {
    let (founder, store) = founded();
    let keys = [
        held(0, &store.keys[0].names_only()),
        held(0, &store.keys[0]),
        held(0, &store.keys[0].names_only()),
    ];
    let mut reader = store.reader(founder.id());
    reader.held = &keys;
    let opened = store.open_with(&reader, &store.files).unwrap();
    assert_eq!(opened.keys, store.keys);
}

#[test]
fn an_entry_sealed_under_junk_keys_counts_nowhere() {
    let (founder, mut store) = founded();
    let head = store.log.head();
    let other = EpochKeys::generate();
    let next = store.envelope(&founder, settings(&store.clone()));
    let mut beyond = store.clone();
    beyond.push(next.clone());
    let after = beyond.envelope(&founder, settings(&beyond.clone()));
    let mut files = store.files.clone();
    for envelope in [&next, &after] {
        files.push(sealed::seal(store.ids, 0, &other, envelope).unwrap());
    }
    let keys = [held(0, &other), held(0, &store.keys[0])];
    let mut reader = store.reader(founder.id());
    for (held, unreadable) in [(&keys[..], false), (&keys[1..], true)] {
        reader.held = held;
        let opened = store.open_with(&reader, &files).unwrap();
        assert_eq!(opened.log.head(), head);
        assert_eq!(opened.skipped.len(), 2);
        assert_eq!(opened.unreadable(), unreadable);
    }
}

#[test]
fn founding_entries_are_sealed_under_the_keys_the_first_epoch_commits_to() {
    // The entries before epoch 0 are judged once it says which keys they
    // had to be sealed under.
    let (founder, store) = founded();
    let other = EpochKeys::generate();
    let keys = [held(0, &other), held(0, &store.keys[0])];
    let mut reader = store.reader(founder.id());
    reader.held = &keys;
    let mut files = store.files.clone();
    files[1] = sealed::seal(store.ids, 0, &other, &store.log.entries()[1]).unwrap();
    assert_eq!(
        store.open_with(&reader, &files).unwrap_err(),
        Refusal::Commitment { epoch: 0 }
    );
    // A genuine copy next to it is enough.
    files.push(store.files[1].clone());
    let opened = store.open_with(&reader, &files).unwrap();
    assert_eq!(opened.log.head(), store.log.head());
}

#[test]
fn objects_open_under_the_epoch_they_were_sealed_in() {
    let (founder, mut store) = founded();
    let id = Id::random();
    let object = ObjectPlain::Secret {
        secret: "hunter2".into(),
    };
    let data = store.keys[0].data().unwrap().clone();
    let bytes = seal_object(store.ids.store, 0, id, 3, &data, &object).unwrap();
    store.rotate(&founder);
    let opened = store.open_as(founder.id()).unwrap();
    let entry = IndexEntry {
        id,
        version: 3,
        hash: Hash::of(&bytes),
    };
    assert_eq!(opened.open_object(&entry, &bytes).unwrap(), object);
    let other = seal_object(store.ids.store, 0, id, 3, &data, &object).unwrap();
    assert!(opened.open_object(&entry, &other).is_err());
    let moved = IndexEntry {
        version: 4,
        ..entry
    };
    assert!(opened.open_object(&moved, &bytes).is_err());
}

// Clocks

#[test]
fn a_grant_with_an_end_date_is_skipped_and_refused_before_signing() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Reader);
    let head = store.log.head();
    let body = Body::StoreGrant {
        store: store.ids.store,
        principal: Principal::User(member.user()),
        role: StoreRoleChange::Writer,
        expires: Some(TIME + 1_000_000),
    };
    let entry = next_entry(&store.log, founder.id(), TIME + 1000, body);
    assert_eq!(check_entry(store.ids, &entry), Err(EntryRefusal::Expiry));
    let envelope = seal_entry(&entry, &founder.key).unwrap();
    assert!(store.log.clone().append(envelope.clone()).is_ok());
    let mut files = store.files.clone();
    files.push(store.seal(&envelope));
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), head);
    assert!(matches!(
        opened.skipped[0].reason,
        Skip::Refused {
            refusal: EntryRefusal::Expiry,
            ..
        }
    ));
}

#[test]
fn a_backdated_entry_after_an_admin_right_ended_gains_nothing() {
    // Temporary access ends by an entry, so no time an author writes brings
    // it back: on top of the removal the author has no right, and before it
    // the entry forks the log.
    let (founder, mut store) = founded();
    let admin = store.member(&founder, StoreRoleChange::Admin);
    let before = store.clone();
    store.grant(&founder, admin.user(), StoreRoleChange::None);
    let head = store.log.head();
    let back = Body::StoreGrant {
        store: store.ids.store,
        principal: Principal::User(admin.user()),
        role: StoreRoleChange::Admin,
        expires: None,
    };
    let mut entry = next_entry(&store.log, admin.id(), 0, back.clone());
    entry.time = store.log.state().last_time;
    let mut files = store.files.clone();
    files.push(store.seal(&seal_entry(&entry, &admin.key).unwrap()));
    let opened = store.open_files(founder.id(), &files).unwrap();
    assert_eq!(opened.log.head(), head);
    Fork::new(&founder, store, before, &admin, back).check();
}

#[test]
fn an_entry_dated_far_ahead_does_not_lock_out_the_next_writer() {
    let (founder, mut store) = founded();
    store.time = u64::MAX - 10;
    store.append(&founder, settings(&store.clone()));
    store.time = TIME;
    store.append(&founder, settings(&store.clone()));
    let opened = store.open_as(founder.id()).unwrap();
    assert_eq!(opened.log.state().next_seq, 5);
}

// Rotations that are due

#[test]
fn a_removal_makes_a_rotation_due_until_it_is_made() {
    let (founder, mut store) = founded();
    let id = store.ids.store;
    let member = store.member(&founder, StoreRoleChange::Writer);
    assert_eq!(rotation_due(&store.log, id), None);
    store.append(&founder, remove(member.user()));
    let due = rotation_due(&store.log, id).unwrap();
    assert_eq!(due.epoch, 0);
    assert!(due.holders.iter().eq([&member.id()]));
    assert!(due.rotators.iter().eq([&founder.user()]));
    assert!(due.rescuers.is_empty());
    store.rotate(&founder);
    assert_eq!(rotation_due(&store.log, id), None);
}

#[test]
fn a_device_granted_after_the_rotation_and_removed_makes_one_due() {
    let (founder, mut store) = founded();
    store.rotate(&founder);
    let member = store.member(&founder, StoreRoleChange::Reader);
    // The rotation entry does not name the device, which got its wrapping
    // without an entry.
    let record = store.log.epoch(store.ids.store, 1).unwrap();
    assert!(!record.full.contains(&member.id()));
    store.grant(&founder, member.user(), StoreRoleChange::None);
    let due = rotation_due(&store.log, store.ids.store).unwrap();
    assert_eq!(due.epoch, 1);
    assert!(due.holders.contains(&member.id()));
}

#[test]
fn a_new_recipient_makes_a_rotation_due_and_a_new_role_does_not() {
    let (founder, mut store) = founded();
    let id = store.ids.store;
    let member = store.member(&founder, StoreRoleChange::Writer);
    store.grant(&founder, member.user(), StoreRoleChange::Reader);
    assert_eq!(rotation_due(&store.log, id), None);
    store.append(
        &member,
        Body::DeviceKeys {
            device: member.id(),
            recipient: PQ.replace("qqqqqqqq", "pppppppp"),
            attestation: None,
        },
    );
    let due = rotation_due(&store.log, id).unwrap();
    assert!(due.holders.iter().eq([&member.id()]));
    store.rotate(&founder);
    assert_eq!(rotation_due(&store.log, id), None);
}

#[test]
fn losing_the_data_key_alone_makes_a_rotation_due() {
    let (founder, mut store) = founded();
    let admin = store.person(&founder, RoleChange::Admin, StoreRoleChange::Reader);
    store.grant(&founder, admin.user(), StoreRoleChange::None);
    let entitled = store.log.state().entitled(store.ids.store, store.time);
    assert!(entitled.names_only.contains(&admin.id()));
    let due = rotation_due(&store.log, store.ids.store).unwrap();
    assert!(due.holders.iter().eq([&admin.id()]));
}

#[test]
fn a_junk_wrapping_makes_no_rotation_due() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    store.append(&founder, remove(member.user()));
    store.rotate(&founder);
    let (mut keys, mut links) = junk(&store);
    keys.extend(store.held.clone());
    links.extend(store.links.clone());
    let mut reader = store.reader(founder.id());
    reader.held = &keys;
    reader.links = &links;
    let opened = store.open_with(&reader, &store.files).unwrap();
    assert_eq!(rotation_due(&opened.log, store.ids.store), None);
}

#[test]
fn the_only_store_admin_removed_is_replaced_by_an_organization_admin_who_rotates() {
    let (founder, mut store) = founded();
    let admin = store.person(&founder, RoleChange::Admin, StoreRoleChange::None);
    store.append(&admin, remove(founder.user()));
    let id = store.ids.store;
    let due = rotation_due(&store.log, id).unwrap();
    assert!(due.holders.contains(&founder.id()));
    assert!(due.rotators.is_empty());
    assert!(due.rescuers.iter().eq([&admin.user()]));
    store.grant(&admin, admin.user(), StoreRoleChange::Admin);
    let due = rotation_due(&store.log, id).unwrap();
    assert!(due.rotators.iter().eq([&admin.user()]));
    assert!(due.rescuers.is_empty());
    store.rotate(&admin);
    assert_eq!(rotation_due(&store.log, id), None);
    assert!(store.open_as(admin.id()).is_ok());
}

// The memory of signatures

#[test]
fn an_empty_a_partial_and_a_full_memory_give_the_same_verdict() {
    let (founder, mut store) = founded();
    let member = store.member(&founder, StoreRoleChange::Writer);
    store.rotate(&founder);
    let mut forged = store.envelope(&member, settings(&store.clone()));
    forged.signatures[0].device = founder.id();
    let entry = next_entry(&store.log, founder.id(), store.time, settings(&store));
    let mut forged_by_founder = seal_entry(&entry, &member.key).unwrap();
    forged_by_founder.signatures[0].device = founder.id();
    let mut files = store.files.clone();
    files.push(store.seal(&forged));
    files.push(store.seal(&forged_by_founder));
    let open = |verified: &mut Verified, files: &[Vec<u8>]| {
        sealed::open(
            &store.reader(founder.id()),
            verified,
            files.iter().map(Vec::as_slice),
        )
        .unwrap()
    };
    let mut full = Verified::default();
    let first = open(&mut full, &files);
    assert_eq!(full.len(), store.files.len());
    let mut partial = Verified::default();
    let mut early = store.reader(founder.id());
    let keys = [held(0, &store.keys[0])];
    early.held = &keys;
    sealed::open(&early, &mut partial, files[..4].iter().map(Vec::as_slice)).unwrap();
    assert_eq!(partial.len(), 4);
    for mut verified in [full, partial] {
        let again = open(&mut verified, &files);
        assert_eq!(again.log.head(), first.log.head());
        assert_eq!(again.skipped, first.skipped);
        assert_eq!(verified.len(), store.files.len());
    }
}
