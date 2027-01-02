// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Files somebody planted in numbers, files of a newer release, and the
//! choice of a branch beside both.

use std::collections::BTreeSet;

use pasejo_protocol::encoding::Bytes;
use pasejo_protocol::envelope::{Context, Envelope};
use pasejo_protocol::log::{Body, Entry, next_entry, seal_entry};
use pasejo_protocol::store::{IndexPayload, sign_index};

use super::wrappings::{broken_wrapping, rotated};
use super::*;

fn open_in(member: &Member, files: &PackFiles, limits: Limits) -> Opened {
    Found::new(files.clone(), FIRST_USE)
        .unwrap()
        .within(limits)
        .read(member.seat())
        .unwrap()
        .unlock(&Identities {
            list: &member.identities(),
            complete: true,
        })
}

type Opened = Result<FileStore<PackFiles>, Box<Locked<PackFiles>>>;

fn log_limit(log_files: usize) -> Limits {
    Limits {
        log_files,
        ..Limits::default()
    }
}

fn index_limit(index_files: usize) -> Limits {
    Limits {
        index_files,
        ..Limits::default()
    }
}

fn paths(files: &PackFiles) -> BTreeSet<FilePath> {
    files.files().map(|(path, _)| path).collect()
}

/// Opens the store, removing what its refusals list, and answers it with the
/// lists it showed. Nothing of `own` may be on one.
fn drained(
    member: &Member,
    files: &PackFiles,
    own: &BTreeSet<FilePath>,
    limits: Limits,
) -> (FileStore<PackFiles>, Vec<Removable>) {
    let mut files = files.clone();
    let mut shown = Vec::new();
    loop {
        let locked = match open_in(member, &files, limits) {
            Ok(store) => return (store, shown),
            Err(locked) => locked,
        };
        let refused = refusal(locked.error());
        let Refusal::TooManyFiles(listed) = refused else {
            panic!("{refused}");
        };
        assert!(!listed.is_empty(), "stuck after {} removals", shown.len());
        let all: Vec<FilePath> = listed
            .junk
            .iter()
            .chain(&listed.unproven)
            .copied()
            .collect();
        assert!(all.iter().all(|path| !own.contains(path)), "{listed:?}");
        assert!(remove_listed(&mut files, listed, &all).unwrap() > 0);
        shown.push(listed.clone());
    }
}

/// Seals `envelope` under the store's keys of `epoch`.
fn plant(hand: &mut Hand, position: u64, epoch: usize, envelope: &Envelope) -> FilePath {
    let keys = hand.keys[epoch].clone();
    let bytes = sealed::seal(hand.ids, epoch as u64, &keys, envelope).unwrap();
    let file = Hash::of(&bytes);
    hand.put(
        FilePath::Log {
            seq: position,
            file,
        },
        &bytes,
    )
}

/// The next entry of the log in a kind no release knows.
fn future_entry(hand: &mut Hand, author: &Member) -> FilePath {
    let body = Body::OrgSettings {
        settings: hand.log.state().settings,
    };
    newer_entry(hand, author, body, "/kind", "member.future").0
}

/// The next entry of the log with `body`, where the value at the
/// JSON pointer `field` is a `value` this release does not know. Also answers
/// the entry's hash.
fn newer_entry(
    hand: &mut Hand,
    author: &Member,
    body: Body,
    field: &str,
    value: &str,
) -> (FilePath, Hash) {
    let time = hand.log.state().last_time + 10;
    let entry = next_entry(&hand.log, author.device.id, time, body);
    let mut json = serde_json::to_value(&entry).unwrap();
    *json.pointer_mut(field).unwrap() = value.into();
    let envelope = Envelope::seal(
        Context::LogEntry,
        &json,
        author.device.id,
        &*author.device.signer,
    )
    .unwrap();
    let epoch = hand.keys.len() - 1;
    let path = plant(hand, entry.seq, epoch, &envelope);
    (path, envelope.hash())
}

/// An entry by `author` that follows the one with the hash `prev`, which
/// the log does not hold, `ahead` positions after the log's next.
fn follower(
    hand: &mut Hand,
    author: &Member,
    prev: Hash,
    ahead: u64,
    body: Body,
) -> (FilePath, Hash) {
    let time = hand.log.state().last_time + 20 + ahead;
    let mut entry = next_entry(&hand.log, author.device.id, time, body);
    entry.prev = Some(prev);
    entry.seq += ahead;
    let envelope = seal_entry(&entry, &*author.device.signer).unwrap();
    let epoch = hand.keys.len() - 1;
    let path = plant(hand, entry.seq, epoch, &envelope);
    (path, envelope.hash())
}

#[test]
fn a_removal_behind_a_newer_entry_blocks_until_it_is_set_aside_itself() {
    let (anna, bert, mut hand, _, _) = rotated();
    let dora = hand.add(&anna, StoreRoleChange::Writer);
    let settings = Body::OrgSettings {
        settings: hand.log.state().settings,
    };
    let (_, first) = newer_entry(&mut hand, &anna, settings, "/kind", "member.future");
    let mut store = bert.open_new(hand.files.clone()).unwrap();
    store.set_aside(&store.report().newer.clone());
    assert_eq!(store.view().access, Access::Writable);

    // A device only the newer entry brings in removes Dora and rotates.
    let removal = Body::MemberRole {
        user: dora.user,
        role: RoleChange::None,
    };
    let guest = Member::new("Guest");
    let (_, removed) = follower(&mut hand, &guest, first, 1, removal.clone());
    let keys = hand.prepare_rotation(&[&bert]);
    let epoch = hand.keys.len() as u64;
    let rotation = Body::StoreEpoch {
        store: hand.ids.store,
        epoch,
        names_commit: names_commitment(hand.ids.store, epoch, &keys.names),
        data_commit: data_commitment(hand.ids.store, epoch, keys.data().unwrap()),
        full: vec![bert.device.id],
        names_only: vec![],
    };
    hand.keys.push(keys);
    follower(&mut hand, &guest, removed, 2, rotation);
    let mut store = bert
        .open(hand.files.clone(), known(store.memory()))
        .unwrap();
    let newer = store.report().newer.clone();
    assert_eq!(newer.len(), 3);
    let behind: Vec<_> = newer
        .iter()
        .filter(|entry| entry.position > hand.log.state().next_seq)
        .copied()
        .collect();
    assert_eq!(behind.len(), 2);
    assert_eq!(blocks(&store), [Block::NewerRelease(behind.clone())]);
    let error = store.commit(&secret("b", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::NewerRelease(behind.clone()));
    assert!(store.report().removable.junk.is_empty());

    // What was set aside stays so, whatever a later opening calls the file.
    store.set_aside(&behind);
    assert_eq!(store.view().access, Access::Writable);
    let again = bert
        .open(hand.files.clone(), known(store.memory()))
        .unwrap();
    assert_eq!(again.view().access, Access::Writable);

    // Signed by a device the log knows, it keeps the log from opening, and
    // waiting for files would not help.
    hand.keys.pop();
    let (path, _) = follower(&mut hand, &anna, first, 1, removal);
    let FilePath::Log { seq, .. } = path else {
        panic!("{path}");
    };
    let locked = bert.open_new(hand.files).unwrap_err();
    assert_eq!(refusal(locked.error()), &Refusal::NewerLog { seq });
    assert!(locked.heads().is_empty());
}

#[test]
fn a_known_kind_with_a_value_of_a_newer_release_blocks_and_is_no_junk() {
    let (anna, bert, mut hand, _, _) = rotated();
    let body = Body::MemberRole {
        user: bert.user,
        role: RoleChange::Member,
    };
    let (path, _) = newer_entry(&mut hand, &anna, body, "/body/role", "viewer");
    let store = bert.open_new(hand.files).unwrap();
    let newer = store.report().newer.clone();
    assert_eq!(newer.len(), 1);
    assert_eq!(blocks(&store), [Block::NewerRelease(newer)]);
    assert!(store.report().removable.junk.is_empty());
    assert_eq!(store.report().removable.unproven, [path]);
}

#[test]
fn a_known_author_keeps_an_entry_off_the_lists_only_under_the_logs_keys() {
    let (anna, _, mut hand, _, _) = rotated();
    let carla = hand.add(&anna, StoreRoleChange::Writer);
    hand.expel(&anna, &carla);
    hand.rotate(&anna, &[&anna]);
    let settings = Body::OrgSettings {
        settings: hand.log.state().settings,
    };
    let (own, _) = follower(&mut hand, &carla, Hash([7; 32]), 1, settings);
    let bytes = hand.files.read(&own).unwrap().unwrap();
    let epoch = hand.keys.len() as u64 - 1;
    let envelope = sealed::unseal(hand.ids, hand.keys.last().unwrap(), &bytes).unwrap();
    let keys = EpochKeys::generate();
    hand.wrap(epoch, &keys, anna.device.id, &anna.device.recipient);
    let bytes = sealed::seal(hand.ids, epoch, &keys, &envelope).unwrap();
    let file = Hash::of(&bytes);
    let planted = hand.put(FilePath::Log { seq: 99, file }, &bytes);
    // Both wrappings of the newest epoch are tried while the file of one of
    // them is unread.
    let store = anna.open_new(hand.files).unwrap();
    let listed = &store.report().removable;
    assert!(listed.unproven.contains(&planted));
    assert!(!listed.unproven.contains(&own) && !listed.junk.contains(&own));
}

#[test]
fn an_entry_of_a_newer_release_stops_writing_until_it_is_set_aside() {
    let (anna, bert, mut hand, _, _) = rotated();
    let mut opened = bert.open_new(hand.files.clone()).unwrap();
    assert_eq!(opened.view().access, Access::Writable);
    let path = future_entry(&mut hand, &anna);
    let mut store = bert
        .open(hand.files.clone(), known(opened.memory()))
        .unwrap();
    let newer = store.report().newer.clone();
    assert_eq!(newer.len(), 1);
    assert!(store.report().unread.is_empty());
    assert_eq!(blocks(&store), [Block::NewerRelease(newer.clone())]);
    assert_eq!(store.report().removable.unproven, [path]);
    assert!(store.report().removable.junk.is_empty());
    assert_eq!(value(&store, "a"), "1");
    let error = store.commit(&secret("b", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::NewerRelease(newer.clone()));

    // One that arrives while the store is open stops the write as well, and
    // opening again would not help.
    let bytes = hand.files.read(&path).unwrap().unwrap();
    opened.files.create(&path, &bytes).unwrap();
    let error = opened.commit(&secret("b", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::NewerRelease(newer.clone()));

    store.set_aside(&newer);
    write(&mut store, &secret("b", "2"));
    let again = bert
        .open(store.files().clone(), known(store.memory()))
        .unwrap();
    assert_eq!(again.view().access, Access::Writable);
    assert_eq!(again.report().newer, newer);

    // While the log does not open it is no junk either.
    let limits = log_limit(hand.log.entries().len());
    let locked = open_in(&bert, &hand.files, limits).unwrap_err();
    let listed = locked.removable();
    assert!(listed.junk.is_empty(), "{listed:?}");
}

#[test]
fn an_index_file_of_a_newer_form_is_unproven() {
    let (anna, _, mut hand, _) = shared();
    let put = |hand: &mut Hand, payload: serde_json::Value| {
        let signer = &*anna.device.signer;
        let envelope = Envelope::seal(Context::Index, &payload, anna.device.id, signer).unwrap();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let file = Hash::of(&bytes);
        hand.put(FilePath::Index { version: 9, file }, &bytes)
    };
    let newer = serde_json::json!({ "store": hand.ids.store, "form": 2 });
    let newer = put(&mut hand, newer);
    let other = put(
        &mut hand,
        serde_json::json!({ "store": Id::random(), "form": 2 }),
    );
    let store = anna.open_new(hand.files).unwrap();
    assert_eq!(store.report().removable.unproven, [newer]);
    assert_eq!(store.report().removable.junk, [other]);
}

/// Anna remembers a branch that somebody withdrew in favour of another one.
fn withdrawn() -> (Member, Hand, Memory) {
    let (anna, _, hand, _) = shared();
    let settings = |hand: &Hand| Body::OrgSettings {
        settings: hand.log.state().settings,
    };
    let (mut gone, mut kept) = (hand.clone(), hand);
    let body = settings(&gone);
    gone.append(&anna, body);
    kept.add(&anna, StoreRoleChange::Reader);
    let memory = anna.open_new(gone.files).unwrap().memory();
    (anna, kept, memory)
}

#[test]
fn no_planted_wrapping_hides_the_choice_of_a_branch() {
    let (anna, kept, memory) = withdrawn();
    let mut broken = kept.clone();
    let planted = broken_wrapping(&mut broken, 0, &anna);
    let mut many = kept.clone();
    for epoch in 0..6 {
        for _ in 0..4 {
            junk_wrapping(&mut many, epoch, &anna);
        }
        if epoch > 0 {
            junk_entry(&mut many, 9, epoch);
        }
    }
    for (files, listed) in [(&broken.files, 1), (&many.files, 16)] {
        // A device that remembers which wrapping opened tries it first.
        for forgets in [false, true] {
            let mut memory = memory.clone();
            if forgets {
                memory.wrappings.clear();
            }
            let mut heads = 0;
            for _ in 0..3 {
                let locked = anna.open(files.clone(), known(memory.clone())).unwrap_err();
                memory = locked.remembered().unwrap();
                if !matches!(refusal(locked.error()), Refusal::PinGone { .. }) {
                    assert!(forgets, "{}", locked.error());
                    continue;
                }
                heads += 1;
                assert_eq!(locked.heads().len(), 1);
                let useless = locked.removable();
                assert!(useless.junk.len() + useless.unproven.len() >= listed - 1);
                if listed == 1 {
                    assert_eq!(useless.unproven, [planted]);
                }
                let head = locked.heads()[0];
                let store = locked.settle(&head).unwrap();
                assert_eq!(store.log().head(), kept.log.head());
            }
            assert!(heads > 0);
        }
    }

    // Nor does a flood of index files. The branch is chosen first, and the
    // files that can go are known then.
    let mut flood = kept.clone();
    for byte in 0..9 {
        let bytes = vec![byte; 9];
        let file = Hash::of(&bytes);
        flood.put(FilePath::Index { version: 1, file }, &bytes);
    }
    let locked = Found::new(flood.files, known(memory))
        .unwrap()
        .within(index_limit(4))
        .read(anna.seat())
        .unwrap()
        .unlock(&Identities {
            list: &anna.identities(),
            complete: true,
        })
        .unwrap_err();
    let head = locked.heads()[0];
    let locked = locked.settle(&head).unwrap_err();
    assert!(!locked.removable().junk.is_empty());
}

#[test]
fn copies_of_an_entry_go_and_one_of_each_stays() {
    let (anna, _, mut hand, _, _) = rotated();
    let own = paths(&hand.files);
    let genesis = hand.log.entries()[0].clone();
    let copies: BTreeSet<FilePath> = (0..30).map(|_| plant(&mut hand, 0, 0, &genesis)).collect();
    // With an open log and without one. Which of the equal files stays is
    // no matter, so the store's own may be among those listed.
    let others: BTreeSet<FilePath> = own
        .iter()
        .filter(|path| !matches!(path, FilePath::Log { seq: 0, .. }))
        .copied()
        .collect();
    for limit in [20, 30, 1000] {
        let (store, shown) = drained(&anna, &hand.files, &others, log_limit(limit));
        assert_eq!(shown.is_empty(), limit > 30, "{limit}");
        assert!(shown.iter().all(|listed| listed.unproven.is_empty()));
        assert_eq!(store.log().head(), hand.log.head());
        if limit > 30 {
            let junk = &store.report().removable.junk;
            assert_eq!(junk.len(), copies.len());
            let mut files = store.files().clone();
            remove_listed(&mut files, &store.report().removable, junk).unwrap();
            let store = anna.open_new(files).unwrap();
            assert!(store.report().removable.is_empty());
        }
    }
}

#[test]
fn a_copy_under_planted_keys_never_makes_the_stores_own_file_junk() {
    let (anna, _, mut hand, _) = shared();
    let own = paths(&hand.files);
    let keys = EpochKeys::generate();
    let recipient = anna.device.recipient.clone();
    hand.wrap(0, &keys, anna.device.id, &recipient);
    // Enough copies that some sort in front of the store's own file.
    let genesis = hand.log.entries()[0].clone();
    for _ in 0..8 {
        let bytes = sealed::seal(hand.ids, 0, &keys, &genesis).unwrap();
        let file = Hash::of(&bytes);
        hand.put(FilePath::Log { seq: 0, file }, &bytes);
    }
    // The log needs a second wrapping only while a file is unread.
    junk_entry(&mut hand, 9, 0);
    let store = anna.open_new(hand.files).unwrap();
    let listed = &store.report().removable;
    let all: BTreeSet<FilePath> = listed
        .junk
        .iter()
        .chain(&listed.unproven)
        .copied()
        .collect();
    assert!(all.is_disjoint(&own), "{listed:?}");
    let copies = all
        .iter()
        .filter(|path| matches!(path, FilePath::Log { .. }));
    assert_eq!(copies.count(), 9);
}

/// Entries the log refuses, each in a way of its own.
fn refused_entries(hand: &mut Hand) -> Vec<FilePath> {
    let stranger = Member::new("Stranger");
    let head = hand.log.entries().len() as u64;
    let settings = Body::OrgSettings {
        settings: hand.log.state().settings,
    };
    let time = hand.log.state().last_time + 10;
    let next = next_entry(&hand.log, stranger.device.id, time, settings);
    let sign = |entry: &Entry| seal_entry(entry, &*stranger.device.signer).unwrap();
    let epoch = hand.keys.len() - 1;
    // Rejected, sealed under another epoch, and following nothing.
    let rejected = sign(&next);
    let first = hand.log.entries()[0].clone();
    let unchained = sign(&Entry {
        prev: Some(Hash([7; 32])),
        ..next
    });
    vec![
        plant(hand, head, epoch, &rejected),
        plant(hand, head, epoch, &first),
        plant(hand, head, epoch, &unchained),
    ]
}

#[test]
fn entries_the_log_refuses_are_unproven_with_an_open_log_and_without() {
    let (anna, _, mut hand, _, _) = rotated();
    let refused = refused_entries(&mut hand);
    let store = anna.open_new(hand.files.clone()).unwrap();
    let listed = &store.report().removable;
    assert!(listed.junk.is_empty());
    assert_eq!(
        listed.unproven.iter().copied().collect::<BTreeSet<_>>(),
        refused.iter().copied().collect()
    );
    assert_eq!(store.view().access, Access::Writable);

    // In front of the log, they keep the store's own entries out.
    let (anna, _, mut hand, _, _) = rotated();
    let own = paths(&hand.files);
    for _ in 0..4 {
        for path in refused_entries(&mut hand) {
            let bytes = hand.files.read(&path).unwrap().unwrap();
            hand.files.remove(&path).unwrap();
            let file = Hash::of(&bytes);
            hand.put(FilePath::Log { seq: 0, file }, &bytes);
        }
    }
    let limit = hand.log.entries().len() + 2;
    let (store, shown) = drained(&anna, &hand.files, &own, log_limit(limit));
    assert!(!shown.is_empty());
    assert!(!shown[0].unproven.is_empty());
    assert_eq!(value(&store, "a"), "1");
}

fn tip_payload(store: &FileStore<PackFiles>) -> IndexPayload {
    let tip = store.view().tips[0];
    store.judged.index.get(&tip).unwrap().payload.clone()
}

fn plant_version(hand: &mut Hand, envelope: &Envelope, spaces: usize) -> FilePath {
    let mut bytes = serde_json::to_vec(envelope).unwrap();
    bytes.extend(std::iter::repeat_n(b' ', spaces));
    let file = Hash::of(&bytes);
    hand.put(FilePath::Index { version: 1, file }, &bytes)
}

#[test]
fn versions_by_strangers_and_false_signatures_go_and_the_good_file_stays() {
    let (anna, _, mut hand, _) = shared();
    let own = paths(&hand.files);
    let payload = tip_payload(&anna.open_new(hand.files.clone()).unwrap());
    let mut junk = BTreeSet::new();
    for turn in 0..6 {
        let stranger = Member::new("Stranger").device;
        let mut changed = payload.clone();
        changed.time += turn % 2;
        let by_stranger = sign_index(&changed, stranger.id, &*stranger.signer).unwrap();
        junk.insert(plant_version(&mut hand, &by_stranger, 0));
        let false_name = sign_index(&payload, anna.device.id, &*stranger.signer).unwrap();
        junk.insert(plant_version(&mut hand, &false_name, 0));
    }
    let store = anna.open_new(hand.files.clone()).unwrap();
    let listed = &store.report().removable;
    assert_eq!(listed.junk.iter().copied().collect::<BTreeSet<_>>(), junk);
    assert!(listed.unproven.is_empty());
    let (store, shown) = drained(&anna, &hand.files, &own, index_limit(6));
    assert!(!shown.is_empty());
    assert_eq!(value(&store, "a"), "1");
}

#[test]
fn one_signed_file_of_a_version_stays_however_often_it_was_written() {
    let (anna, _, mut hand, _) = shared();
    let payload = tip_payload(&anna.open_new(hand.files.clone()).unwrap());
    let signed = sign_index(&payload, anna.device.id, &*anna.device.signer).unwrap();
    for spaces in 0..6 {
        plant_version(&mut hand, &signed, spaces);
    }
    let store = anna.open_new(hand.files.clone()).unwrap();
    assert_eq!(store.report().removable.junk.len(), 6);
    let (store, _) = drained(&anna, &hand.files, &BTreeSet::new(), index_limit(4));
    assert_eq!(value(&store, "a"), "1");
}

#[test]
fn a_version_built_on_one_whose_good_file_is_missing_is_unproven() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let parent = store.view().tips[0];
    let payload = tip_payload(&store);
    write(&mut store, &secret("b", "2"));
    let mut hand = Hand::of(&store);
    let file_of = |hash: &Hash| {
        let version = store.judged.index.get(hash).unwrap();
        let file = version.files[0].file;
        FilePath::Index {
            version: version.payload.version,
            file,
        }
    };
    let child = file_of(&store.view().tips[0]);
    hand.files.remove(&file_of(&parent)).unwrap();
    let stranger = Member::new("Stranger").device;
    let false_name = sign_index(&payload, anna.device.id, &*stranger.signer).unwrap();
    let planted = plant_version(&mut hand, &false_name, 0);
    let store = anna.open_new(hand.files).unwrap();
    assert_eq!(store.report().removable.junk, [planted]);
    assert_eq!(store.report().removable.unproven, [child]);
}

fn link(hand: &mut Hand, epoch: u64, byte: u8) -> FilePath {
    let bytes = serde_json::to_vec(&ChainLink {
        epoch,
        prev_names: Bytes(vec![byte; 60]),
        prev_data: Bytes(vec![byte; 60]),
    })
    .unwrap();
    let file = Hash::of(&bytes);
    hand.put(FilePath::Chain { epoch, file }, &bytes)
}

#[test]
fn links_of_made_up_epochs_go_and_let_the_real_one_in() {
    let (anna, _, mut hand, _, _) = rotated();
    // Erik holds the newest keys alone and needs the link to the older ones.
    let erik = hand.add(&anna, StoreRoleChange::Writer);
    let own = paths(&hand.files);
    for _ in 0..30 {
        junk_entry(&mut hand, 0, 0);
    }
    let links: BTreeSet<FilePath> = (0..5)
        .map(|at| link(&mut hand, 1_000_000_000 + u64::from(at), at))
        .collect();
    let limits = Limits {
        chain_files: 3,
        ..log_limit(20)
    };
    let (store, shown) = drained(&erik, &hand.files, &own, limits);
    assert!(shown[0].unproven.iter().any(|path| links.contains(path)));
    assert_eq!(value(&store, "a"), "1");
}

#[test]
fn copies_of_a_link_go_and_one_stays() {
    let (anna, _, mut hand, _, _) = rotated();
    let real = paths(&hand.files)
        .into_iter()
        .find(|path| matches!(path, FilePath::Chain { .. }))
        .unwrap();
    let bytes = hand.files.read(&real).unwrap().unwrap();
    for spaces in 1..6 {
        let mut copy = bytes.clone();
        copy.extend(vec![b' '; spaces]);
        let file = Hash::of(&copy);
        hand.put(FilePath::Chain { epoch: 1, file }, &copy);
    }
    let store = anna.open_new(hand.files).unwrap();
    let listed = store.report().removable.clone();
    assert_eq!((listed.junk.len(), listed.unproven.len()), (5, 0));
    let mut files = store.files().clone();
    remove_listed(&mut files, &listed, &listed.junk).unwrap();
    assert_eq!(value(&anna.open_new(files).unwrap(), "a"), "1");
}

#[test]
fn a_reader_of_names_lists_no_link_it_cannot_tell_from_the_real_one() {
    let (anna, bert, mut hand, wrapping, _) = rotated();
    hand.files.remove(&wrapping).unwrap();
    let names = hand.keys[1].names_only();
    hand.wrap(1, &names, bert.device.id, &bert.device.recipient);
    let real = paths(&hand.files)
        .into_iter()
        .find(|path| matches!(path, FilePath::Chain { .. }))
        .unwrap();
    let FilePath::Chain {
        file: real_file, ..
    } = real
    else {
        panic!("{real}");
    };
    let bytes = hand.files.read(&real).unwrap().unwrap();
    // A copy that sorts first, with a part that Bert cannot check garbled.
    let garbled = (0_u32..)
        .find_map(|turn| {
            let mut link: ChainLink = serde_json::from_slice(&bytes).unwrap();
            link.prev_data.0[20..24].copy_from_slice(&turn.to_be_bytes());
            let copy = serde_json::to_vec(&link).unwrap();
            (Hash::of(&copy) < real_file).then_some(copy)
        })
        .unwrap();
    let file = Hash::of(&garbled);
    let garbled = hand.put(FilePath::Chain { epoch: 1, file }, &garbled);
    // The same link written once more is a copy for him as well.
    let mut spaced = bytes;
    spaced.push(b' ');
    let file = Hash::of(&spaced);
    let spaced = hand.put(FilePath::Chain { epoch: 1, file }, &spaced);
    let store = bert.open_new(hand.files.clone()).unwrap();
    let listed = store.report().removable.clone();
    assert!(listed.unproven.is_empty());
    assert_eq!(listed.junk, [real.max(spaced)]);

    // Who joins after he cleaned up still reads the older values, and who
    // holds the data key tells the two apart.
    remove_listed(&mut hand.files, &listed, &listed.junk).unwrap();
    let erik = hand.add(&anna, StoreRoleChange::Writer);
    let store = erik.open_new(hand.files).unwrap();
    assert_eq!(value(&store, "a"), "1");
    assert_eq!(store.report().removable.unproven, [garbled]);
}

#[test]
fn a_store_over_its_limits_lists_the_useless_wrappings_too() {
    let (_, bert, mut hand, real, _) = rotated();
    let planted: BTreeSet<FilePath> = (0..3).map(|_| junk_wrapping(&mut hand, 1, &bert)).collect();
    let listed_of = |files: &PackFiles, limits| {
        let refused = why(open_in(&bert, files, limits));
        let Refusal::TooManyFiles(listed) = refused else {
            panic!("{refused}");
        };
        assert!(!listed.junk.contains(&real) && !listed.unproven.contains(&real));
        listed
            .junk
            .iter()
            .filter(|path| planted.contains(path))
            .count()
    };
    // The log opens, and the index is over its limit.
    let mut index = hand.clone();
    for byte in 0..9 {
        let bytes = vec![byte; 9];
        let file = Hash::of(&bytes);
        index.put(FilePath::Index { version: 1, file }, &bytes);
    }
    let tried = bert.open_new(index.files.clone()).unwrap();
    let junk = tried.report().removable.junk.iter();
    let expected = junk.filter(|path| planted.contains(path)).count();
    assert_eq!(listed_of(&index.files, index_limit(4)), expected);

    // The log does not open.
    for _ in 0..30 {
        junk_entry(&mut hand, 0, 0);
    }
    assert_eq!(listed_of(&hand.files, log_limit(20)), 3);
}
