// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Opening a store: keys, pins, forks and limits.

use std::collections::BTreeSet;

use pasejo_protocol::log::Body;

use super::*;
use crate::opened::Remembered;

#[test]
fn a_device_without_a_wrapping_of_the_newest_epoch_reads_on_and_writes_nothing() {
    let (anna, bert, mut hand, _) = shared();
    let memory = bert.open_new(hand.files.clone()).unwrap().memory();
    hand.rotate(&anna, &[&anna]);
    let mut store = bert.open(hand.files.clone(), known(memory)).unwrap();
    assert_eq!(value(&store, "a"), "1");
    let unread = store.report().unread.clone();
    assert_eq!(unread.len(), 1);
    assert_eq!(unread[0].epoch, 1);
    assert_eq!(blocks(&store), [Block::UnseenRotation(unread.clone())]);
    let error = store.commit(&secret("b", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::UnseenRotation(unread.clone()));

    // Set aside, it blocks no more, now and at the next opening.
    store.set_aside(&unread);
    write(&mut store, &secret("b", "2"));
    let store = bert
        .open(store.files().clone(), known(store.memory()))
        .unwrap();
    assert_eq!(store.view().access, Access::Writable);

    // Another one blocks again, and the keys make both count.
    hand.append(
        &anna,
        Body::OrgSettings {
            settings: hand.log.state().settings,
        },
    );
    let files = hand.files.unite(store.files()).unwrap();
    let again = bert.open(files, known(store.memory())).unwrap();
    assert!(matches!(&blocks(&again)[..], [Block::UnseenRotation(left)] if left.len() == 1));
    hand.wrap_current(&bert);
    let files = hand.files.unite(store.files()).unwrap();
    let whole = bert.open(files, known(store.memory())).unwrap();
    assert!(whole.report().unread.is_empty());
    assert_eq!(whole.log().head(), hand.log.head());
}

#[test]
fn a_log_file_no_key_opens_blocks_at_every_epoch_until_it_is_set_aside() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    hand.rotate(&anna, &[&anna, &bert]);
    let memory = anna.open_new(hand.files.clone()).unwrap().memory();
    for epoch in [0, 1, 2, 3] {
        let mut hand = hand.clone();
        junk_entry(&mut hand, 9, epoch);
        let mut store = anna
            .open(hand.files.clone(), known(memory.clone()))
            .unwrap();
        let shown = store.report().unread.clone();
        assert_eq!(shown.len(), 1);
        assert_eq!((shown[0].position, shown[0].epoch), (9, epoch));
        assert_eq!(blocks(&store), [Block::UnseenRotation(shown.clone())]);
        assert_eq!(value(&store, "a"), "1");
        store.set_aside(&shown);
        assert_eq!(store.view().access, Access::Writable);

        junk_entry(&mut hand, 9, epoch);
        let again = anna.open(hand.files, known(store.memory())).unwrap();
        assert!(matches!(&blocks(&again)[..], [Block::UnseenRotation(left)] if left.len() == 1));
    }
    // Too short to name an epoch, a file is no entry of anybody.
    let file = Hash::of(b"short");
    let path = hand.put(FilePath::Log { seq: 9, file }, b"short");
    let store = anna.open(hand.files, known(memory)).unwrap();
    assert_eq!(store.view().access, Access::Writable);
    assert!(store.report().unread.is_empty());
    assert_eq!(store.report().removable.junk, [path]);
}

#[test]
fn a_changed_format_file_is_tampering_once_the_store_is_known() {
    let (_, _, hand, memory) = shared();
    let find = |files: &PackFiles, opening: Opening| {
        refusal(&Found::new(files.clone(), opening).unwrap_err()).clone()
    };
    let mut gone = hand.files;
    gone.remove(&FilePath::Format).unwrap();
    assert_eq!(find(&gone, FIRST_USE), Refusal::NotAStore);
    assert_eq!(find(&gone, known(memory.clone())), Refusal::FormatChanged);

    let root = tempfile::tempdir().unwrap();
    for (content, refused) in [
        (&b"pasejo-file-store v9\n"[..], Refusal::UnknownFormat),
        (b"something else", Refusal::NotAStore),
    ] {
        std::fs::write(root.path().join("FORMAT"), content).unwrap();
        let open = |opening| {
            let directory = Directory::open(root.path()).unwrap();
            refusal(&Found::new(directory, opening).unwrap_err()).clone()
        };
        assert_eq!(open(FIRST_USE), refused);
        assert_eq!(open(known(memory.clone())), Refusal::FormatChanged);
    }
    let other = Member::new("Other").found();
    assert_eq!(find(other.files(), known(memory)), Refusal::FormatChanged);
}

#[test]
fn a_genesis_somebody_told_the_person_is_checked() {
    let (anna, _, hand, _) = shared();
    let with = |genesis| Opening::FirstUse {
        genesis: Some(genesis),
        head: None,
    };
    let refused = why(anna.open(hand.files.clone(), with(Hash([1; 32]))));
    assert_eq!(refused, Refusal::GenesisMismatch);
    anna.open(hand.files, with(hand.log.genesis_hash()))
        .unwrap();
}

/// Two branches of the log: Anna's `ours` and Carla's `theirs`.
fn forked() -> (Member, Member, Hand, Hand) {
    let anna = Member::new("Laptop");
    let mut hand = Hand::of(&anna.found());
    let carla = hand.add(&anna, StoreRoleChange::Admin);
    hand.append(
        &anna,
        Body::MemberRole {
            user: carla.user,
            role: RoleChange::Admin,
        },
    );
    let (mut ours, mut theirs) = (hand.clone(), hand);
    ours.add(&anna, StoreRoleChange::Reader);
    theirs.append(
        &carla,
        Body::OrgSettings {
            settings: theirs.log.state().settings,
        },
    );
    (anna, carla, ours, theirs)
}

#[test]
fn a_device_on_one_branch_reads_it_and_writes_nothing_while_there_is_another() {
    let (anna, _, ours, theirs) = forked();
    let memory = anna.open_new(ours.files.clone()).unwrap().memory();
    let files = ours.files.unite(&theirs.files).unwrap();
    let mut store = anna.open(files, known(memory)).unwrap();
    assert_eq!(store.log().head(), ours.log.head());
    assert_eq!(blocks(&store), [Block::ForeignBranch]);
    let error = store.commit(&secret("a", "1"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::ForeignBranch);
}

#[test]
fn a_new_device_settles_on_the_branch_the_person_was_shown() {
    let (anna, carla, ours, theirs) = forked();
    let files = ours.files.unite(&theirs.files).unwrap();
    let (asked, opened) = counted(&anna, &files, FIRST_USE);
    assert_eq!(asked, 1);
    let mut locked = opened.unwrap_err();
    assert!(matches!(refusal(locked.error()), Refusal::Forked(heads) if heads.len() == 2));
    let heads = locked.heads().to_vec();
    let head_of = |hand: &Hand| {
        *heads
            .iter()
            .find(|head| head.hash == hand.log.head())
            .unwrap()
    };
    let described = locked.describe(&head_of(&theirs)).unwrap();
    assert_eq!(described.len(), 1);
    assert_eq!(described[0].kind, "org.settings");
    assert_eq!(described[0].user, Some(carla.user));
    assert_eq!(described[0].label.as_deref(), Some("Phone"));
    let kinds: Vec<&str> = locked
        .describe(&head_of(&ours))
        .unwrap()
        .iter()
        .map(|entry| entry.kind)
        .collect();
    assert_eq!(kinds, ["member.role", "device.add", "store.grant"]);

    let mut elsewhere = head_of(&ours);
    elsewhere.hash = Hash([1; 32]);
    let locked = locked.settle(&elsewhere).unwrap_err();
    let store = locked.settle(&head_of(&theirs)).unwrap();
    assert_eq!(store.log().head(), theirs.log.head());
    let again = anna.open(files, known(store.memory())).unwrap();
    assert_eq!(again.log().head(), theirs.log.head());
}

#[test]
fn a_withdrawn_entry_is_reported_and_the_memory_moves_when_the_person_says_so() {
    let (anna, _, mut ours, mut theirs) = forked();
    let recipient = anna.device.recipient.clone();
    let mut planted = Vec::new();
    for hand in [&mut ours, &mut theirs] {
        // The same bytes on both sides, tried because a file names epoch 1.
        if planted.is_empty() {
            let keys = EpochKeys::generate();
            planted.push(hand.wrap(1, &keys, anna.device.id, &recipient));
            planted.push(hand.wrap(0, &keys, anna.device.id, &recipient));
            planted.push(junk_entry(hand, 9, 0));
            planted.push(junk_entry(hand, 9, 1));
        }
    }
    for path in &planted {
        let bytes = ours.files.read(path).unwrap().unwrap();
        theirs.put(*path, &bytes);
    }
    let memory = anna.open_new(ours.files).unwrap().memory();
    let outcome = |memory: &Memory, at: usize| memory.wrappings.get(&planted[at]).cloned();
    assert_eq!(
        outcome(&memory, 0),
        Some(WrappingOutcome::Early { epoch: 1 })
    );
    assert_eq!(outcome(&memory, 1), Some(WrappingOutcome::Uncommitted));

    let mut same_files = memory;
    let mut loaded = load::Loaded::default();
    loaded.refresh(&theirs.files, &Limits::default()).unwrap();
    same_files.log_files = loaded.log_files();
    let mut locked = anna
        .open(theirs.files.clone(), known(same_files))
        .unwrap_err();
    assert!(matches!(
        refusal(locked.error()),
        Refusal::PinGone { heads, .. } if heads.len() == 1
    ));
    let remembered = locked.remembered().unwrap();
    assert!(outcome(&remembered, 0).is_some() && outcome(&remembered, 1).is_some());
    let head = locked.heads()[0];
    let described = locked.describe(&head).unwrap();
    assert_eq!(described.len(), theirs.log.entries().len());
    assert_eq!(described[0].kind, "org.genesis");
    assert_eq!(described.last().unwrap().kind, "org.settings");
    let store = locked.settle(&head).unwrap();
    assert_eq!(store.log().head(), theirs.log.head());
    let memory = store.memory();
    assert!(
        memory
            .wrappings
            .values()
            .all(|outcome| *outcome == WrappingOutcome::Opens),
        "what depends on the branch is forgotten: {:?}",
        memory.wrappings
    );
}

#[test]
fn a_rolled_back_version_is_reported_and_accepted_when_the_person_says_so() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    let old = store.files().clone();
    write(&mut store, &secret("a", "1"));
    let gone = store.view().tips[0];
    let locked = anna.open(old, known(store.memory())).unwrap_err();
    assert_eq!(refusal(locked.error()), &Refusal::PinnedVersionGone(gone));
    let head = locked.heads()[0];
    let store = locked.settle(&head).unwrap();
    assert!(store.view().plain.secrets.is_empty());
    assert_eq!(store.view().access, Access::Writable);
}

#[test]
fn a_store_over_its_limits_lists_what_can_go_and_loses_nothing_else() {
    let (anna, _, mut hand, _) = shared();
    let limits = Limits {
        index_files: 4,
        ..Limits::default()
    };
    let open = |files: &PackFiles| {
        Found::new(files.clone(), FIRST_USE)
            .unwrap()
            .within(limits)
            .read(anna.seat())
            .unwrap()
            .unlock(&Identities {
                list: &anna.identities(),
                complete: true,
            })
    };
    let store = open(&hand.files).unwrap();
    let filling = store.report().filling.clone();
    assert!(
        matches!(
            filling[..],
            [Filling::Files {
                area: Area::Index,
                used: 2,
                limit: 4
            }]
        ),
        "{filling:?}"
    );

    // Two files that hold no version, and one by somebody unknown.
    let whole = hand.files.clone();
    let mut junk = BTreeSet::new();
    for byte in [1, 2] {
        let bytes = vec![byte; 9];
        let file = Hash::of(&bytes);
        junk.insert(hand.put(FilePath::Index { version: 1, file }, &bytes));
    }
    let tip = store.judged.index.get(&store.view().tips[0]).unwrap();
    let stranger = Member::new("Stranger");
    // It names a log entry that may still be on its way.
    let mut payload = tip.payload.clone();
    payload.log_head = Hash([7; 32]);
    let envelope =
        pasejo_protocol::store::sign_index(&payload, stranger.device.id, &*stranger.device.signer)
            .unwrap();
    let bytes = serde_json::to_vec(&envelope).unwrap();
    let file = Hash::of(&bytes);
    let foreign = hand.put(FilePath::Index { version: 1, file }, &bytes);
    // A limit of four reads four of the five, whose order is by hash. An
    // open store lists every one of them.
    let listed = anna
        .open_new(hand.files.clone())
        .unwrap()
        .report()
        .removable
        .clone();
    assert_eq!(listed.junk.iter().copied().collect::<BTreeSet<_>>(), junk);
    assert_eq!(listed.unproven, [foreign]);
    let refused = why(open(&hand.files));
    let over = flooded(&refused);
    assert!(!over.junk.is_empty());
    assert!(over.junk.iter().all(|path| junk.contains(path)));
    assert!(over.unproven.iter().all(|path| *path == foreign));

    // Taking one list leaves the other.
    for (taken, left) in [
        (&listed.junk, &listed.unproven),
        (&listed.unproven, &listed.junk),
    ] {
        let mut files = hand.files.clone();
        assert_eq!(
            remove_listed(&mut files, &listed, taken).unwrap(),
            taken.len()
        );
        for path in taken {
            assert!(files.read(path).unwrap().is_none());
        }
        for path in left {
            assert!(files.read(path).unwrap().is_some());
        }
        for (path, _) in whole.files() {
            assert!(files.read(&path).unwrap().is_some());
        }
        assert_eq!(value(&open(&files).unwrap(), "a"), "1");
    }

    // A store that is simply full has nothing to lose.
    let full = Found::new(shared().2.files, FIRST_USE)
        .unwrap()
        .within(Limits {
            log_files: 3,
            ..Limits::default()
        })
        .read(anna.seat())
        .unwrap()
        .unlock(&Identities {
            list: &anna.identities(),
            complete: true,
        });
    assert_eq!(why(full), Refusal::TooManyFiles(Removable::default()));
}

/// Opens `files` within `limits` for `member`, who sees them first.
fn open_within(
    member: &Member,
    files: &PackFiles,
    limits: Limits,
) -> Result<FileStore<PackFiles>, Box<Locked<PackFiles>>> {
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

fn flooded(refused: &Refusal) -> &Removable {
    match refused {
        Refusal::TooManyFiles(listed) => listed,
        other => panic!("{other}"),
    }
}

/// Puts a file at `path` whose bytes its name does not fit.
fn damage(root: &std::path::Path, path: &FilePath) {
    let at = root.join(path.to_string());
    std::fs::create_dir_all(at.parent().unwrap()).unwrap();
    std::fs::write(at, b"damaged").unwrap();
}

#[test]
fn damaged_files_that_fill_a_store_are_junk_and_go_while_they_are_damaged() {
    let (anna, _, hand, _) = shared();
    let root = tempfile::tempdir().unwrap();
    let mut directory = lay_out(&hand.files, root.path());
    let names: Vec<FilePath> = (0..21)
        .map(|byte| FilePath::Log {
            seq: 0,
            file: Hash([byte; 32]),
        })
        .collect();
    for path in &names {
        damage(root.path(), path);
    }
    let open = || {
        Found::new(Directory::open(root.path()).unwrap(), FIRST_USE)
            .unwrap()
            .within(Limits {
                log_files: 20,
                ..Limits::default()
            })
            .read(anna.seat())
            .unwrap()
            .unlock(&Identities {
                list: &anna.identities(),
                complete: true,
            })
    };
    let refused = why(open());
    let listed = flooded(&refused);
    assert!(listed.junk.len() >= 19, "{listed:?}");
    assert!(listed.unproven.is_empty());
    assert!(listed.junk.iter().all(|path| names.contains(path)));
    // One is whole by now, and one is gone.
    let mut listed = listed.clone();
    let whole = *hand
        .files
        .files()
        .map(|(path, _)| path)
        .find(|path| matches!(path, FilePath::Log { .. }))
        .iter()
        .next()
        .unwrap();
    listed.junk.push(whole);
    listed.damaged.insert(whole);
    std::fs::remove_file(root.path().join(listed.junk[0].to_string())).unwrap();
    let removed = remove_listed(&mut directory, &listed, &listed.junk).unwrap();
    assert_eq!(removed, listed.junk.len() - 2);
    assert!(directory.read(&whole).unwrap().is_some());
    assert_eq!(value(&open().unwrap(), "a"), "1");
}

#[test]
fn a_flood_of_log_files_goes_step_by_step_and_takes_nothing_of_the_store() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    let own: BTreeSet<FilePath> = hand.files.files().map(|(path, _)| path).collect();
    let log = own
        .iter()
        .filter(|path| matches!(path, FilePath::Log { .. }))
        .count();
    let size: u64 = hand
        .files
        .files()
        .map(|(_, bytes)| bytes.len() as u64)
        .sum();
    // Files of epoch 0 open with a key the chain link leads to, which has to
    // be read beside them.
    let mut oldest = hand.clone();
    for epoch in (0..3).cycle().take(40) {
        junk_entry(&mut hand, 0, epoch);
        junk_entry(&mut oldest, 0, 0);
    }
    for limits in [
        Limits {
            log_files: log + 4,
            ..Limits::default()
        },
        Limits {
            bytes: size + size / 4,
            ..Limits::default()
        },
    ] {
        drain(&anna, hand.files.clone(), &own, limits);
        drain(&anna, oldest.files.clone(), &own, limits);
    }
}

/// Removes what the refusals of the flooded `files` list until the store
/// opens, and checks that nothing of its `own` is among it.
fn drain(anna: &Member, mut files: PackFiles, own: &BTreeSet<FilePath>, limits: Limits) {
    let mut steps = 0;
    let store = loop {
        let refused = match open_within(anna, &files, limits) {
            Ok(store) => break store,
            Err(locked) => refusal(locked.error()).clone(),
        };
        let listed = flooded(&refused);
        assert!(!listed.unproven.is_empty(), "stuck after {steps} steps");
        assert!(listed.junk.is_empty(), "{listed:?}");
        assert!(listed.unproven.iter().all(|path| !own.contains(path)));
        remove_listed(&mut files, listed, &listed.unproven).unwrap();
        steps += 1;
    };
    assert!(steps > 1);
    assert_eq!(value(&store, "a"), "1");
    let left: BTreeSet<FilePath> = files.files().map(|(path, _)| path).collect();
    assert!(own.is_subset(&left));
}

#[test]
fn the_newest_chain_links_are_read_when_the_bytes_run_out() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    hand.rotate(&anna, &[&anna, &bert]);
    let log: u64 = hand
        .files
        .files()
        .filter(|(path, _)| matches!(path, FilePath::Log { .. }))
        .map(|(_, bytes)| bytes.len() as u64)
        .sum();
    let limits = Limits {
        bytes: log * 16 / 15 + 16,
        ..Limits::default()
    };
    // A log that would take every byte leaves room for the links.
    let mut loaded = load::Loaded::default();
    let full = Limits {
        bytes: log,
        ..Limits::default()
    };
    loaded.refresh(&hand.files, &full).unwrap();
    assert!(loaded.over);
    assert_eq!(loaded.links().len(), 2);

    // More junk at epoch 1 than the room the log leaves.
    for byte in 0..=limits.bytes / 16 / 3000 {
        let bytes = vec![u8::try_from(byte).unwrap(); 3000];
        let file = Hash::of(&bytes);
        hand.put(FilePath::Chain { epoch: 1, file }, &bytes);
    }
    let mut loaded = load::Loaded::default();
    loaded.refresh(&hand.files, &limits).unwrap();
    assert!(loaded.over);
    assert!(loaded.links().iter().any(|(epoch, _)| *epoch == 2));
}

#[test]
fn without_a_chain_link_no_older_entry_of_the_store_is_listed() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    hand.rotate(&anna, &[&anna, &bert]);
    let links: Vec<FilePath> = hand
        .files
        .files()
        .map(|(path, _)| path)
        .filter(|path| matches!(path, FilePath::Chain { .. }))
        .collect();
    for path in &links {
        hand.files.remove(path).unwrap();
    }
    let old: Vec<FilePath> = hand
        .files
        .files()
        .map(|(path, _)| path)
        .filter(|path| matches!(path, FilePath::Keys { epoch: 0 | 1, .. }))
        .collect();
    for path in &old {
        hand.files.remove(path).unwrap();
    }
    let newer = junk_entry(&mut hand, 0, 7);
    let limits = Limits {
        log_files: hand.log.entries().len(),
        ..Limits::default()
    };
    // The newest rotation falls to the limit, so nothing held opens a file.
    let refused = why(open_within(&bert, &hand.files, limits));
    assert_eq!(flooded(&refused).unproven, [newer]);
    assert!(flooded(&refused).junk.is_empty());

    // Without any keys, nothing that might be somebody's is listed.
    let stranger = Member::new("Stranger");
    let refused = why(open_within(&stranger, &hand.files, limits));
    assert!(flooded(&refused).is_empty());
}

#[test]
fn chain_links_are_read_from_the_newest_epoch_down_and_junk_ones_are_listed() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    hand.rotate(&anna, &[&anna, &bert]);
    let link = |hand: &mut Hand, epoch: u64, byte: u8| {
        let bytes = serde_json::to_vec(&ChainLink {
            epoch,
            prev_names: Bytes(vec![byte; 60]),
            prev_data: Bytes(vec![byte; 60]),
        })
        .unwrap();
        let file = Hash::of(&bytes);
        hand.put(FilePath::Chain { epoch, file }, &bytes)
    };
    let zero = link(&mut hand, 0, 1);
    let other = link(&mut hand, 1, 2);
    let unnamed = link(&mut hand, 9, 3);
    let file = Hash::of(b"none");
    let none = hand.put(FilePath::Chain { epoch: 2, file }, b"none");
    let store = anna.open_new(hand.files.clone()).unwrap();
    let listed = &store.report().removable;
    assert_eq!(
        BTreeSet::from_iter(listed.junk.iter().copied()),
        BTreeSet::from([zero, none])
    );
    assert_eq!(listed.unproven, [other], "{unnamed} says nothing");
    assert_eq!(store.view().access, Access::Writable);

    let limits = Limits {
        chain_files: 4,
        ..Limits::default()
    };
    let refused = why(open_within(&anna, &hand.files, limits));
    let listed = flooded(&refused);
    assert_eq!(
        (&listed.junk[..], &listed.unproven[..]),
        (&[none][..], &[other][..])
    );
}

#[test]
fn the_memory_survives_as_json_and_refuses_a_newer_format() {
    let (anna, _, hand, _) = shared();
    let mut store = anna.open_new(hand.files).unwrap();
    write(&mut store, &secret("b", "2"));
    let Remembered::Files(memory) = store.remembered() else {
        panic!("a file store answers its memory");
    };
    let json = memory.to_json().unwrap();
    assert_eq!(Memory::from_json(&json).unwrap(), *memory);
    let newer = String::from_utf8(json)
        .unwrap()
        .replace("{\"format\":1,", "{\"format\":2,");
    assert!(Memory::from_json(newer.as_bytes()).is_err());
}
