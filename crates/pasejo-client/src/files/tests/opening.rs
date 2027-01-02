// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Opening a store: keys, pins, forks and limits.

use std::collections::BTreeSet;

use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::log::Body;

use super::*;
use crate::opened::Remembered;

/// A founded store with one secret and a second person in it.
fn shared() -> (Member, Member, Hand, Memory) {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let mut hand = Hand::of(&store);
    let bert = hand.add(&anna, StoreRoleChange::Writer);
    let memory = anna.open_new(hand.files.clone()).unwrap().memory();
    (anna, bert, hand, memory)
}

/// Opens `files` with an identity that counts its unwraps.
fn counted(
    member: &Member,
    files: &PackFiles,
    opening: Opening,
) -> (usize, Result<FileStore<PackFiles>, Box<Locked<PackFiles>>>) {
    let asked = Rc::new(Cell::new(0));
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(Counting {
        inner: member.identity.clone(),
        asked: Rc::clone(&asked),
    })];
    let opened = Found::new(files.clone(), opening)
        .unwrap()
        .read(member.seat())
        .unwrap()
        .unlock(&Identities {
            list: &identities,
            complete: true,
        });
    (asked.get(), opened)
}

/// A wrapping for nobody in particular in a file named for `member`.
fn junk_wrapping(hand: &mut Hand, epoch: u64, member: &Member) -> FilePath {
    let stranger = Member::new("Stranger").device.recipient;
    hand.wrap(epoch, &EpochKeys::generate(), member.device.id, &stranger)
}

fn hash_of(path: &FilePath) -> Hash {
    match path {
        FilePath::Keys { file, .. }
        | FilePath::Log { file, .. }
        | FilePath::Index { file, .. }
        | FilePath::Chain { file, .. } => *file,
        other => panic!("{other} carries no hash here"),
    }
}

#[test]
fn a_rotated_store_opens_with_one_unwrap_from_the_second_opening_on() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna, &bert]);
    hand.rotate(&anna, &[&anna, &bert]);
    let (asked, opened) = counted(&bert, &hand.files, FIRST_USE);
    assert_eq!(asked, 1, "the newest keys lead to all others");
    let store = opened.unwrap();
    assert_eq!(value(&store, "a"), "1");
    for _ in 0..3 {
        junk_wrapping(&mut hand, 2, &bert);
    }
    let (asked, opened) = counted(&bert, &hand.files, known(store.memory()));
    assert_eq!(asked, 1, "the wrapping that opened comes first");
    opened.unwrap();
}

#[test]
fn a_wrapping_for_somebody_else_is_tried_once() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna]);
    let keys = hand.keys[1].clone();
    let junk: BTreeSet<Hash> = (0..3)
        .map(|_| hash_of(&junk_wrapping(&mut hand, 1, &bert)))
        .collect();
    hand.wrap(1, &keys, bert.device.id, &bert.device.recipient);
    let store = bert.open_new(hand.files.clone()).unwrap();
    let memory = store.memory();
    for (file, outcome) in &memory.wrappings {
        let recipient = bert.device.recipient.clone();
        let expected = if junk.contains(file) {
            WrappingOutcome::NoMatch { recipient }
        } else {
            WrappingOutcome::Opens
        };
        assert_eq!(outcome, &expected);
    }
    // A wrapping of the epoch the device knows nothing of any more.
    let gone = junk.iter().next().unwrap();
    if memory.wrappings.contains_key(gone) {
        let path = FilePath::Keys {
            epoch: 1,
            device: bert.device.id,
            file: *gone,
        };
        hand.files.remove(&path).unwrap();
        let store = bert.open(hand.files.clone(), known(memory)).unwrap();
        assert!(!store.memory().wrappings.contains_key(gone));
    }
}

#[test]
fn an_absent_or_failing_identity_teaches_nothing() {
    let (anna, _, hand, memory) = shared();
    let stranger = Member::new("Stranger");
    let attempts: [(Vec<Box<dyn age::Identity>>, bool); 2] = [
        (stranger.identities(), false),
        (vec![Box::new(Failing)], true),
    ];
    for (list, complete) in attempts {
        let mut forgetful = memory.clone();
        forgetful.wrappings.clear();
        let locked = Found::new(hand.files.clone(), known(forgetful))
            .unwrap()
            .read(anna.seat())
            .unwrap()
            .unlock(&Identities {
                list: &list,
                complete,
            })
            .unwrap_err();
        let remembered = locked.remembered().unwrap();
        assert!(remembered.wrappings.is_empty());
        if complete {
            assert!(
                matches!(locked.error(), Error::Protocol(_)),
                "the plugin's error comes through: {}",
                locked.error()
            );
        } else {
            let refused = refusal(locked.error());
            assert_eq!(refused, &Refusal::MissingKeys { epoch: None });
        }
    }
    // All identities were there, so the wrapping is for somebody else.
    let mut forgetful = memory;
    forgetful.wrappings.clear();
    let locked = Found::new(hand.files, known(forgetful))
        .unwrap()
        .read(anna.seat())
        .unwrap()
        .unlock(&Identities {
            list: &stranger.identities(),
            complete: true,
        })
        .unwrap_err();
    assert_eq!(locked.remembered().unwrap().wrappings.len(), 1);
}

#[test]
fn keys_the_log_does_not_commit_to_are_remembered_and_open_nothing() {
    let (anna, _, mut hand, memory) = shared();
    let recipient = anna.device.recipient.clone();
    let false_keys = EpochKeys::generate();
    // The store's real keys come first, and then a later epoch it lacks.
    let early = hand.wrap(1, &false_keys, anna.device.id, &recipient);
    let store = anna.open(hand.files.clone(), known(memory)).unwrap();
    assert_eq!(store.report().ahead, [1]);
    assert_eq!(store.view().access, Access::Writable);
    let memory = store.memory();
    let outcome = &memory.wrappings[&hash_of(&early)];
    assert_eq!(outcome, &WrappingOutcome::Early { epoch: 1 });
    let (asked, opened) = counted(&anna, &hand.files, known(memory));
    assert_eq!(asked, 1);
    let memory = opened.unwrap().memory();

    // Once the epoch exists, the keys turn out to be others.
    hand.rotate(&anna, &[&anna]);
    let store = anna.open(hand.files.clone(), known(memory)).unwrap();
    let outcome = store.memory().wrappings.get(&hash_of(&early)).cloned();
    assert_ne!(outcome, Some(WrappingOutcome::Opens));
    assert_eq!(value(&store, "a"), "1");
}

#[test]
fn the_tries_of_one_opening_are_limited_and_the_junk_can_be_removed() {
    let (anna, bert, mut hand, _) = shared();
    hand.rotate(&anna, &[&anna]);
    for _ in 0..6 {
        junk_wrapping(&mut hand, 1, &bert);
    }
    let sealed = Found::new(hand.files.clone(), FIRST_USE)
        .unwrap()
        .within(Limits {
            tries: 4,
            ..Limits::default()
        })
        .read(bert.seat())
        .unwrap();
    let locked = sealed
        .unlock(&Identities {
            list: &bert.identities(),
            complete: true,
        })
        .unwrap_err();
    let refused = refusal(locked.error()).clone();
    let Refusal::TooManyWrappings(files) = &refused else {
        panic!("{refused}");
    };
    assert_eq!(files.len(), 4);
    let mut pack = hand.files.clone();
    let real = hand.wrap_current(&bert);
    let confirmed = [files[0], files[1], real];
    assert_eq!(remove_listed(&mut pack, &refused, &confirmed).unwrap(), 2);
    assert_eq!(pack.read(&files[0]).unwrap(), None);
    assert!(pack.read(&files[2]).unwrap().is_some());
}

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
fn junk_that_claims_an_epoch_the_log_has_blocks_nothing() {
    let (anna, _, mut hand, memory) = shared();
    let other = Member::new("Stranger").found();
    let envelope = &other.log().entries()[0];
    for epoch in [0, 1] {
        let bytes = sealed::seal(hand.ids, epoch, &EpochKeys::generate(), envelope).unwrap();
        let file = Hash::of(&bytes);
        hand.put(FilePath::Log { seq: 9, file }, &bytes);
        let store = anna
            .open(hand.files.clone(), known(memory.clone()))
            .unwrap();
        if epoch == 0 {
            assert_eq!(store.view().access, Access::Writable);
            assert!(store.report().unread.is_empty());
        } else {
            assert!(matches!(blocks(&store)[..], [Block::UnseenRotation(_)]));
        }
    }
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
    let (anna, _, ours, theirs) = forked();
    let mut memory = anna.open_new(ours.files).unwrap().memory();
    memory
        .wrappings
        .insert(Hash([5; 32]), WrappingOutcome::Uncommitted);
    let mut locked = anna.open(theirs.files.clone(), known(memory)).unwrap_err();
    assert!(matches!(
        refusal(locked.error()),
        Refusal::PinGone { heads, .. } if heads.len() == 1
    ));
    let head = locked.heads()[0];
    assert!(
        !locked
            .describe(&head)
            .unwrap_or_default()
            .iter()
            .any(|entry| { entry.kind == "org.genesis" })
    );
    let store = locked.settle(&head).unwrap();
    assert_eq!(store.log().head(), theirs.log.head());
    assert!(
        store
            .memory()
            .wrappings
            .values()
            .all(|outcome| *outcome == WrappingOutcome::Opens)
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
    let mut junk = BTreeSet::new();
    for byte in [1, 2] {
        let bytes = vec![byte; 9];
        let file = Hash::of(&bytes);
        junk.insert(hand.put(FilePath::Index { version: 1, file }, &bytes));
    }
    let tip = store.judged.index.get(&store.view().tips[0]).unwrap();
    let stranger = Member::new("Stranger");
    let envelope = pasejo_protocol::store::sign_index(
        &tip.payload,
        stranger.device.id,
        &*stranger.device.signer,
    )
    .unwrap();
    let bytes = serde_json::to_vec(&envelope).unwrap();
    let file = Hash::of(&bytes);
    hand.put(FilePath::Index { version: 1, file }, &bytes);
    let refused = why(open(&hand.files));
    let Refusal::TooManyFiles(listed) = &refused else {
        panic!("{refused}");
    };
    assert!(
        listed.junk.iter().all(|path| junk.contains(path)),
        "{listed:?}"
    );
    assert!(!listed.junk.is_empty());
    let count = hand.files.files().count();
    let removed = remove_listed(&mut hand.files, &refused, &listed.junk).unwrap();
    assert_eq!(hand.files.files().count(), count - removed);
    for path in &listed.unproven {
        assert!(hand.files.read(path).unwrap().is_some());
    }
    let store = open(&hand.files).unwrap();
    assert_eq!(value(&store, "a"), "1");

    // A store that is simply full has nothing to lose.
    let full = Found::new(hand.files, FIRST_USE)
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
    assert_eq!(
        why(full),
        Refusal::TooManyFiles(Removable {
            junk: junk
                .into_iter()
                .filter(|path| !listed.junk.contains(path))
                .collect(),
            unproven: listed.unproven.clone(),
        })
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
