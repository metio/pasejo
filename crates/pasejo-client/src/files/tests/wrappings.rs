// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Which wrappings an opening tries, what it remembers of them, and the
//! forks that only show once a second wrapping of an epoch is tried.

use std::collections::{BTreeSet, HashSet};

use pasejo_protocol::filestore::names::FilePath;

use super::*;

type Opened = Result<FileStore<PackFiles>, Box<Locked<PackFiles>>>;

/// The bytes of `path` in a file that says they are of `epoch`.
fn copy_to(hand: &mut Hand, path: &FilePath, epoch: u64) -> FilePath {
    let bytes = hand.files.read(path).unwrap().unwrap();
    let FilePath::Keys { device, file, .. } = *path else {
        panic!("{path} is no wrapping");
    };
    hand.put(
        FilePath::Keys {
            epoch,
            device,
            file,
        },
        &bytes,
    )
}

/// A recipient whose stanza makes an identity of the same type fail.
struct Broken;

impl age::Recipient for Broken {
    fn wrap_file_key(
        &self,
        _: &FileKey,
    ) -> Result<(Vec<Stanza>, HashSet<String>), age::EncryptError> {
        let stanza = Stanza {
            tag: "mlkem768x25519".into(),
            args: vec!["AAAA".into()],
            body: vec![0; 32],
        };
        Ok((vec![stanza], HashSet::new()))
    }
}

pub(super) fn broken_wrapping(hand: &mut Hand, epoch: u64, member: &Member) -> FilePath {
    let keys = EpochKeys::generate();
    let bytes = wrap_age(hand.ids.store, epoch, &keys, &Broken).unwrap();
    let file = Hash::of(&bytes);
    hand.put(
        FilePath::Keys {
            epoch,
            device: member.device.id,
            file,
        },
        &bytes,
    )
}

/// Made-up keys wrapped for `member`, who opens them.
fn false_keys(hand: &mut Hand, epoch: u64, member: &Member) -> FilePath {
    let keys = EpochKeys::generate();
    hand.wrap(epoch, &keys, member.device.id, &member.device.recipient)
}

fn remembered(opened: &Opened) -> Option<Memory> {
    match opened {
        Ok(store) => Some(store.memory()),
        Err(locked) => locked.remembered(),
    }
}

/// A rotated store, and what Bert remembered of it before the rotation.
pub(super) fn rotated() -> (Member, Member, Hand, FilePath, Memory) {
    let (anna, bert, mut hand, _) = shared();
    let memory = bert.open_new(hand.files.clone()).unwrap().memory();
    hand.rotate(&anna, &[&anna]);
    let real = hand.wrap_current(&bert);
    (anna, bert, hand, real, memory)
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
    let (_, bert, mut hand, real, memory) = rotated();
    // Bert's wrapping may still be on its way.
    let bytes = hand.files.read(&real).unwrap().unwrap();
    hand.files.remove(&real).unwrap();
    let junk: BTreeSet<FilePath> = (0..3).map(|_| junk_wrapping(&mut hand, 1, &bert)).collect();
    let (asked, opened) = counted(&bert, &hand.files, known(memory));
    assert_eq!(asked, 4, "one that opens and three that do not");
    let store = opened.unwrap();
    assert!(matches!(&blocks(&store)[..], [Block::UnseenRotation(_)]));
    let memory = store.memory();
    let recipient = bert.device.recipient.clone();
    for path in &junk {
        let recipient = recipient.clone();
        let outcome = WrappingOutcome::NoMatch { recipient };
        assert_eq!(memory.wrappings.get(path), Some(&outcome));
    }
    let listed = store.report().removable.junk.iter().copied();
    assert_eq!(listed.collect::<BTreeSet<_>>(), junk);

    let (asked, _) = counted(&bert, &hand.files, known(memory.clone()));
    assert_eq!(asked, 1);
    hand.put(real, &bytes);
    let gone = junk.first().unwrap();
    hand.files.remove(gone).unwrap();
    let (asked, opened) = counted(&bert, &hand.files, known(memory));
    assert_eq!(asked, 2);
    let store = opened.unwrap();
    assert_eq!(store.view().access, Access::Writable);
    let memory = store.memory();
    assert_eq!(memory.wrappings.get(&real), Some(&WrappingOutcome::Opens));
    assert!(!memory.wrappings.contains_key(gone));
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

/// An identity that fails the first time it is asked, as after a touch that
/// did not come.
struct MissedOnce {
    inner: age::pq::Identity,
    missed: Cell<bool>,
}

impl age::Identity for MissedOnce {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.inner.unwrap_stanza(stanza)
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        if self.missed.replace(true) {
            self.inner.unwrap_stanzas(stanzas)
        } else {
            Some(Err(age::DecryptError::KeyDecryptionFailed))
        }
    }
}

#[test]
fn a_missed_touch_is_no_lost_entry() {
    let (_, bert, mut hand, real, _) = rotated();
    let memory = bert.open_new(hand.files.clone()).unwrap().memory();
    assert_eq!(memory.wrappings.get(&real), Some(&WrappingOutcome::Opens));
    let missing = |files: &PackFiles, limits: Limits, complete: bool, absent: bool| {
        let mut list: Vec<Box<dyn age::Identity>> = vec![Box::new(MissedOnce {
            inner: bert.identity.clone(),
            missed: Cell::new(false),
        })];
        if absent {
            list = Member::new("Key").identities();
        }
        Found::new(files.clone(), known(memory.clone()))
            .unwrap()
            .within(limits)
            .read(bert.seat())
            .unwrap()
            .unlock(&Identities {
                list: &list,
                complete,
            })
            .unwrap_err()
    };
    let locked = missing(&hand.files, Limits::default(), true, false);
    assert!(
        matches!(locked.error(), Error::Protocol(_)),
        "{}",
        locked.error()
    );
    assert!(locked.heads().is_empty());
    assert!(locked.removable().is_empty());
    let again = locked.remembered().unwrap();
    assert_eq!(again.wrappings, memory.wrappings);
    let store = bert.open(hand.files.clone(), known(again)).unwrap();
    assert_eq!(store.view().access, Access::Writable);

    let locked = missing(&hand.files, Limits::default(), false, true);
    let refused = refusal(locked.error());
    assert_eq!(refused, &Refusal::MissingKeys { epoch: Some(1) });
    assert!(locked.heads().is_empty());

    // Nor does a store over a limit list what the missing keys would open.
    for _ in 0..30 {
        junk_entry(&mut hand, 9, 1);
    }
    let limits = Limits {
        log_files: 20,
        ..Limits::default()
    };
    let locked = missing(&hand.files, limits, true, false);
    assert!(matches!(locked.error(), Error::Protocol(_)));
    assert!(locked.removable().is_empty());
}

#[test]
fn an_absent_identity_lists_no_wrapping_even_when_the_tries_run_out() {
    let (_, bert, mut hand, real, _) = rotated();
    for _ in 0..4 {
        junk_wrapping(&mut hand, 1, &bert);
    }
    let absent = Member::new("Key").identities();
    for (complete, expected) in [(false, 0), (true, 2)] {
        let locked = Found::new(hand.files.clone(), FIRST_USE)
            .unwrap()
            .within(Limits {
                tries: 2,
                ..Limits::default()
            })
            .read(bert.seat())
            .unwrap()
            .unlock(&Identities {
                list: &absent,
                complete,
            })
            .unwrap_err();
        match refusal(locked.error()) {
            Refusal::MissingKeys { epoch: None } => assert_eq!(expected, 0),
            Refusal::TooManyWrappings(listed) => assert_eq!(listed.junk.len(), expected),
            other => panic!("{other}, with {real} present"),
        }
    }
}

#[test]
fn what_failed_or_gave_false_keys_is_listed_only_with_every_identity_present() {
    let (_, bert, mut hand, real, _) = rotated();
    hand.files.remove(&real).unwrap();
    let planted = BTreeSet::from([
        broken_wrapping(&mut hand, 1, &bert),
        false_keys(&mut hand, 1, &bert),
    ]);
    for complete in [false, true] {
        let store = Found::new(hand.files.clone(), FIRST_USE)
            .unwrap()
            .read(bert.seat())
            .unwrap()
            .unlock(&Identities {
                list: &bert.identities(),
                complete,
            })
            .unwrap();
        let listed = &store.report().removable;
        assert!(listed.junk.is_empty());
        let wrappings: BTreeSet<FilePath> = listed
            .unproven
            .iter()
            .filter(|path| matches!(path, FilePath::Keys { .. }))
            .copied()
            .collect();
        if complete {
            assert_eq!(wrappings, planted);
        } else {
            assert!(wrappings.is_empty(), "{wrappings:?}");
        }
    }
}

#[test]
fn a_wrapping_of_an_epoch_no_log_file_names_is_not_tried() {
    let (anna, bert, mut hand, memory) = shared();
    hand.prepare_rotation(&[&anna, &bert]);
    for epoch in 2..40 {
        false_keys(&mut hand, epoch, &anna);
    }
    let (asked, opened) = counted(&anna, &hand.files, known(memory));
    assert_eq!(asked, 1);
    let store = opened.unwrap();
    assert!(store.report().ahead.is_empty());
    assert!(store.report().removable.is_empty());
    assert_eq!(store.view().access, Access::Writable);
    assert_eq!(counted(&anna, &hand.files, FIRST_USE).0, 1);
}

#[test]
fn keys_the_log_does_not_commit_to_are_tried_again_once_its_files_change() {
    let (anna, _, mut hand, memory) = shared();
    let early = false_keys(&mut hand, 1, &anna);
    let uncommitted = false_keys(&mut hand, 0, &anna);
    junk_entry(&mut hand, 9, 0);
    junk_entry(&mut hand, 9, 1);
    let (asked, opened) = counted(&anna, &hand.files, known(memory));
    assert_eq!(asked, 3);
    let store = opened.unwrap();
    assert_eq!(store.report().ahead, [1]);
    let memory = store.memory();
    let outcome = |path| memory.wrappings.get(path);
    assert_eq!(outcome(&early), Some(&WrappingOutcome::Early { epoch: 1 }));
    assert_eq!(outcome(&uncommitted), Some(&WrappingOutcome::Uncommitted));
    // Keys of an epoch ahead of the log alone keep nobody from writing.
    let mut settled = store.clone();
    settled.set_aside(&store.report().unread);
    assert_eq!(settled.report().ahead, [1]);
    assert_eq!(settled.view().access, Access::Writable);
    write(&mut settled, &secret("b", "2"));
    let listed = |store: &FileStore<PackFiles>| {
        let wrappings = store.report().removable.unproven.iter().copied();
        wrappings
            .filter(|path| matches!(path, FilePath::Keys { .. }))
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(listed(&store), BTreeSet::from([early, uncommitted]));

    let (asked, opened) = counted(&anna, &hand.files, known(memory.clone()));
    assert_eq!(asked, 1, "the files are the same");
    let again = opened.unwrap();
    assert_eq!(listed(&again), BTreeSet::from([early, uncommitted]));
    assert_eq!(again.memory().wrappings, memory.wrappings);

    junk_entry(&mut hand, 9, 7);
    let (asked, opened) = counted(&anna, &hand.files, known(memory));
    assert_eq!(asked, 3, "another file may be sealed under them");
    opened.unwrap();
}

/// Two admins who saw Carla expelled, each with a rotation of their own,
/// wrapped for everybody: the store before, and both after.
struct TwoRotations {
    anna: Member,
    dora: Member,
    bert: Member,
    before: Hand,
    ours: Hand,
    theirs: Hand,
}

fn two_rotations() -> TwoRotations {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let mut before = Hand::of(&store);
    let dora = before.add(&anna, StoreRoleChange::Admin);
    let bert = before.add(&anna, StoreRoleChange::Writer);
    let carla = before.add(&anna, StoreRoleChange::Writer);
    before.expel(&anna, &carla);
    let (mut ours, mut theirs) = (before.clone(), before.clone());
    ours.rotate(&anna, &[&anna, &dora, &bert]);
    theirs.rotate(&dora, &[&anna, &dora, &bert]);
    TwoRotations {
        anna,
        dora,
        bert,
        before,
        ours,
        theirs,
    }
}

/// Opens `files` three times in a row and checks that the other branch is
/// seen each time and nothing is written.
fn sees_the_fork(member: &Member, files: &PackFiles, memory: Option<Memory>) {
    let mut memory = memory;
    for round in 0..3 {
        let opening = memory.clone().map_or(FIRST_USE, known);
        let pinned_branch = match member.open(files.clone(), opening) {
            Ok(mut store) => {
                assert!(blocks(&store).contains(&Block::ForeignBranch), "{round}");
                let error = store.commit(&secret("b", "2"), &[]).unwrap_err();
                assert_eq!(refusal(&error), &Refusal::ForeignBranch);
                Some(store.memory())
            }
            Err(locked) => {
                let refused = refusal(locked.error());
                assert!(
                    matches!(refused, Refusal::Forked(heads) if heads.len() == 2),
                    "{round}: {refused}"
                );
                locked.remembered()
            }
        };
        memory = pinned_branch;
    }
}

#[test]
fn two_rotations_of_one_epoch_are_a_fork_for_everybody_at_every_opening() {
    let two = two_rotations();
    let remember =
        |member: &Member, hand: &Hand| Some(member.open_new(hand.files.clone()).unwrap().memory());
    for files in [
        two.ours.files.unite(&two.theirs.files).unwrap(),
        two.theirs.files.unite(&two.ours.files).unwrap(),
    ] {
        sees_the_fork(&two.anna, &files, remember(&two.anna, &two.ours));
        sees_the_fork(&two.dora, &files, remember(&two.dora, &two.theirs));
        sees_the_fork(&two.bert, &files, remember(&two.bert, &two.before));
        sees_the_fork(&two.bert, &files, None);

        // Neither the other rotation nor its chain link is proven junk.
        let store = two
            .anna
            .open(files, known(remember(&two.anna, &two.ours).unwrap()))
            .unwrap();
        assert!(store.report().removable.is_empty());
    }
}

#[test]
fn a_rotation_whose_keys_did_not_arrive_stops_writing_beside_another_one() {
    let two = two_rotations();
    let mut files = two.ours.files.unite(&two.theirs.files).unwrap();
    let missing: Vec<FilePath> = two
        .theirs
        .files
        .files()
        .map(|(path, _)| path)
        .filter(|path| {
            matches!(path, FilePath::Keys { epoch: 1, device, .. } if *device == two.bert.device.id)
        })
        .collect();
    assert_eq!(missing.len(), 1);
    files.remove(&missing[0]).unwrap();
    let before = two.bert.open_new(two.before.files.clone()).unwrap();
    for mut opening in [FIRST_USE, known(before.memory())] {
        for _ in 0..3 {
            let mut store = two.bert.open(files.clone(), opening).unwrap();
            assert!(
                matches!(&blocks(&store)[..], [Block::UnseenRotation(files)] if files.len() == 1)
            );
            assert!(store.commit(&secret("b", "2"), &[]).is_err());
            let listed = &store.report().removable;
            assert!(listed.junk.is_empty(), "{listed:?}");
            assert_eq!(listed.unproven.len(), 2, "the entry and its chain link");
            opening = known(store.memory());
        }
    }
}

#[test]
fn a_late_rotation_of_an_older_epoch_is_a_fork() {
    let mut two = two_rotations();
    two.ours
        .rotate(&two.anna, &[&two.anna, &two.dora, &two.bert]);
    let memory = two.bert.open_new(two.ours.files.clone()).unwrap().memory();
    for files in [
        two.ours.files.unite(&two.theirs.files).unwrap(),
        two.theirs.files.unite(&two.ours.files).unwrap(),
    ] {
        sees_the_fork(&two.bert, &files, Some(memory.clone()));
        sees_the_fork(&two.bert, &files, None);
    }
}

#[test]
fn a_foreign_rotation_shows_when_its_wrapping_arrived_before_its_entry() {
    let two = two_rotations();
    let mut early = two.ours.clone();
    let mut entry = None;
    for (path, bytes) in two.theirs.files.files() {
        if two.before.files.read(&path).unwrap().is_some() {
            continue;
        }
        if matches!(path, FilePath::Log { .. }) {
            entry = Some((path, bytes.clone()));
        } else {
            early.put(path, &bytes);
        }
    }
    junk_entry(&mut early, 9, 1);
    let store = two.bert.open_new(early.files.clone()).unwrap();
    let memory = store.memory();
    assert!(
        memory
            .wrappings
            .values()
            .any(|outcome| *outcome == WrappingOutcome::Uncommitted)
    );
    let (path, bytes) = entry.unwrap();
    early.put(path, &bytes);
    sees_the_fork(&two.bert, &early.files, Some(memory));
}

#[test]
fn keys_for_an_epoch_nobody_reached_hide_no_rotation() {
    let (_, bert, mut hand, real, memory) = rotated();
    false_keys(&mut hand, 999, &bert);
    junk_entry(&mut hand, 9, 999);
    for opening in [FIRST_USE, known(memory)] {
        let store = bert.open(hand.files.clone(), opening).unwrap();
        assert_eq!(store.log().head(), hand.log.head());
        assert!(!store.report().removable.unproven.contains(&real));
        let (asked, opened) = counted(&bert, &hand.files, known(store.memory()));
        assert_eq!(asked, 1);
        assert_eq!(opened.unwrap().log().head(), hand.log.head());
    }
}

/// Opens `hand` until the newest entry is reached, removing what a refusal
/// lists, and answers how many openings and removals that took.
fn reaches_the_rotation(
    bert: &Member,
    hand: &Hand,
    real: &FilePath,
    memory: Option<Memory>,
) -> (usize, usize) {
    let mut files = hand.files.clone();
    let mut memory = memory;
    let (mut openings, mut removals) = (0, 0);
    loop {
        openings += 1;
        assert!(openings < 9, "the rotation stays out of reach");
        let opening = memory.clone().map_or(FIRST_USE, known);
        let opened = bert.open(files.clone(), opening);
        memory = remembered(&opened).or(memory);
        let listed = match &opened {
            Ok(store) => store.report().removable.clone(),
            Err(locked) => match refusal(locked.error()) {
                Refusal::TooManyWrappings(listed) => listed.clone(),
                other => panic!("{other}"),
            },
        };
        let wrappings: Vec<FilePath> = listed
            .junk
            .iter()
            .chain(&listed.unproven)
            .filter(|path| matches!(path, FilePath::Keys { .. }))
            .copied()
            .collect();
        assert!(!wrappings.contains(real));
        match opened {
            Ok(store) if store.log().head() == hand.log.head() => return (openings, removals),
            // An open store reaches the others by itself when it remembers
            // what it tried, which a failing identity prevents.
            Ok(_) if openings == 1 => {}
            _ => {
                removals += 1;
                assert!(remove_listed(&mut files, &listed, &wrappings).unwrap() > 0);
            }
        }
    }
}

/// Keys wrapped for `member` with a log file they open: a copy of the
/// store's first entry.
fn planted_pair(hand: &mut Hand, epoch: u64, member: &Member) -> FilePath {
    let keys = EpochKeys::generate();
    let envelope = hand.log.entries()[0].clone();
    let bytes = sealed::seal(hand.ids, epoch, &keys, &envelope).unwrap();
    let file = Hash::of(&bytes);
    hand.put(FilePath::Log { seq: 0, file }, &bytes);
    hand.wrap(epoch, &keys, member.device.id, &member.device.recipient)
}

#[test]
fn keys_that_open_only_a_planted_file_are_remembered_and_listed() {
    let (_, bert, mut hand, real, memory) = rotated();
    let planted: BTreeSet<FilePath> = (0..24).map(|_| planted_pair(&mut hand, 1, &bert)).collect();
    let mut memory = memory;
    for opening in 1.. {
        assert!(opening <= 7, "four wrappings of an epoch at a time");
        let store = bert.open(hand.files.clone(), known(memory)).unwrap();
        memory = store.memory();
        let wrappings: BTreeSet<FilePath> = store
            .report()
            .removable
            .unproven
            .iter()
            .filter(|path| matches!(path, FilePath::Keys { .. }))
            .copied()
            .collect();
        assert!(!wrappings.is_empty() || memory.wrappings.contains_key(&real));
        assert!(wrappings.is_subset(&planted));
        if store.log().head() == hand.log.head() {
            break;
        }
    }

    // A new device cannot remember, so it needs the list, and gets it
    // although its log stays shut.
    for epoch in 2..18 {
        planted_pair(&mut hand, epoch, &bert);
    }
    for path in &planted {
        hand.files.remove(path).unwrap();
    }
    assert_eq!(
        reaches_the_rotation(&bert, &hand, &real, None),
        (2, 1),
        "one removal"
    );
}

#[test]
fn copies_of_the_real_wrapping_under_other_epochs_keep_nobody_out() {
    for named in [false, true] {
        let (_, bert, mut hand, real, memory) = rotated();
        for epoch in 2..18 {
            copy_to(&mut hand, &real, epoch);
            if named {
                junk_entry(&mut hand, 9, epoch);
            }
        }
        let known = reaches_the_rotation(&bert, &hand, &real, Some(memory));
        let new = reaches_the_rotation(&bert, &hand, &real, None);
        if named {
            assert_eq!((known, new), ((2, 0), (2, 1)));
        } else {
            assert_eq!((known, new), ((1, 0), (1, 0)));
        }
    }
}

#[test]
fn made_up_keys_and_malformed_wrappings_are_listed_and_keep_nobody_out() {
    for (plant, count, known, new) in [
        (
            false_keys as fn(&mut Hand, u64, &Member) -> FilePath,
            20,
            (2, 0),
            (2, 1),
        ),
        (broken_wrapping, 16, (3, 1), (2, 1)),
    ] {
        let (_, bert, mut hand, real, memory) = rotated();
        for epoch in 2..2 + count {
            plant(&mut hand, epoch, &bert);
            junk_entry(&mut hand, 9, epoch);
        }
        let tries = reaches_the_rotation(&bert, &hand, &real, Some(memory));
        assert_eq!(tries, known, "a device that knows the store");
        let tries = reaches_the_rotation(&bert, &hand, &real, None);
        assert_eq!(tries, new, "a new device");
    }
}

#[test]
fn damaged_wrappings_take_a_place_and_are_listed() {
    let (_, bert, hand, real, memory) = rotated();
    let root = tempfile::tempdir().unwrap();
    let mut directory = lay_out(&hand.files, root.path());
    let damaged: Vec<FilePath> = (0..8)
        .map(|byte| FilePath::Keys {
            epoch: 1,
            device: bert.device.id,
            file: Hash([0xf8 + byte; 32]),
        })
        .collect();
    for path in &damaged {
        std::fs::write(root.path().join(path.to_string()), b"damaged").unwrap();
    }
    let mut reached = false;
    for _ in 0..3 {
        let opening = known(memory.clone());
        let store = bert
            .open(Directory::open(root.path()).unwrap(), opening)
            .unwrap();
        reached = store.log().head() == hand.log.head();
        if reached {
            break;
        }
        let listed = &store.report().removable;
        assert!(!listed.junk.contains(&real));
        assert!(remove_listed(&mut directory, listed, &listed.junk).unwrap() > 0);
    }
    assert!(reached);
}

#[test]
fn the_tries_of_one_opening_are_limited_and_only_what_was_confirmed_goes() {
    let (_, bert, mut hand, real, _) = rotated();
    hand.files.remove(&real).unwrap();
    for _ in 0..6 {
        junk_wrapping(&mut hand, 1, &bert);
    }
    let locked = Found::new(hand.files.clone(), FIRST_USE)
        .unwrap()
        .within(Limits {
            tries: 4,
            ..Limits::default()
        })
        .read(bert.seat())
        .unwrap()
        .unlock(&Identities {
            list: &bert.identities(),
            complete: true,
        })
        .unwrap_err();
    let refused = refusal(locked.error()).clone();
    let Refusal::TooManyWrappings(listed) = &refused else {
        panic!("{refused}");
    };
    let files = &listed.junk;
    assert_eq!((files.len(), listed.unproven.len()), (4, 0));
    let mut pack = hand.files.clone();
    let real = hand.wrap_current(&bert);
    let confirmed = [files[0], files[1], real];
    assert_eq!(remove_listed(&mut pack, listed, &confirmed).unwrap(), 2);
    assert_eq!(pack.read(&files[0]).unwrap(), None);
    assert!(pack.read(&files[2]).unwrap().is_some());
}
