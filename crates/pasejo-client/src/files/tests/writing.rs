// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Writing versions, alone and beside others.

use std::cell::Cell;

use pasejo_protocol::filestore::merge::NameConflict;
use pasejo_protocol::filestore::names::FilePath;

use super::*;
use crate::opened::ReadOnly;

/// Files whose calls fail from the one numbered `from` on, as when the
/// process or the disk goes away.
#[derive(Debug, Clone)]
pub(super) struct FailsFrom<F> {
    files: F,
    from: usize,
    calls: Cell<usize>,
}

impl<F> FailsFrom<F> {
    pub(super) const fn new(files: F, from: usize) -> Self {
        Self {
            files,
            from,
            calls: Cell::new(0),
        }
    }

    fn call(&self) -> Result<()> {
        let call = self.calls.get();
        self.calls.set(call + 1);
        if call < self.from {
            Ok(())
        } else {
            Err(Refusal::io("disk", &std::io::ErrorKind::StorageFull.into()))
        }
    }
}

impl<F: StoreFiles> StoreFiles for FailsFrom<F> {
    fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
        self.call()?;
        self.files.list(area, each)
    }

    fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>> {
        self.call()?;
        self.files.read(path)
    }

    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
        self.call()?;
        self.files.create(path, bytes)
    }

    fn remove(&mut self, path: &FilePath) -> Result<()> {
        self.call()?;
        self.files.remove(path)
    }
}

/// A store with two copies of it, which two people write apart.
fn two() -> (Member, Member, PackFiles) {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(
        &mut store,
        &secret("web/mail", "one\nurl: https://mail.example"),
    );
    write(&mut store, &hotp("bank", 5));
    let mut hand = Hand::of(&store);
    let bert = hand.add(&anna, StoreRoleChange::Writer);
    (anna, bert, hand.files)
}

/// Opens the union of two copies in both orders and checks that both show
/// the same.
fn united(member: &Member, a: &PackFiles, b: &PackFiles) -> FileStore<PackFiles> {
    let one = member.open_new(a.unite(b).unwrap()).unwrap();
    let other = member.open_new(b.unite(a).unwrap()).unwrap();
    assert_eq!(one.view(), other.view());
    assert_eq!(one.lookup().unwrap(), other.lookup().unwrap());
    for (first, second) in [(a, b), (b, a)] {
        let root = tempfile::tempdir().unwrap();
        lay_out(first, root.path());
        let directory = member.open_new(lay_out(second, root.path())).unwrap();
        assert_eq!(directory.view(), one.view());
    }
    one
}

#[test]
fn what_is_written_is_there_at_the_next_opening() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(
        &mut store,
        &secret("web/mail", "one\nurl: https://mail.example"),
    );
    write(
        &mut store,
        &secret("web/mail", "two\nurl: https://mail.example"),
    );
    let renamed = Changes {
        renames: vec![(Kind::Secret, "web/mail".into(), "mail".into())],
        ..Changes::default()
    };
    write(&mut store, &renamed);
    let again = anna
        .open(store.files().clone(), known(store.memory()))
        .unwrap();
    assert_eq!(again.view(), store.view());
    assert_eq!(value(&again, "mail"), "two\nurl: https://mail.example");
    let lookup = again.lookup().unwrap();
    assert!(lookup.incomplete.is_empty());
    assert!(lookup.plain.secrets["mail"].contains("https://mail.example"));
    assert_eq!(again.view().plain.secrets["mail"].version, 2);
}

/// The states a write may leave are the one before it and the one after,
/// and writing again completes it.
#[test]
fn a_write_that_stops_anywhere_happened_or_did_not() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("web/mail", "one"));
    let before = store.files().files().count();
    let changes = Changes {
        secrets: [
            ("web/mail".into(), Some("two".into())),
            ("web/news".into(), Some("new".into())),
        ]
        .into(),
        ..Changes::default()
    };
    let mut from = 0;
    loop {
        let files = FailsFrom::new(store.files().clone(), from);
        let mut failing = store.clone().moved_to(files);
        let result = failing.commit(&changes, &[]);
        let files = failing.files().files.clone();
        let mut after = anna.open(files, known(store.memory())).unwrap();
        if result.is_ok() {
            assert_eq!(value(&after, "web/mail"), "two");
            break;
        }
        assert_eq!(value(&after, "web/mail"), "one", "after {from} calls");
        assert_eq!(failing.view(), store.view());
        write(&mut after, &changes);
        assert_eq!(value(&after, "web/mail"), "two");
        assert_eq!(value(&after, "web/news"), "new");
        from += 1;
    }
    assert!(from > 6, "only {from} calls could fail");

    // With the clean-up working, a failed write leaves no file.
    struct NoIndex(PackFiles);
    impl StoreFiles for NoIndex {
        fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
            self.0.list(area, each)
        }
        fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>> {
            self.0.read(path)
        }
        fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
            if matches!(path, FilePath::Index { .. }) {
                return Err(Refusal::io(path, &std::io::ErrorKind::StorageFull.into()));
            }
            self.0.create(path, bytes)
        }
        fn remove(&mut self, path: &FilePath) -> Result<()> {
            self.0.remove(path)
        }
    }
    let mut failing = store.clone().moved_to(NoIndex(store.files().clone()));
    failing.commit(&changes, &[]).unwrap_err();
    assert_eq!(failing.files().0.files().count(), before);
}

#[test]
fn writes_of_two_devices_meet_in_one_view() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    write(&mut a, &secret("a", "1\nurl: https://a.example"));
    write(&mut b, &secret("b", "2\nurl: https://b.example"));
    let mut both = united(&anna, a.files(), b.files());
    assert_eq!(both.view().tips.len(), 2);
    assert!(both.view().conflicts.is_empty());
    let lookup = both.lookup().unwrap();
    assert!(lookup.incomplete.is_empty());
    for (name, url) in [("a", "https://a.example"), ("b", "https://b.example")] {
        assert!(lookup.plain.secrets[name].contains(url));
    }
    assert_eq!(write(&mut both, &secret("c", "3")), Committed::default());
    assert_eq!(both.view().tips.len(), 1);
    assert_eq!(value(&both, "a"), "1\nurl: https://a.example");
    assert_eq!(value(&both, "b"), "2\nurl: https://b.example");
    let lookup = both.lookup().unwrap();
    assert!(lookup.incomplete.is_empty());
    assert!(lookup.plain.secrets["b"].contains("https://b.example"));
}

#[test]
fn the_highest_counter_wins_and_the_next_write_keeps_it() {
    let (anna, bert, files) = two();
    for (ahead, behind) in [(9, 6), (6, 9)] {
        let mut a = anna.open_new(files.clone()).unwrap();
        let mut b = bert.open_new(files.clone()).unwrap();
        write(&mut a, &hotp("bank", ahead));
        write(&mut b, &hotp("bank", behind));
        let mut both = united(&anna, a.files(), b.files());
        assert_eq!(both.view().conflicts.len(), 1);
        assert_eq!(counter(&both, "bank"), 9);
        let committed = write(&mut both, &secret("other", "x"));
        assert_eq!(committed.settled, []);
        assert!(both.view().conflicts.is_empty());
        assert_eq!(counter(&both, "bank"), 9);
    }
}

#[test]
fn a_one_time_password_that_differs_otherwise_stays_a_conflict() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    write(&mut a, &hotp("bank", 6));
    let mut other = hotp("bank", 9);
    other.otp.get_mut("bank").unwrap().as_mut().unwrap().digits = 8;
    write(&mut b, &other);
    let mut both = united(&anna, a.files(), b.files());
    let shown = counter(&both, "bank");
    let settled = write(&mut both, &secret("other", "x")).settled;
    assert_eq!(settled.len(), 1);
    assert_eq!(counter(&both, "bank"), shown);
}

#[test]
fn the_commit_that_settles_a_conflict_names_the_version_of_the_other_value() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    write(&mut a, &secret("web/mail", "anna"));
    write(&mut b, &secret("web/mail", "bert"));
    let tips = [a.view().tips[0], b.view().tips[0]];
    let mut both = united(&anna, a.files(), b.files());
    let conflicts = both.view().conflicts.clone();
    let shown = value(&both, "web/mail");
    let settled = write(&mut both, &secret("other", "x")).settled;
    assert_eq!(settled, conflicts);
    let [
        NameConflict::Entry {
            name,
            other: Some(other),
            version,
            ..
        },
    ] = settled.as_slice()
    else {
        panic!("{settled:?}");
    };
    assert_eq!(name, "web/mail");
    assert!(tips.contains(version));
    let lost = both.object(other).unwrap().unwrap();
    let pasejo_protocol::store::ObjectPlain::Secret { ref secret } = lost else {
        panic!("{lost:?}");
    };
    assert_ne!(*secret, shown);
    assert!(["anna", "bert"].contains(&secret.as_str()));
}

#[test]
fn names_that_share_an_object_part_at_the_next_write() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    let renamed = Changes {
        renames: vec![(Kind::Secret, "web/mail".into(), "mail".into())],
        ..Changes::default()
    };
    write(&mut a, &renamed);
    write(&mut b, &secret("web/mail", "edited"));
    let mut both = united(&anna, a.files(), b.files());
    let ids = |store: &FileStore<PackFiles>| {
        let secrets = &store.view().plain.secrets;
        (secrets["mail"].id, secrets["web/mail"].id)
    };
    let (mail, web) = ids(&both);
    assert_eq!(mail, web);
    write(&mut both, &secret("other", "x"));
    let (mail, web) = ids(&both);
    assert_ne!(mail, web);
    assert_eq!(value(&both, "web/mail"), "edited");
    assert_eq!(value(&both, "mail"), "one\nurl: https://mail.example");
    assert!(both.view().conflicts.is_empty());
}

#[test]
fn the_stricter_passkey_setting_survives_a_merge() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    for (store, allowed) in [(&mut a, true), (&mut b, false)] {
        let mut settings = store.view().plain.settings.clone();
        settings.passkeys = Some(allowed);
        let changes = Changes {
            settings: Some(settings),
            ..Changes::default()
        };
        write(store, &changes);
    }
    let both = united(&anna, a.files(), b.files());
    assert_eq!(both.view().plain.settings.passkeys, Some(false));
}

#[test]
fn a_write_refuses_to_undo_a_change_it_has_not_seen() {
    let (anna, bert, files) = two();
    let mut a = anna.open_new(files.clone()).unwrap();
    let mut b = bert.open_new(files).unwrap();
    write(&mut b, &secret("web/mail", "bert"));
    a.unite(b.files()).unwrap();
    for _ in 0..2 {
        let error = a.commit(&secret("web/mail", "anna"), &[]).unwrap_err();
        assert!(
            matches!(&error, Error::ConcurrentChange(name) if name == "web/mail"),
            "{error}"
        );
    }
    assert_eq!(value(&a, "web/mail"), "one\nurl: https://mail.example");
    a.refresh().unwrap();
    assert_eq!(value(&a, "web/mail"), "bert");
    write(&mut a, &secret("web/mail", "anna"));
    assert_eq!(value(&a, "web/mail"), "anna");
}

/// The files of `files` but those `dropped` picks.
fn without(files: &PackFiles, dropped: impl Fn(&FilePath) -> bool) -> PackFiles {
    let mut left = files.clone();
    for (path, _) in files.files() {
        if dropped(&path) {
            left.remove(&path).unwrap();
        }
    }
    left
}

#[test]
fn a_missing_lookup_object_is_made_again_from_the_values() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1\nurl: https://a.example"));
    write(&mut store, &secret("b", "2\nurl: https://b.example"));
    let whole = store.files().clone();
    let files = without(&whole, |path| matches!(path, FilePath::Lookup { .. }));
    let mut store = anna.open_new(files).unwrap();
    let missing: Vec<_> = store.lookup().unwrap().incomplete.into_iter().collect();
    assert_eq!(
        missing,
        [(Kind::Secret, "a".into()), (Kind::Secret, "b".into())]
    );
    assert_eq!(value(&store, "a"), "1\nurl: https://a.example");
    write(&mut store, &secret("c", "3"));
    let lookup = store.lookup().unwrap();
    assert!(lookup.incomplete.is_empty());
    assert!(lookup.plain.secrets["a"].contains("https://a.example"));

    // With the object gone as well, writing would lose the fields of `a`.
    let first = store.view().plain.secrets["a"].hash;
    let files = without(&whole, |path| match path {
        FilePath::Lookup { .. } => true,
        FilePath::Object { file, .. } => *file == first,
        _ => false,
    });
    let mut store = anna.open_new(files).unwrap();
    let error = store.commit(&secret("c", "3"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::LookupMissing("a".into()));
    let error = store.objects(&[(Kind::Secret, "a".into())]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::ObjectMissing("a".into()));
    write(&mut store, &secret("a", "new"));
    assert_eq!(value(&store, "a"), "new");
}

#[test]
fn a_version_that_arrives_before_its_objects_is_readable_by_name() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let files = without(store.files(), |path| {
        matches!(path, FilePath::Object { .. } | FilePath::Lookup { .. })
    });
    let mut early = anna.open_new(files).unwrap();
    assert!(early.view().plain.secrets.contains_key("a"));
    early.unite(store.files()).unwrap();
    assert_eq!(value(&early, "a"), "1");
    assert!(early.lookup().unwrap().incomplete.is_empty());
}

#[test]
fn a_damaged_file_is_repaired_by_the_write_that_holds_its_bytes() {
    let anna = Member::new("Laptop");
    let store = anna.found();
    let parent = tempfile::tempdir().unwrap();
    let directory = lay_out(store.files(), parent.path());
    let (path, bytes) = store
        .files()
        .files()
        .find(|(path, _)| matches!(path, FilePath::Index { .. }))
        .unwrap();
    std::fs::write(parent.path().join(path.to_string()), b"{").unwrap();
    let damaged = anna.open_new(directory).unwrap();
    assert!(damaged.report().unusable.contains(&path));
    assert!(damaged.view().tips.is_empty());
    let mut files = Directory::open(parent.path()).unwrap();
    assert_eq!(files.create(&path, &bytes).unwrap(), Created::Repaired);
    assert_eq!(anna.open_new(files).unwrap().view(), store.view());
}

#[test]
fn readers_and_keyholders_read_and_never_write() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let mut hand = Hand::of(&store);
    let reader = hand.add(&anna, StoreRoleChange::Reader);
    let holder = Member::new("unused");
    let recipient = holder.device.recipient.clone();
    hand.append(
        &anna,
        Body::KeyholderAdd {
            store: hand.ids.store,
            recipient: recipient.clone(),
            label: "Safe".into(),
        },
    );
    let id = pasejo_protocol::device::keyholder_id(hand.ids.store, &recipient);
    let keys = hand.keys[0].clone();
    hand.wrap(0, &keys, id, &recipient);

    let mut read = reader.open_new(hand.files.clone()).unwrap();
    assert_eq!(value(&read, "a"), "1");
    let error = read.commit(&secret("a", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::ReadOnly(ReadOnly::Role));

    let mut held = Found::new(hand.files, FIRST_USE)
        .unwrap()
        .read(Seat::Keyholder { recipient })
        .unwrap()
        .unlock(&Identities {
            list: &holder.identities(),
            complete: true,
        })
        .unwrap();
    assert_eq!(value(&held, "a"), "1");
    let error = held.commit(&secret("a", "2"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::ReadOnly(ReadOnly::Keyholder));
}

#[test]
fn a_due_rotation_blocks_writing_and_names_who_can_end_it() {
    let (anna, bert, files) = two();
    let mut hand = Hand::of(&anna.open_new(files).unwrap());
    hand.expel(&anna, &bert);
    let mut store = anna.open_new(hand.files).unwrap();
    assert_eq!(value(&store, "web/mail"), "one\nurl: https://mail.example");
    assert!(matches!(blocks(&store)[..], [Block::RotationDue(_)]));
    let error = store.commit(&secret("a", "1"), &[]).unwrap_err();
    let Refusal::RotationDue { rotators, .. } = refusal(&error) else {
        panic!("{error}");
    };
    assert_eq!(
        rotators,
        &[Person {
            user: anna.user,
            devices: vec!["Laptop".into()]
        }]
    );
}

#[test]
fn the_version_of_somebody_who_lost_access_waits_until_it_is_adopted() {
    let (anna, bert, files) = two();
    let mut theirs = bert.open_new(files.clone()).unwrap();
    write(&mut theirs, &secret("late", "from bert"));
    let mut hand = Hand::of(&anna.open_new(files).unwrap());
    hand.expel(&anna, &bert);
    hand.rotate(&anna, &[&anna]);
    let mut store = anna
        .open_new(hand.files.unite(theirs.files()).unwrap())
        .unwrap();
    assert!(!store.view().plain.secrets.contains_key("late"));
    let waiting: Vec<Hash> = store
        .view()
        .waiting
        .iter()
        .map(|version| version.hash)
        .collect();
    assert_eq!(waiting, theirs.view().tips);
    let error = store
        .commit(&secret("a", "1"), &[Hash([1; 32])])
        .unwrap_err();
    assert_eq!(refusal(&error), &Refusal::NotWaiting(Hash([1; 32])));
    store.commit(&secret("a", "1"), &waiting).unwrap();
    assert_eq!(value(&store, "late"), "from bert");
    assert!(store.view().waiting.is_empty());
}

#[test]
fn a_store_whose_every_version_waits_goes_on_from_an_adopted_one() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "anna"));
    let tips = store.view().tips.clone();
    let mut hand = Hand::of(&store);
    let carla = hand.add(&anna, StoreRoleChange::Admin);
    hand.append(
        &anna,
        Body::MemberRole {
            user: carla.user,
            role: RoleChange::Admin,
        },
    );
    hand.expel(&carla, &anna);
    hand.rotate(&carla, &[&carla]);
    let mut store = carla.open_new(hand.files).unwrap();
    assert!(store.view().plain.secrets.is_empty());
    let [Block::OnlyWaiting(waiting)] = &blocks(&store)[..] else {
        panic!("{:?}", store.view().access);
    };
    assert!(waiting.contains(&tips[0]));
    let error = store.commit(&secret("b", "carla"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::OnlyWaiting(waiting.clone()));
    store.commit(&secret("b", "carla"), &tips).unwrap();
    assert_eq!(value(&store, "a"), "anna");
    assert_eq!(value(&store, "b"), "carla");
    assert_eq!(store.view().access, Access::Writable);
}

#[test]
fn a_commit_over_a_limit_writes_nothing() {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    let before = store.files().files().count();
    let huge = "x".repeat(2 * 1024 * 1024);
    let error = store.commit(&secret("a", &huge), &[]).unwrap_err();
    assert!(
        matches!(refusal(&error), Refusal::TooLarge { .. }),
        "{error}"
    );
    store.inputs.limits.index_files = 1;
    let error = store.commit(&secret("a", "1"), &[]).unwrap_err();
    assert_eq!(
        refusal(&error),
        &Refusal::TooManyFiles(Removable::default())
    );
    assert_eq!(store.files().files().count(), before);
}

#[test]
fn keys_replaced_while_the_store_is_open_ask_for_a_new_opening() {
    let (anna, bert, files) = two();
    let mut store = bert.open_new(files.clone()).unwrap();
    let mut hand = Hand::of(&anna.open_new(files).unwrap());
    hand.rotate(&anna, &[&anna, &bert]);
    store.unite(&hand.files).unwrap();
    let error = store.commit(&secret("a", "1"), &[]).unwrap_err();
    assert_eq!(refusal(&error), &Refusal::OpenAgain);
    let mut store = bert
        .open(store.files().clone(), known(store.memory()))
        .unwrap();
    write(&mut store, &secret("a", "1"));
}
