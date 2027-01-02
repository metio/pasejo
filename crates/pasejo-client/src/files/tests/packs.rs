// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A store in a pack that the caller writes.

use super::*;
use crate::store::Kind;

#[test]
fn a_save_counts_once_its_document_is_written() {
    let anna = Member::new("Laptop");
    let mut founded = anna.found();
    write(&mut founded, &hotp("bank", 5));
    let document = founded.files().encode().unwrap();
    let mut pack = PackStore::new(founded);
    let saved = pack.save(&document, &hotp("bank", 6), &[]).unwrap();
    assert_eq!(counter(pack.store(), "bank"), 5);
    let before = pack.store().memory();
    assert!(pack.written(Hash::of(&document)).is_err());
    assert_eq!(counter(pack.store(), "bank"), 5);
    pack.written(Hash::of(&saved)).unwrap();
    assert_eq!(counter(pack.store(), "bank"), 6);
    assert_ne!(pack.store().memory(), before);
    assert!(pack.written(Hash::of(&saved)).is_err());
    let read = anna
        .open(PackFiles::decode(&saved).unwrap(), known(before))
        .unwrap();
    assert_eq!(read.view(), pack.store().view());
}

#[test]
fn an_abandoned_save_leaves_no_trace_in_the_next_one() {
    let anna = Member::new("Laptop");
    let founded = anna.found();
    let document = founded.files().encode().unwrap();
    let mut pack = PackStore::new(founded);
    let first = pack.save(&document, &secret("a", "1"), &[]).unwrap();
    let second = pack.save(&document, &secret("b", "2"), &[]).unwrap();
    assert!(pack.written(Hash::of(&first)).is_err());
    pack.written(Hash::of(&second)).unwrap();
    let names = &pack.store().view().plain.secrets;
    assert_eq!(names.keys().collect::<Vec<_>>(), ["b"]);
    pack.save(&second, &secret("c", "3"), &[]).unwrap();
    pack.abandon();
    assert!(!pack.store().view().plain.secrets.contains_key("c"));
}

#[test]
fn a_save_unites_with_what_another_device_wrote_meanwhile() {
    let anna = Member::new("Laptop");
    let mut hand = Hand::of(&anna.found());
    let bert = hand.add(&anna, StoreRoleChange::Writer);
    let mut theirs = bert.open_new(hand.files.clone()).unwrap();
    write(&mut theirs, &secret("theirs", "2"));
    let newest = theirs.files().encode().unwrap();
    let mut pack = PackStore::new(anna.open_new(hand.files).unwrap());
    let saved = pack.save(&newest, &secret("ours", "1"), &[]).unwrap();
    pack.written(Hash::of(&saved)).unwrap();
    assert_eq!(value(pack.store(), "theirs"), "2");
    assert_eq!(value(pack.store(), "ours"), "1");
    assert_eq!(pack.store().view().tips.len(), 1);

    let error = pack
        .save(&newest, &secret("theirs", "mine"), &[])
        .map(|_| ())
        .err();
    assert!(error.is_none(), "the view knows that version already");
    let other = Member::new("Other").found().files().encode().unwrap();
    for bytes in [other.as_slice(), b"no pack"] {
        assert!(pack.save(bytes, &secret("x", "1"), &[]).is_err());
    }
    assert!(pack.store().view().plain.secrets.contains_key("ours"));
    assert_eq!(
        pack.store()
            .objects(&[(Kind::Secret, "theirs".into())])
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_write_refused_for_a_change_by_somebody_else_is_taken_after_a_refresh() {
    let anna = Member::new("Laptop");
    let mut founded = anna.found();
    write(&mut founded, &secret("a", "1"));
    let mut hand = Hand::of(&founded);
    let bert = hand.add(&anna, StoreRoleChange::Writer);
    let mut theirs = bert.open_new(hand.files.clone()).unwrap();
    let mut pack = PackStore::new(anna.open_new(hand.files).unwrap());
    write(&mut theirs, &secret("a", "2"));
    let newest = theirs.files().encode().unwrap();
    for _ in 0..2 {
        let error = pack.save(&newest, &secret("a", "3"), &[]).unwrap_err();
        assert!(matches!(error, Error::ConcurrentChange(_)), "{error}");
        assert_eq!(value(pack.store(), "a"), "1");
    }
    assert!(pack.refresh(b"no pack").is_err());
    pack.refresh(&newest).unwrap();
    assert_eq!(value(pack.store(), "a"), "2");
    let saved = pack.save(&newest, &secret("a", "3"), &[]).unwrap();
    assert!(pack.refresh(&newest).is_err(), "a save is pending");
    pack.written(Hash::of(&saved)).unwrap();
    assert_eq!(value(pack.store(), "a"), "3");
}
