// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Founding a store in a directory.

use std::collections::BTreeMap;
use std::path::Path;

use super::super::found::found_through;
use super::writing::FailsFrom;
use super::*;

fn founder<'a>(member: &'a Member, identities: &'a [Box<dyn age::Identity>]) -> Founder<'a> {
    Founder {
        user: member.user,
        device: &member.device,
        identities,
    }
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_founded_directory_opens_for_its_founder_and_nobody_else() {
    let anna = Member::new("Laptop");
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("family");
    std::fs::create_dir(&target).unwrap();
    let identities = anna.identities();
    let store = found(
        &target,
        "Family",
        &founder(&anna, &identities),
        system_clock()(),
    )
    .unwrap();
    assert_eq!(names(parent.path()), ["family"]);
    assert_eq!(store.view().plain.label, "Family");
    assert_eq!(store.view().access, Access::Writable);
    assert!(store.report().unusable.is_empty());

    let again = anna
        .open(Directory::open(&target).unwrap(), known(store.memory()))
        .unwrap();
    assert_eq!(again.view(), store.view());
    let bert = Member::new("Other");
    let refused = why(bert.open_new(Directory::open(&target).unwrap()));
    assert_eq!(refused, Refusal::MissingKeys { epoch: None });
}

#[test]
fn a_store_is_founded_over_nothing_that_exists() {
    let anna = Member::new("Laptop");
    let identities = anna.identities();
    let parent = tempfile::tempdir().unwrap();
    let full = parent.path().join("full");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("notes"), b"mine").unwrap();
    for target in [full.clone(), full.join("notes")] {
        let error = found(&target, "Family", &founder(&anna, &identities), 1).unwrap_err();
        assert!(matches!(refusal(&error), Refusal::Occupied(_)), "{error}");
    }
    assert_eq!(names(&full), ["notes"]);
    assert_eq!(names(parent.path()), ["full"]);
}

#[test]
fn a_founding_that_stops_leaves_no_store_and_the_next_one_completes() {
    let anna = Member::new("Laptop");
    let identities = anna.identities();
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("family");
    let mut calls = 0;
    loop {
        let result = found_through(
            &target,
            "Family",
            &founder(&anna, &identities),
            system_clock()(),
            |files| FailsFrom::new(files, calls),
        );
        if result.is_ok() {
            break;
        }
        assert!(!target.exists(), "after {calls} calls");
        calls += 1;
    }
    assert!(calls > 6, "only {calls} calls could fail");
    assert_eq!(names(parent.path()), ["family"]);

    // A crash leaves the staging directory, which the next founding of the
    // same name removes.
    let other = parent.path().join("work");
    let stale = format!(".work.founding-{}", Id::random());
    let foreign = format!(".family.founding-{}", Id::random());
    for name in [stale.as_str(), &foreign, ".work.founding-mine"] {
        std::fs::create_dir_all(parent.path().join(name).join("log")).unwrap();
    }
    found(&other, "Work", &founder(&anna, &identities), 1).unwrap();
    let mut left = vec![
        foreign,
        ".work.founding-mine".into(),
        "family".into(),
        "work".into(),
    ];
    left.sort();
    assert_eq!(names(parent.path()), left);
}

#[test]
fn a_founded_pack_holds_the_files_of_a_directory() {
    let anna = Member::new("Laptop");
    let store = anna.found();
    let bytes = store.files().encode().unwrap();
    let parent = tempfile::tempdir().unwrap();
    let directory = lay_out(
        &PackFiles::decode(&bytes).unwrap(),
        &parent.path().join("s"),
    );
    let opened = anna.open_new(directory).unwrap();
    assert_eq!(opened.view(), store.view());
    let kinds: BTreeMap<String, usize> =
        store
            .files()
            .files()
            .fold(BTreeMap::new(), |mut kinds, (path, _)| {
                let text = path.to_string();
                let kind = text.split('/').next().unwrap_or_default().to_owned();
                *kinds.entry(kind).or_default() += 1;
                kinds
            });
    let expected = [("FORMAT", 1), ("index", 1), ("keys", 1), ("log", 3)];
    for (kind, count) in expected {
        assert_eq!(kinds.get(kind), Some(&count), "{kinds:?}");
    }
}
