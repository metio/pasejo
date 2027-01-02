// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The index of a file store: which versions count, what blocks writing,
//! and how concurrent versions merge.

#[path = "common/filestore.rs"]
mod common;

use std::collections::BTreeSet;

use common::*;
use pasejo_protocol::api::{Commit, ErrorCode};
use pasejo_protocol::encoding::{Hash, Id};
use pasejo_protocol::envelope::{Context, Envelope};
use pasejo_protocol::filestore::index::{
    AdoptError, Blocker, Fault, Index, IndexPin, PinnedVersionGone, Pins, Standing, View,
};
use pasejo_protocol::filestore::merge::{
    Kind, NameConflict, Setting, merge, merge_versions, open_version,
};
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{Opened, Refusal};
use pasejo_protocol::log::{RoleChange, StoreRoleChange, next_entry};
use pasejo_protocol::policy::Protection;
use pasejo_protocol::rules::stores::check_serialized_commit;
use pasejo_protocol::store::{IndexPayload, IndexPlain, SealedObject};

fn standing(index: &Index, version: &Written) -> Standing {
    index.get(&version.hash).unwrap().standing
}

fn tips(index: &Index) -> Vec<Hash> {
    match index.view() {
        View::Tips(tips) => tips.iter().map(|tip| tip.hash).collect(),
        _ => Vec::new(),
    }
}

fn pin(versions: &[&Written]) -> IndexPin {
    IndexPin(versions.iter().map(|version| version.hash).collect())
}

fn empty() -> IndexPlain {
    IndexPlain::default()
}

// Whose versions count

#[test]
fn a_right_given_back_does_not_revive_a_version_from_before_it_ended() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let old = store.write(&bob, &[&first], &empty());
    // Entries that leave the right alone leave the version alone.
    store.append(&founder, settings(&store.clone()));
    assert_eq!(
        standing(&store.judged(&[&first, &old]), &old),
        Standing::Counts
    );
    store.grant(&founder, bob.user(), StoreRoleChange::Reader);
    assert_eq!(
        standing(&store.judged(&[&first, &old]), &old),
        Standing::Waiting
    );
    store.grant(&founder, bob.user(), StoreRoleChange::Writer);
    let new = store.write(&bob, &[&first], &empty());
    let index = store.judged(&[&first, &old, &new]);
    assert_eq!(standing(&index, &old), Standing::Waiting);
    assert_eq!(standing(&index, &new), Standing::Counts);
    assert_eq!(tips(&index), [new.hash]);
}

#[test]
fn a_revoked_device_writes_nothing_that_counts_at_an_old_head() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let laptop = Dev::new(bob.user());
    store.append(&bob, add(&laptop));
    let first = store.write(&founder, &[], &empty());
    let stolen = store.write(&laptop, &[&first], &empty());
    store.append(&bob, revoke(&laptop));
    let index = store.judged(&[&first, &stolen]);
    assert_eq!(standing(&index, &stolen), Standing::Waiting);
    // Its user still writes with the other device.
    let own = store.write(&bob, &[&first], &empty());
    let index = store.judged(&[&first, &stolen, &own]);
    assert_eq!(tips(&index), [own.hash]);
}

#[test]
fn a_paper_device_writes_no_version_and_stops_no_writing() {
    let (founder, mut store) = founded();
    let mut sheet = Dev::new(founder.user());
    sheet.record.protection = Some(Protection::Paper);
    store.append(&founder, add(&sheet));
    let first = store.write(&founder, &[], &empty());
    let by_paper = store.write(&sheet, &[&first], &empty());
    let mut payload = store.payload(&[&first], &empty());
    payload.log_head = Hash([7; 32]);
    let ahead = sign(&sheet, payload);
    let missing = store.write(&founder, &[&first], &empty());
    let orphan = store.write(&sheet, &[&missing], &empty());
    let index = store.judged(&[&first, &by_paper, &ahead, &orphan]);
    for version in [&by_paper, &ahead, &orphan] {
        assert_eq!(standing(&index, version), Standing::Invalid(Fault::Author));
    }
    assert_eq!(tips(&index), [first.hash]);
    assert_eq!(index.blockers(), []);
    assert!(
        !store
            .log
            .state()
            .writers(store.ids.store)
            .contains(&sheet.id())
    );
    let refused = check_serialized_commit(&store.log, &index, &commit(&by_paper, Vec::new()));
    assert_eq!(refused.unwrap_err().code, ErrorCode::BadRequest);
}

#[test]
fn revoking_an_own_device_reports_its_unbuilt_versions_before_it_happens() {
    let (founder, mut store) = founded();
    let laptop = Dev::new(founder.user());
    store.append(&founder, add(&laptop));
    let first = store.write(&laptop, &[], &empty());
    let second = store.write(&founder, &[&first], &empty());
    let last = store.write(&laptop, &[&second], &empty());
    let index = store.judged(&[&first, &second, &last]);
    assert!(index.waiting_after(store.log.state()).is_empty());
    let mut next = store.clone();
    next.append(&founder, revoke(&laptop));
    assert_eq!(index.waiting_after(next.log.state()), [last.hash]);
    assert_eq!(
        standing(&next.judged(&[&first, &second, &last]), &last),
        Standing::Waiting
    );
}

#[test]
fn a_second_signature_file_neither_spoils_nor_claims_a_version() {
    let (founder, mut store) = founded();
    let reader = store.member(&founder, StoreRoleChange::Reader);
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let by_reader = sign(&reader, first.payload.clone());
    assert_eq!(by_reader.hash, first.hash);
    let index = store.judged(&[&by_reader, &first]);
    let version = index.get(&first.hash).unwrap();
    assert_eq!(version.standing, Standing::Counts);
    assert_eq!(version.authors, [founder.id()]);
    assert_eq!(version.files.len(), 2);

    // A removed writer's version stays theirs when a reader signs it, and
    // counts once somebody who may write does.
    let bobs = store.write(&bob, &[&first], &empty());
    store.append(&founder, remove(bob.user()));
    let by_reader = sign(&reader, bobs.payload.clone());
    let index = store.judged(&[&first, &bobs, &by_reader]);
    assert_eq!(standing(&index, &bobs), Standing::Waiting);
    let adopted = sign(&founder, bobs.payload.clone());
    let index = store.judged(&[&first, &bobs, &adopted]);
    assert_eq!(standing(&index, &bobs), Standing::Counts);
}

#[test]
fn a_backdated_version_after_access_ended_waits() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let before = store.clone();
    store.grant(&founder, bob.user(), StoreRoleChange::None);
    let mut payload = before.payload(&[&first], &empty());
    payload.time = 1;
    let backdated = sign(&bob, payload);
    let index = store.judged(&[&first, &backdated]);
    assert_eq!(standing(&index, &backdated), Standing::Waiting);
    assert_eq!(tips(&index), [first.hash]);
}

#[test]
fn a_version_under_an_old_epoch_after_a_rotation_is_invalid() {
    let (founder, mut store) = founded();
    let first = store.write(&founder, &[], &empty());
    let before = store.clone();
    store.rotate(&founder);
    let mut payload = before.payload(&[&first], &empty());
    payload.log_head = store.log.head();
    let old = sign(&founder, payload);
    let index = store.judged(&[&first, &old]);
    assert_eq!(standing(&index, &old), Standing::Invalid(Fault::Epoch));
}

#[test]
fn a_removed_writers_child_waits_before_the_remover_wrote_a_version() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let before = store.clone();
    store.append(&founder, remove(bob.user()));
    store.rotate(&founder);
    let child = before.write(&bob, &[&first], &empty());
    let index = store.judged(&[&first, &child]);
    assert_eq!(tips(&index), [first.hash]);
    assert_eq!(index.waiting()[0].hash, child.hash);
    let next = store.write(&founder, &[&first], &empty());
    let index = store.judged(&[&first, &child, &next]);
    assert_eq!(tips(&index), [next.hash]);
}

#[test]
fn removing_the_author_of_a_merge_lets_the_merge_wait() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let carol = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let bobs = store.write(&bob, &[&first], &empty());
    let carols = store.write(&carol, &[&first], &empty());
    let merged = store.write(&bob, &[&bobs, &carols], &empty());
    let versions = [&first, &bobs, &carols, &merged];
    // Losing an absorbed author changes nothing.
    let mut without_carol = store.clone();
    without_carol.append(&founder, remove(carol.user()));
    assert_eq!(tips(&without_carol.judged(&versions)), [merged.hash]);
    store.append(&founder, remove(bob.user()));
    let index = store.judged(&versions);
    assert_eq!(tips(&index), [carols.hash]);
    assert_eq!(standing(&index, &merged), Standing::Waiting);
    assert_eq!(standing(&index, &bobs), Standing::Waiting);
}

#[test]
fn files_of_a_removed_device_never_change_the_view_or_stop_writing() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let bobs = store.write(&bob, &[&first], &empty());
    let adopted = store.write(&founder, &[&bobs], &empty());
    store.append(&founder, remove(bob.user()));
    store.rotate(&founder);
    let after = store.write(&founder, &[&adopted], &empty());
    store.append(&founder, settings(&store.clone()));
    let honest = [&first, &bobs, &adopted, &after];
    let clean = store.judged(&honest);
    assert!(clean.blockers().is_empty());

    let mut heads: Vec<Hash> = store
        .log
        .entries()
        .iter()
        .map(|entry| entry.hash())
        .collect();
    heads.push(Hash([9; 32]));
    let stranger = Written {
        hash: Hash([8; 32]),
        ..after.clone()
    };
    let mut forged = Vec::new();
    for head in heads {
        for parents in [
            vec![],
            vec![&first],
            vec![&bobs],
            vec![&adopted],
            vec![&after],
            vec![&stranger],
            vec![&first, &after],
        ] {
            for epoch in 0..2 {
                let mut payload = store.payload(&parents, &empty());
                payload.log_head = head;
                payload.epoch = epoch;
                forged.push(sign(&bob, payload));
            }
        }
    }
    let mut all: Vec<&Written> = honest.to_vec();
    all.extend(&forged);
    let index = store.judged(&all);
    assert_eq!(index.view(), clean.view());
    assert!(index.blockers().is_empty());
    assert_eq!(index.next_pin(&IndexPin::default()), pin(&[&after]));
    let seen: BTreeSet<&str> = forged
        .iter()
        .map(|version| match standing(&index, version) {
            Standing::Waiting => "waiting",
            Standing::Pending { blocks: false } => "pending",
            Standing::Invalid(_) => "invalid",
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(seen.len(), 3, "{seen:?}");
}

// Files that are missing

#[test]
fn a_version_that_arrives_before_its_log_entry_blocks_until_it_is_there() {
    let (founder, mut store) = founded();
    let first = store.write(&founder, &[], &empty());
    let before = store.clone();
    store.append(&founder, settings(&store.clone()));
    let second = store.write(&founder, &[&first], &empty());
    let index = before.judged(&[&first, &second]);
    assert_eq!(
        standing(&index, &second),
        Standing::Pending { blocks: true }
    );
    assert_eq!(index.blockers(), [Blocker::Pending(second.hash)]);
    assert_eq!(tips(&index), [first.hash]);
    let held = pin(&[]);
    assert_eq!(index.next_pin(&held), held);
    let index = store.judged(&[&first, &second]);
    assert_eq!(tips(&index), [second.hash]);
    assert!(index.blockers().is_empty());
}

#[test]
fn a_former_writer_cannot_stop_writing_with_an_unknown_head() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    store.grant(&founder, bob.user(), StoreRoleChange::Reader);
    store.rotate(&founder);
    let mut payload = store.payload(&[&first], &empty());
    payload.log_head = Hash([7; 32]);
    let pending = sign(&bob, payload.clone());
    let index = store.judged(&[&first, &pending]);
    assert_eq!(
        standing(&index, &pending),
        Standing::Pending { blocks: false }
    );
    assert!(index.blockers().is_empty());
    // Nor by claiming to be somebody who may write.
    let mut forged = sign(&bob, payload);
    forged.envelope.signatures[0].device = founder.id();
    forged.file = serde_json::to_vec(&forged.envelope).unwrap();
    let index = store.judged(&[&first, &forged]);
    assert_eq!(
        standing(&index, &forged),
        Standing::Invalid(Fault::Signature)
    );
}

#[test]
fn a_pending_version_with_an_invalid_parent_is_invalid() {
    let (founder, mut store) = founded();
    let reader = store.member(&founder, StoreRoleChange::Reader);
    let first = store.write(&founder, &[], &empty());
    let invalid = store.write(&reader, &[&first], &empty());
    let mut payload = store.payload(&[&invalid], &empty());
    payload.log_head = Hash([7; 32]);
    let child = sign(&founder, payload);
    let mut payload = store.payload(&[&invalid], &empty());
    payload.merges = vec![Hash([6; 32])];
    let other = sign(&founder, payload);
    let index = store.judged(&[&first, &invalid, &child, &other]);
    assert_eq!(standing(&index, &invalid), Standing::Invalid(Fault::Author));
    assert_eq!(standing(&index, &child), Standing::Invalid(Fault::Parent));
    assert_eq!(standing(&index, &other), Standing::Invalid(Fault::Parent));
    assert!(index.blockers().is_empty());
}

#[test]
fn a_number_at_or_below_a_parents_is_invalid_even_while_another_is_missing() {
    let (founder, store) = founded();
    let first = store.write(&founder, &[], &empty());
    let second = store.write(&founder, &[&first], &empty());
    let missing = store.write(
        &founder,
        &[&first],
        &plain(&[("a", &entry(Id::random(), 1, 1))]),
    );
    let mut payload = store.payload(&[&second, &missing], &empty());
    payload.version = 2;
    let low = sign(&founder, payload);
    let index = store.judged(&[&first, &second, &low]);
    assert_eq!(standing(&index, &low), Standing::Invalid(Fault::Number));
    assert!(index.blockers().is_empty());
}

#[test]
fn a_writers_pending_version_stops_writing_until_it_is_gone() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let missing = store.write(&founder, &[&first], &empty());
    let child = store.write(&bob, &[&missing], &empty());
    let grandchild = store.write(&bob, &[&child], &empty());
    let index = store.judged(&[&first, &child, &grandchild]);
    for version in [&child, &grandchild] {
        assert_eq!(
            standing(&index, version),
            Standing::Pending { blocks: true }
        );
    }
    assert_eq!(index.blockers().len(), 2);
    assert!(store.judged(&[&first]).blockers().is_empty());
}

#[test]
fn a_rotation_that_is_due_blocks_writing_and_lets_the_pin_move() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    store.append(&founder, remove(bob.user()));
    let index = store.judged(&[&first]);
    assert!(matches!(index.blockers()[..], [Blocker::RotationDue(_)]));
    assert_eq!(index.next_pin(&IndexPin::default()), pin(&[&first]));
}

// Withdrawn branches of the log

/// A store with a version on each side of a fork of its log.
struct Forked {
    founder: Dev,
    kept: Store,
    withdrawn: Store,
    first: Written,
    on_kept: Written,
    on_withdrawn: Written,
    child: Written,
}

fn forked() -> Forked {
    let (founder, mut kept) = founded();
    let first = kept.write(&founder, &[], &empty());
    let mut withdrawn = kept.clone();
    kept.append(&founder, settings(&kept.clone()));
    withdrawn.append(&founder, add(&Dev::new(founder.user())));
    let on_kept = kept.write(&founder, &[&first], &empty());
    let mut payload = withdrawn.payload(&[&first], &empty());
    payload.changed = vec![Id::random()];
    let on_withdrawn = sign(&founder, payload);
    let child = withdrawn.write(&founder, &[&on_withdrawn], &empty());
    Forked {
        founder,
        kept,
        withdrawn,
        first,
        on_kept,
        on_withdrawn,
        child,
    }
}

#[test]
fn versions_of_a_foreign_branch_do_not_count_as_missing_files() {
    let f = forked();
    let files = union(&f.kept, &f.withdrawn);
    let opened = f
        .kept
        .open_pinned(f.founder.id(), f.kept.pin(), &files)
        .unwrap();
    let index = f
        .kept
        .judged_by(&opened, &[&f.first, &f.on_kept, &f.on_withdrawn, &f.child]);
    assert_eq!(standing(&index, &f.on_withdrawn), Standing::Foreign);
    assert_eq!(standing(&index, &f.child), Standing::Foreign);
    assert_eq!(index.blockers(), [Blocker::Foreign]);
    assert_eq!(tips(&index), [f.on_kept.hash]);
    let held = pin(&[&f.first]);
    assert_eq!(index.next_pin(&held), held);
}

#[test]
fn withdrawing_an_entry_names_the_versions_resting_on_it() {
    let f = forked();
    let files = union(&f.kept, &f.withdrawn);
    let opened = f
        .kept
        .open_pinned(f.founder.id(), f.kept.pin(), &files)
        .unwrap();
    let all = [&f.first, &f.on_kept, &f.on_withdrawn, &f.child];
    let index = f.kept.judged_by(&opened, &all);
    let heads: BTreeSet<Hash> = opened
        .branch(opened.foreign[0].hash)
        .iter()
        .map(|entry| entry.hash)
        .collect();
    let resting = |index: &Index| {
        index
            .resting_on(&heads)
            .iter()
            .map(|version| version.hash)
            .collect::<Vec<_>>()
    };
    assert_eq!(resting(&index), [f.on_withdrawn.hash, f.child.hash]);
    let version = &index.resting_on(&heads)[0];
    let files: Vec<Hash> = version.files.iter().map(|file| file.file).collect();
    assert_eq!(files, [Hash::of(&f.on_withdrawn.file)]);
    assert_eq!(version.payload.changed, f.on_withdrawn.payload.changed);
    // Without the log files alone, the versions are pending, and the same
    // ones are named.
    let index = f.kept.judged(&all);
    assert_eq!(
        standing(&index, &f.on_withdrawn),
        Standing::Pending { blocks: true }
    );
    assert_eq!(resting(&index), [f.on_withdrawn.hash, f.child.hash]);
}

#[test]
fn moving_the_log_pin_releases_a_pin_on_a_withdrawn_version() {
    let f = forked();
    let pins = Pins {
        log: f.withdrawn.pin(),
        index: pin(&[&f.child]),
    };
    let refused = f
        .kept
        .open_pinned(f.founder.id(), pins.log, &f.kept.files)
        .unwrap_err();
    let Refusal::PinGone { heads, .. } = refused else {
        panic!("{refused:?}");
    };
    let index = f.kept.judged(&[&f.first, &f.on_kept]);
    assert_eq!(
        index.check_pin(&pins.index),
        Err(PinnedVersionGone(f.child.hash))
    );
    let moved = Pins::moved_to(heads[0].pin());
    assert_eq!(moved.log, f.kept.pin());
    assert!(index.check_pin(&moved.index).is_ok());
}

// The shape of a version

#[test]
fn malformed_versions_are_invalid() {
    let (founder, mut store) = founded();
    let first = store.write(&founder, &[], &empty());
    let a = store.write(&founder, &[&first], &empty());
    let b = store.write(
        &founder,
        &[&first],
        &plain(&[("b", &entry(Id::random(), 1, 1))]),
    );
    let old = store.log.head();
    store.append(&founder, settings(&store.clone()));
    let recent = store.write(&founder, &[&a], &empty());
    let good = store.payload(&[&a, &b], &empty());
    let with = |change: &dyn Fn(&mut pasejo_protocol::store::IndexPayload)| {
        let mut payload = good.clone();
        change(&mut payload);
        sign(&founder, payload)
    };
    let unsorted = {
        let mut merges = vec![a.hash, b.hash, recent.hash];
        merges.sort();
        merges.reverse();
        merges
    };
    let cases = [
        (with(&|p| p.store = Id::random()), Fault::Store),
        (with(&|p| p.prev = None), Fault::Parents),
        (with(&|p| p.version = 0), Fault::Parents),
        (with(&|p| p.version = 1), Fault::Parents),
        (with(&|p| p.merges = vec![p.prev.unwrap()]), Fault::Parents),
        (with(&|p| p.merges = vec![p.merges[0]; 2]), Fault::Parents),
        (with(&|p| p.merges = unsorted.clone()), Fault::Parents),
        (
            with(&|p| {
                p.prev = None;
                p.version = 1;
            }),
            Fault::Parents,
        ),
        (with(&|p| p.version = 4), Fault::Number),
        (with(&|p| p.version = 2), Fault::Number),
        (
            with(&|p| {
                p.prev = Some(recent.hash);
                p.merges.clear();
                p.version = 4;
                p.log_head = old;
            }),
            Fault::HeadOrder,
        ),
    ];
    let mut versions = vec![&first, &a, &b, &recent];
    versions.extend(cases.iter().map(|(version, _)| version));
    let index = store.judged(&versions);
    for (i, (version, fault)) in cases.iter().enumerate() {
        assert_eq!(
            standing(&index, version),
            Standing::Invalid(*fault),
            "case {i}"
        );
    }
    assert_eq!(
        standing(
            &store.judged(&[&first, &a, &b, &with(&|_| {})]),
            &with(&|_| {})
        ),
        Standing::Counts
    );
}

#[test]
fn a_file_with_two_signatures_or_no_version_is_left_out() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let mut double = first.clone();
    double
        .envelope
        .add_signature(
            pasejo_protocol::envelope::Context::Index,
            bob.id(),
            &bob.key,
        )
        .unwrap();
    double.file = serde_json::to_vec(&double.envelope).unwrap();
    let index = store.judged(&[&double]);
    assert_eq!(standing(&index, &first), Standing::Invalid(Fault::Signers));
    let junk = Written {
        file: b"{}".to_vec(),
        ..first.clone()
    };
    let index = store.judged(&[&double, &first, &junk]);
    assert_eq!(standing(&index, &first), Standing::Counts);
    assert_eq!(index.malformed(), [Hash::of(b"{}")]);
}

#[test]
fn a_sibling_with_an_invalid_ancestor_brings_nothing_in() {
    let (founder, mut store) = founded();
    let reader = store.member(&founder, StoreRoleChange::Reader);
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let invalid = store.write(&reader, &[&first], &empty());
    let sibling = store.write(&bob, &[&invalid], &empty());
    let own = store.write(&founder, &[&first], &empty());
    let merged = store.write(&founder, &[&own, &sibling], &empty());
    let index = store.judged(&[&first, &invalid, &sibling, &own, &merged]);
    assert_eq!(standing(&index, &sibling), Standing::Invalid(Fault::Parent));
    assert_eq!(standing(&index, &merged), Standing::Invalid(Fault::Parent));
    assert_eq!(tips(&index), [own.hash]);
}

#[test]
fn the_view_does_not_depend_on_file_order_or_duplicates() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let bobs = store.write(&bob, &[&first], &empty());
    let own = store.write(&founder, &[&first], &empty());
    let merged = store.write(&founder, &[&bobs, &own], &empty());
    let late = store.write(&bob, &[&bobs], &empty());
    store.append(&founder, remove(bob.user()));
    let few = [&first, &bobs, &own, &merged];
    let many = [&first, &bobs, &own, &merged, &late, &first, &late];
    for (versions, orders) in [(&few[..], permutations(&few)), (&many[..], shuffles(&many))] {
        let expected = store.judged(versions);
        for order in orders {
            let index = store.judged(&order);
            assert!(index.versions().eq(expected.versions()));
            assert_eq!(index.view(), expected.view());
        }
    }
}

// Pins

#[test]
fn a_concurrent_version_with_the_pinned_number_keeps_the_pin() {
    // Two devices write version 5 apart. The one that pinned its own sees
    // the other become part of the view, and the merge replaces both.
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let mut chain = vec![store.write(&founder, &[], &empty())];
    for _ in 1..4 {
        let next = store.write(&founder, &[chain.last().unwrap()], &empty());
        chain.push(next);
    }
    let own = store.write(&founder, &[&chain[3]], &empty());
    let other = store.write(&bob, &[&chain[3]], &empty());
    assert_eq!((own.payload.version, other.payload.version), (5, 5));
    let held = pin(&[&own]);
    let mut versions: Vec<&Written> = chain.iter().collect();
    versions.extend([&own, &other]);
    let index = store.judged(&versions);
    assert!(index.check_pin(&held).unwrap().waiting.is_empty());
    assert_eq!(tips(&index).len(), 2);
    assert_eq!(index.next_pin(&held), pin(&[&own, &other]));
    let merged = store.write(&bob, &[&own, &other], &empty());
    versions.push(&merged);
    let index = store.judged(&versions);
    assert!(index.check_pin(&held).is_ok());
    assert_eq!(index.next_pin(&held), pin(&[&merged]));
}

#[test]
fn a_pin_refuses_a_rollback_and_reports_a_version_that_waits() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let second = store.write(&bob, &[&first], &empty());
    let held = pin(&[&second]);
    assert_eq!(
        store.judged(&[&first]).check_pin(&held),
        Err(PinnedVersionGone(second.hash))
    );
    // A pinned version without what it was built on is a rollback as well.
    assert_eq!(
        store.judged(&[&second]).check_pin(&held),
        Err(PinnedVersionGone(second.hash))
    );
    store.append(&founder, remove(bob.user()));
    let index = store.judged(&[&first, &second]);
    assert_eq!(index.check_pin(&held).unwrap().waiting, [second.hash]);
    let mut next = index.next_pin(&held);
    assert_eq!(next, pin(&[&first, &second]));
    assert!(next.release(&second.hash));
    assert!(!next.release(&second.hash));
    assert_eq!(next, pin(&[&first]));
}

// The next version

#[test]
fn a_waiting_version_counts_once_somebody_names_it() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let bobs = store.write(&bob, &[&first], &empty());
    let own = store.write(&founder, &[&first], &empty());
    store.append(&founder, remove(bob.user()));
    store.rotate(&founder);
    let index = store.judged(&[&first, &bobs, &own]);
    let parents = index.next_parents(&[]).unwrap();
    assert_eq!((parents.version, parents.prev), (3, Some(own.hash)));
    assert!(parents.merges.is_empty());
    let parents = index.next_parents(&[bobs.hash]).unwrap();
    assert_eq!(parents.version, 3);
    assert_eq!(parents.merges.len(), 1);
    assert_eq!(
        index.next_parents(&[own.hash]),
        Err(AdoptError::NotWaiting(own.hash))
    );
    let mut payload = store.payload(&[], &empty());
    payload.version = parents.version;
    payload.prev = parents.prev;
    payload.merges = parents.merges;
    let adopting = sign(&founder, payload);
    let index = store.judged(&[&first, &bobs, &own, &adopting]);
    assert_eq!(standing(&index, &bobs), Standing::Counts);
    assert_eq!(tips(&index), [adopting.hash]);
}

#[test]
fn a_store_whose_versions_all_wait_is_not_empty() {
    let (founder, mut store) = founded();
    assert_eq!(store.judged(&[]).view(), View::Empty);
    assert_eq!(store.judged(&[]).next_parents(&[]).unwrap().version, 1);
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let bobs = store.write(&bob, &[], &empty());
    store.append(&founder, remove(bob.user()));
    let index = store.judged(&[&bobs]);
    let View::OnlyWaiting(waiting) = index.view() else {
        panic!("{:?}", index.view());
    };
    assert_eq!(waiting[0].hash, bobs.hash);
    assert_eq!(waiting[0].authors, [bob.id()]);
    assert_eq!(index.next_parents(&[]), Err(AdoptError::OnlyWaiting));
    assert_eq!(merge(&index, |_| Some(empty())), None);
    let parents = index.next_parents(&[bobs.hash]).unwrap();
    assert_eq!((parents.version, parents.prev), (2, Some(bobs.hash)));
}

// Merging

/// Judges `versions` and merges the view with the store's keys.
fn merged(store: &Store, versions: &[&Written]) -> pasejo_protocol::filestore::merge::Merged {
    let opened = store.open_as(store.founder()).unwrap();
    let index = store.judged_by(&opened, versions);
    merge(&index, |version| open_version(&opened, version).ok()).unwrap()
}

/// The side that a merge takes first: the one with the lower hash, as both
/// have one number.
fn by_order<'a>(a: &'a Written, b: &'a Written) -> (&'a Written, &'a Written) {
    if a.hash < b.hash { (a, b) } else { (b, a) }
}

#[test]
fn changes_to_different_names_all_arrive() {
    let (founder, store) = founded();
    let [a, b, c, d] = [1, 2, 3, 4].map(|mark| entry(Id::random(), 1, mark));
    let base = store.write(&founder, &[], &plain(&[("a", &a), ("b", &b)]));
    let a2 = entry(a.id, 2, 5);
    let edits = store.write(&founder, &[&base], &plain(&[("a", &a2), ("b", &b)]));
    let adds = store.write(
        &founder,
        &[&base],
        &plain(&[("a", &a), ("b", &b), ("c", &c)]),
    );
    let deletes = store.write(&founder, &[&base], &plain(&[("a", &a), ("d", &d)]));
    let result = merged(&store, &[&base, &edits, &adds, &deletes]);
    assert_eq!(result.plain, plain(&[("a", &a2), ("c", &c), ("d", &d)]));
    assert!(result.conflicts.is_empty());
    assert!(result.unreadable.is_empty());
}

#[test]
fn two_edits_of_one_name_keep_the_first_and_report_the_other() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    let sides = [2, 3].map(|mark| {
        let edit = entry(a.id, 2, mark);
        (
            store.write(&founder, &[&base], &plain(&[("a", &edit)])),
            edit,
        )
    });
    let (first, second) = by_order(&sides[0].0, &sides[1].0);
    let edit_of = |version: &Written| {
        let side = sides.iter().find(|side| side.0.hash == version.hash);
        side.unwrap().1.clone()
    };
    let expected = NameConflict::Entry {
        kind: Kind::Secret,
        name: "a".into(),
        current: Some(edit_of(first)),
        other: Some(edit_of(second)),
        version: second.hash,
    };
    // Two devices that read the files in another order agree.
    for versions in [
        [&base, &sides[0].0, &sides[1].0],
        [&sides[1].0, &sides[0].0, &base],
    ] {
        let result = merged(&store, &versions);
        assert_eq!(result.plain, plain(&[("a", &edit_of(first))]));
        assert_eq!(result.conflicts, std::slice::from_ref(&expected));
    }
    // The same edit on both sides is none.
    let again = store.write(&founder, &[&base], &plain(&[("a", &sides[0].1)]));
    let result = merged(&store, &[&base, &sides[0].0, &again]);
    assert!(result.conflicts.is_empty());
}

#[test]
fn a_higher_version_number_comes_first() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    // Without the number, half of these would be decided by hash.
    for mark in 10..16 {
        let long = entry(a.id, 2, mark);
        let short = entry(a.id, 2, mark + 100);
        let step = store.write(&founder, &[&base], &plain(&[("a", &long)]));
        let tip = store.write(&founder, &[&step], &plain(&[("a", &long)]));
        let side = store.write(&founder, &[&base], &plain(&[("a", &short)]));
        let result = merged(&store, &[&base, &step, &tip, &side]);
        assert_eq!(result.plain, plain(&[("a", &long)]));
        assert_eq!(result.conflicts.len(), 1);
    }
}

#[test]
fn the_same_change_on_both_sides_is_no_conflict() {
    let (founder, store) = founded();
    let [a, b] = [1, 2].map(|mark| entry(Id::random(), 1, mark));
    let base = store.write(&founder, &[], &plain(&[("a", &a), ("b", &b)]));
    let renamed = |names: &[(&str, &_)]| {
        let mut plain = plain(names);
        plain.label = "Home".into();
        plain
    };
    let one = store.write(&founder, &[&base], &renamed(&[("b", &b)]));
    let two = store.write(&founder, &[&base], &renamed(&[]));
    let result = merged(&store, &[&base, &one, &two]);
    assert_eq!(result.plain, renamed(&[]));
    assert!(result.conflicts.is_empty(), "{:?}", result.conflicts);
}

#[test]
fn an_edit_wins_over_a_deletion() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    for mark in 10..16 {
        let edit = entry(a.id, 2, mark);
        let edited = store.write(&founder, &[&base], &plain(&[("a", &edit)]));
        let deleted = store.write(&founder, &[&base], &empty());
        let result = merged(&store, &[&base, &edited, &deleted]);
        assert_eq!(result.plain, plain(&[("a", &edit)]));
        assert_eq!(
            result.conflicts,
            [NameConflict::Entry {
                kind: Kind::Secret,
                name: "a".into(),
                current: Some(edit),
                other: None,
                version: deleted.hash,
            }]
        );
    }
}

#[test]
fn a_rename_next_to_an_edit_reports_the_shared_object() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let edit = entry(a.id, 2, 2);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    let renamed = store.write(&founder, &[&base], &plain(&[("b", &a)]));
    let edited = store.write(&founder, &[&base], &plain(&[("a", &edit)]));
    let result = merged(&store, &[&base, &renamed, &edited]);
    assert_eq!(result.plain, plain(&[("a", &edit), ("b", &a)]));
    assert!(result.conflicts.contains(&NameConflict::SharedId {
        id: a.id,
        names: vec![(Kind::Secret, "a".into()), (Kind::Secret, "b".into())],
    }));
}

#[test]
fn three_edits_of_one_name_leave_every_other_value_reachable() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    let mut tips: Vec<(Written, _)> = [2, 3, 4]
        .map(|mark| {
            let edit = entry(a.id, 2, mark);
            (
                store.write(&founder, &[&base], &plain(&[("a", &edit)])),
                edit,
            )
        })
        .into();
    tips.sort_by_key(|tip| tip.0.hash);
    let result = merged(&store, &[&base, &tips[0].0, &tips[1].0, &tips[2].0]);
    assert_eq!(result.plain, plain(&[("a", &tips[0].1)]));
    let others: Vec<_> = result
        .conflicts
        .iter()
        .map(|conflict| match conflict {
            NameConflict::Entry {
                current,
                other,
                version,
                ..
            } => {
                assert_eq!(current.as_ref(), Some(&tips[0].1));
                (*version, other.clone().unwrap())
            }
            other => panic!("{other:?}"),
        })
        .collect();
    assert_eq!(
        others,
        [
            (tips[1].0.hash, tips[1].1.clone()),
            (tips[2].0.hash, tips[2].1.clone())
        ]
    );
}

#[test]
fn label_and_settings_merge_by_themselves() {
    let (founder, store) = founded();
    let base = store.write(&founder, &[], &empty());
    for mark in 0..6 {
        let side = |label: &str, uri: &str, passkeys| {
            let mut index = plain(&[("salt", &entry(Id::random(), 1, mark))]);
            index.label = label.into();
            index.settings.uri_keys = vec![uri.into()];
            index.settings.passkeys = passkeys;
            index
        };
        let a = store.write(&founder, &[&base], &side("home", "url", Some(true)));
        let b = store.write(&founder, &[&base], &side("family", "url", Some(false)));
        let (first, _) = by_order(&a, &b);
        let result = merged(&store, &[&base, &a, &b]);
        let label = if first.hash == a.hash {
            "home"
        } else {
            "family"
        };
        assert_eq!(result.plain.label, label);
        assert_eq!(result.plain.settings.uri_keys, ["url"]);
        // The store that refuses passkeys stays one, whoever comes first.
        assert_eq!(result.plain.settings.passkeys, Some(false));
        assert!(result.conflicts.contains(&NameConflict::Setting {
            other: Setting::Passkeys(Some(true)),
            version: a.hash,
        }));
    }
}

#[test]
fn a_criss_cross_history_merges_against_the_merged_bases() {
    // Both sides merged the same two versions, so both are newest common
    // ancestors. Against either one alone, the entry the other added and one
    // side deleted again would come back.
    let (founder, store) = founded();
    let [x, y, p, q] = [1, 2, 3, 4].map(|mark| entry(Id::random(), 1, mark));
    let base = store.write(&founder, &[], &plain(&[("x", &x), ("y", &y)]));
    let a = store.write(
        &founder,
        &[&base],
        &plain(&[("x", &x), ("y", &y), ("p", &p)]),
    );
    let b = store.write(
        &founder,
        &[&base],
        &plain(&[("x", &x), ("y", &y), ("q", &q)]),
    );
    let both = [("x", &x), ("y", &y), ("p", &p), ("q", &q)];
    let left = store.write(&founder, &[&a, &b], &plain(&both[..3]));
    let right = store.write(&founder, &[&a, &b], &plain(&[both[0], both[1], both[3]]));
    let result = merged(&store, &[&base, &a, &b, &left, &right]);
    assert_eq!(result.plain, plain(&both[..2]));
    assert!(result.conflicts.is_empty(), "{:?}", result.conflicts);
}

#[test]
fn two_first_versions_merge_against_the_empty_index() {
    let (founder, store) = founded();
    let [a, b] = [1, 2].map(|mark| entry(Id::random(), 1, mark));
    let one = store.write(&founder, &[], &plain(&[("a", &a)]));
    let two = store.write(&founder, &[], &plain(&[("b", &b)]));
    let result = merged(&store, &[&one, &two]);
    assert_eq!(result.plain, plain(&[("a", &a), ("b", &b)]));
    assert!(result.conflicts.is_empty());
}

#[test]
fn a_version_that_does_not_decrypt_changes_nothing() {
    let (founder, store) = founded();
    let a = entry(Id::random(), 1, 1);
    let edit = entry(a.id, 2, 2);
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    let edited = store.write(&founder, &[&base], &plain(&[("a", &edit)]));
    let mut payload = store.payload(&[&base], &empty());
    payload.index.0[0] ^= 1;
    let broken = sign(&founder, payload);
    for versions in [vec![&base, &broken], vec![&base, &edited, &broken]] {
        let result = merged(&store, &versions);
        let expected = if versions.len() == 2 { &a } else { &edit };
        assert_eq!(result.plain, plain(&[("a", expected)]));
        assert_eq!(result.unreadable, [broken.hash]);
        assert!(result.conflicts.is_empty());
    }
}

#[test]
fn adopted_versions_merge_with_the_tips() {
    let (founder, mut store) = founded();
    let bob = store.person(&founder, RoleChange::Member, StoreRoleChange::Writer);
    let [a, b] = [1, 2].map(|mark| entry(Id::random(), 1, mark));
    let base = store.write(&founder, &[], &plain(&[("a", &a)]));
    let bobs = store.write(&bob, &[&base], &plain(&[("a", &a), ("b", &b)]));
    store.append(&founder, remove(bob.user()));
    let opened = store.open_as(founder.id()).unwrap();
    let index = store.judged_by(&opened, &[&base, &bobs]);
    let open = |version: &_| open_version(&opened, version).ok();
    assert_eq!(merge(&index, open).unwrap().plain, plain(&[("a", &a)]));
    let result = merge_versions(&index, [base.hash, bobs.hash], open);
    assert_eq!(result.plain, plain(&[("a", &a), ("b", &b)]));
}

// Commits

fn commit(version: &Written, objects: Vec<SealedObject>) -> Commit {
    Commit {
        index: version.envelope.clone(),
        lookup: None,
        objects,
    }
}

#[test]
fn a_commit_builds_on_the_head_and_every_tip() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let reader = store.member(&founder, StoreRoleChange::Reader);
    let first = store.write(&founder, &[], &empty());
    let a = store.write(&founder, &[&first], &empty());
    let b = store.write(&bob, &[&first], &empty());
    let index = store.judged(&[&first, &a, &b]);
    let check = |version: &Written| {
        check_serialized_commit(&store.log, &index, &commit(version, Vec::new()))
            .map_err(|refusal| (refusal.code, refusal.current_version))
    };
    // A commit authored offline arrives later, so its time is not judged.
    let mut payload = store.payload(&[&a, &b], &empty());
    payload.time = 1;
    assert_eq!(check(&sign(&founder, payload.clone())), Ok(payload.clone()));
    let conflict = Err((ErrorCode::Conflict, Some(2)));
    assert_eq!(check(&store.write(&founder, &[&a], &empty())), conflict);
    assert_eq!(check(&store.write(&founder, &[&first], &empty())), conflict);
    assert_eq!(check(&store.write(&founder, &[], &empty())), conflict);
    assert_eq!(
        check(&store.write(&founder, &[&a, &b, &first], &empty())),
        conflict
    );
    let old_head = IndexPayload {
        log_head: store.log.entries()[3].hash(),
        ..payload.clone()
    };
    assert_eq!(check(&sign(&founder, old_head)), conflict);
    let repeated = IndexPayload {
        merges: vec![payload.merges[0]; 2],
        ..payload.clone()
    };
    assert_eq!(check(&sign(&founder, repeated)), conflict);
    let skipping = IndexPayload {
        version: 4,
        ..payload.clone()
    };
    assert_eq!(check(&sign(&founder, skipping)), conflict);
    let bad = Err((ErrorCode::BadRequest, None));
    assert_eq!(check(&sign(&reader, payload.clone())), bad);
    let mut double = sign(&founder, payload.clone());
    double
        .envelope
        .add_signature(Context::Index, bob.id(), &bob.key)
        .unwrap();
    assert_eq!(check(&double), bad);
    let elsewhere = IndexPayload {
        store: Id::random(),
        ..payload.clone()
    };
    assert_eq!(check(&sign(&founder, elsewhere)), bad);
    // The uploaded objects are the ones the index names.
    let named = IndexPayload {
        changed: vec![Id::random()],
        ..payload
    };
    assert_eq!(check(&sign(&founder, named)), bad);
}

#[test]
fn a_commit_under_an_old_epoch_is_refused_at_the_current_head() {
    let (founder, mut store) = founded();
    let first = store.write(&founder, &[], &empty());
    store.rotate(&founder);
    let index = store.judged(&[&first]);
    let check = |payload: IndexPayload| {
        let version = sign(&founder, payload);
        check_serialized_commit(&store.log, &index, &commit(&version, Vec::new()))
            .map(|payload| payload.epoch)
            .map_err(|refusal| refusal.code)
    };
    let payload = store.payload(&[&first], &empty());
    assert_eq!(check(payload.clone()), Ok(1));
    let old = IndexPayload {
        epoch: 0,
        ..payload
    };
    assert_eq!(check(old), Err(ErrorCode::BadRequest));
}

#[test]
fn nothing_is_committed_while_something_blocks() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let first = store.write(&founder, &[], &empty());
    let missing = store.write(&bob, &[&first], &empty());
    let ahead = store.write(&bob, &[&missing], &empty());
    let refused = |store: &Store, versions: &[&Written]| {
        let index = store.judged(versions);
        let next = store.write(&founder, &[&first], &empty());
        check_serialized_commit(&store.log, &index, &commit(&next, Vec::new()))
            .err()
            .map(|refusal| refusal.message)
    };
    assert_eq!(refused(&store, &[&first]), None);
    let message = refused(&store, &[&first, &ahead]).unwrap();
    assert!(message.contains("missing"), "{message}");
    store.append(&founder, remove(bob.user()));
    let message = refused(&store, &[&first]).unwrap();
    assert!(message.contains("keys"), "{message}");
    store.rotate(&founder);
    assert_eq!(refused(&store, &[&first]), None);
}

#[test]
fn a_commit_adopts_a_waiting_version_and_never_starts_over_next_to_one() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let bobs = store.write(&bob, &[], &empty());
    store.append(&founder, remove(bob.user()));
    store.rotate(&founder);
    let index = store.judged(&[&bobs]);
    let check = |version: &Written| {
        check_serialized_commit(&store.log, &index, &commit(version, Vec::new()))
            .map_err(|refusal| refusal.code)
    };
    let fresh = store.write(&founder, &[], &empty());
    assert_eq!(check(&fresh), Err(ErrorCode::Conflict));
    assert!(check(&store.write(&founder, &[&bobs], &empty())).is_ok());
}

// Leftovers

fn keys_of(epoch: u64) -> FilePath {
    FilePath::Keys {
        epoch,
        device: Id([3; 16]),
        file: Hash([1; 32]),
    }
}

fn chain_of(epoch: u64) -> FilePath {
    FilePath::Chain {
        epoch,
        file: Hash([1; 32]),
    }
}

fn lookup(mark: u8) -> FilePath {
    FilePath::Lookup {
        file: Hash([mark; 32]),
    }
}

/// What `store`, opened as `opened`, lists of `paths`.
fn leftovers(
    store: &Store,
    opened: &Opened,
    versions: &[&Written],
    paths: &[FilePath],
) -> Vec<FilePath> {
    store
        .judged_by(opened, versions)
        .leftovers(opened, paths.iter().copied(), |version| {
            open_version(opened, version).ok()
        })
}

#[test]
fn leftovers_are_the_files_nothing_refers_to() {
    let (founder, mut store) = founded();
    let bob = store.member(&founder, StoreRoleChange::Writer);
    let [used, waiting, unused] = [1, 2, 3].map(|mark| entry(Id::random(), 1, mark));
    let mut payload = store.payload(&[], &plain(&[("a", &used)]));
    payload.lookup_hash = Some(Hash([5; 32]));
    let base = sign(&founder, payload);
    let bobs = store.write(&bob, &[&base], &plain(&[("a", &used), ("b", &waiting)]));
    store.append(&founder, remove(bob.user()));
    // An invalid version neither names a file nor shows that one is missing.
    let mut payload = store.payload(&[&base], &plain(&[("c", &unused)]));
    payload.version = 9;
    payload.log_head = Hash([7; 32]);
    let invalid = sign(&founder, payload);

    let kept = [
        FilePath::Format,
        FilePath::of_object(&used),
        FilePath::of_object(&waiting),
        lookup(5),
        keys_of(0),
        chain_of(0),
        FilePath::Log {
            seq: 99,
            file: Hash([1; 32]),
        },
        FilePath::Index {
            version: 99,
            file: Hash([1; 32]),
        },
    ];
    let left = [
        FilePath::of_object(&unused),
        FilePath::of_object(&entry(used.id, 1, 8)),
        lookup(6),
        keys_of(1),
        chain_of(1),
    ];
    let opened = store.open_as(founder.id()).unwrap();
    let paths: Vec<FilePath> = kept.iter().chain(&left).copied().collect();
    assert_eq!(
        leftovers(&store, &opened, &[&base, &bobs, &invalid], &paths),
        left
    );
}

#[test]
fn nothing_is_left_over_while_a_transfer_is_under_way() {
    let (founder, mut store) = founded();
    let [old, new] = [1, 2].map(|mark| entry(Id::random(), u64::from(mark), mark));
    let first = store.write(&founder, &[], &plain(&[("a", &old)]));
    let second = store.write(&founder, &[&first], &plain(&[("a", &new)]));
    let before = store.clone();
    store.rotate(&founder);
    let third = store.write(&founder, &[&second], &plain(&[("a", &new)]));
    let paths = [
        FilePath::of_object(&old),
        FilePath::of_object(&new),
        lookup(5),
        keys_of(1),
        chain_of(1),
    ];
    // The entry of the rotation and the version between are not there yet,
    // and neither is the wrapping of the new epoch.
    let partial = before.open_as(founder.id()).unwrap();
    assert_eq!(partial.ahead, [0_u64; 0]);
    let none: [FilePath; 0] = [];
    assert_eq!(
        leftovers(&before, &partial, &[&first, &third], &paths),
        none
    );
    // Each missing file is enough by itself: the log entry of a version
    // whose index opens,
    let mut later = before.clone();
    later.append(&founder, settings(&before));
    let ahead = later.write(&founder, &[&second], &plain(&[("a", &new)]));
    assert!(
        open_version(
            &partial,
            before.judged(&[&ahead]).versions().next().unwrap()
        )
        .is_ok()
    );
    let versions = [&first, &second, &ahead];
    assert_eq!(leftovers(&before, &partial, &versions, &paths), none);
    // a parent,
    let all = [&first, &second, &third];
    let whole = store.open_as(founder.id()).unwrap();
    assert_eq!(leftovers(&store, &whole, &[&first, &third], &paths), none);
    // or what opens an index.
    let index = store.judged_by(&whole, &all);
    let listed = index.leftovers(&whole, paths, |version| {
        (version.hash != second.hash)
            .then(|| open_version(&whole, version).ok())
            .flatten()
    });
    assert_eq!(listed, none);
    assert_eq!(leftovers(&store, &whole, &all, &paths), [lookup(5)]);
}

#[test]
fn a_rotation_whose_entry_is_missing_keeps_its_wrappings_and_links() {
    let (founder, mut store) = founded();
    let first = store.write(&founder, &[], &empty());
    let paths = [keys_of(1), chain_of(1), keys_of(2), lookup(5)];
    let listed = |store: &Store, opened: &Opened| leftovers(store, opened, &[&first], &paths);
    let opened = store.open_as(founder.id()).unwrap();
    assert_eq!(listed(&store, &opened), paths);

    // The device holds the new keys before it has the entry.
    let before = store.clone();
    store.rotate(&founder);
    let opened = store.open_files(founder.id(), &before.files).unwrap();
    assert_eq!(opened.ahead, [1]);
    assert_eq!(listed(&store, &opened), paths[2..]);

    // The entry is there and the keys are not.
    let opened = before.open_files(founder.id(), &store.files).unwrap();
    assert!(opened.unreadable());
    assert_eq!(listed(&before, &opened), paths[3..]);

    // The entry of a newer release may be the rotation.
    let time = before.log.state().last_time + 1;
    let entry = next_entry(&before.log, founder.id(), time, settings(&before));
    let mut json = serde_json::to_value(&entry).unwrap();
    json["kind"] = "store.future".into();
    let newer = Envelope::seal(Context::LogEntry, &json, founder.id(), &founder.key).unwrap();
    let mut files = before.files.clone();
    files.push(before.seal(&newer));
    let opened = before.open_files(founder.id(), &files).unwrap();
    assert_eq!(listed(&before, &opened), paths[3..]);
}

#[test]
fn another_branch_of_the_log_keeps_its_wrappings_and_objects() {
    let f = forked();
    let files = union(&f.kept, &f.withdrawn);
    let founder = f.founder.id();
    let opened = f.kept.open_pinned(founder, f.kept.pin(), &files).unwrap();
    let object = entry(Id::random(), 1, 1);
    let foreign = f
        .withdrawn
        .write(&f.founder, &[&f.first], &plain(&[("a", &object)]));
    let paths = [FilePath::of_object(&object), keys_of(1), lookup(5)];
    let versions = [&f.first, &f.on_kept, &foreign];
    assert_eq!(leftovers(&f.kept, &opened, &versions, &paths), paths[2..]);
}

/// Opens a store of 1,000 versions and 200 entries twice. Run it with
/// `cargo test --release -p pasejo-protocol --test filestore_index -- --ignored
/// --nocapture`.
#[test]
#[ignore = "a measurement for a release build"]
fn opening_a_long_history_twice() {
    let (founder, mut store) = founded();
    while store.log.entries().len() < 200 {
        store.append(&founder, settings(&store.clone()));
    }
    let mut versions = vec![store.write(&founder, &[], &empty())];
    while versions.len() < 1000 {
        let next = store.write(&founder, &[versions.last().unwrap()], &empty());
        versions.push(next);
    }
    let versions: Vec<&Written> = versions.iter().collect();
    let open = || {
        let start = std::time::Instant::now();
        let index = store.judged(&versions);
        let took = start.elapsed();
        assert_eq!(tips(&index), [versions[999].hash]);
        took
    };
    println!("first opening: {:?}", open());
    // The fastest of several is the one other programs disturbed least.
    let again = (0..20).map(|_| open()).min().unwrap();
    println!("opening again: {again:?}");
}
