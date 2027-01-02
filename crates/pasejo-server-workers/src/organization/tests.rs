// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use futures::future::join_all;
use pasejo_protocol::api::Commit;
use pasejo_server_core::storage::{
    DailyAllowance, LogStorage, MemberStorage, NewEpoch, NewOrg, NewUser,
};

use super::*;
use crate::memory::{Memory, ready};

pub fn envelope(byte: u8) -> Envelope {
    Envelope {
        payload: Bytes(vec![byte; 4]),
        signatures: Vec::new(),
    }
}

pub fn open() -> OrganizationDatabase<Memory> {
    OrganizationDatabase::open(Memory::new()).unwrap()
}

/// An organization with its genesis and one empty store.
pub fn founded() -> (OrganizationDatabase<Memory>, Id, Id) {
    let db = open();
    let org = Id::random();
    let store = Id::random();
    let genesis = envelope(0);
    assert!(
        ready(db.create_org(NewOrg {
            org,
            name: "Acme",
            created: 1,
            genesis: &genesis,
            time: 1,
        }))
        .unwrap()
    );
    ready(db.create_store(org, store, 1)).unwrap();
    (db, org, store)
}

fn object(id: Id, version: u64) -> SealedObject {
    SealedObject {
        id,
        version,
        epoch: 1,
        ciphertext: Bytes(vec![u8::try_from(version % 256).unwrap(); 8]),
    }
}

fn commit(index: u8, objects: Vec<SealedObject>) -> Commit {
    Commit {
        index: envelope(index),
        lookup: Some(Bytes(vec![index])),
        objects,
    }
}

fn plan(store: Id, expected: u64, commit: &Commit, now: Millis) -> CommitPlan<'_> {
    CommitPlan {
        store,
        device: Id::random(),
        expected,
        version: expected + 1,
        commit,
        now,
        allowance: None,
    }
}

#[test]
fn schemas_apply_twice_without_harm() {
    let db = open();
    schema::apply(&db.db, schema::ORGANIZATION).unwrap();
    assert_eq!(
        db.db
            .one("SELECT COUNT(*) AS n FROM schema_migrations", &[])
            .unwrap()
            .uint("n")
            .unwrap(),
        schema::ORGANIZATION.len() as u64
    );
}

#[test]
fn an_organization_is_created_once_with_its_genesis() {
    let (db, org, _) = founded();
    let again = envelope(9);
    assert!(
        !ready(db.create_org(NewOrg {
            org,
            name: "Other",
            created: 2,
            genesis: &again,
            time: 2,
        }))
        .unwrap()
    );
    assert_eq!(ready(db.log_last_seq(org)).unwrap(), Some(0));
    assert_eq!(ready(db.log_after(org, None)).unwrap(), vec![envelope(0)]);
    assert_eq!(ready(db.log_last_seq(Id::random())).unwrap(), None);
}

#[test]
fn concurrent_appends_at_one_sequence_number_admit_exactly_one() {
    let (db, org, _) = founded();
    let entries: Vec<Envelope> = (1..=8).map(envelope).collect();
    let admitted: Vec<bool> = ready(join_all(
        entries.iter().map(|entry| db.append_log(org, 1, entry, 5)),
    ))
    .into_iter()
    .map(Result::unwrap)
    .collect();
    assert_eq!(admitted.iter().filter(|admitted| **admitted).count(), 1);
    assert!(admitted[0]);
    assert_eq!(
        ready(db.log_after(org, Some(0))).unwrap(),
        vec![envelope(1)]
    );
}

#[test]
fn a_spent_daily_allowance_refuses_the_commit_and_writes_nothing() {
    let (db, org, store) = founded();
    let allowance = Some(DailyAllowance {
        org,
        day: 3,
        limit: 1,
    });
    let first = commit(1, vec![object(Id::random(), 1)]);
    let second = commit(2, vec![object(Id::random(), 1)]);
    let third = commit(3, vec![object(Id::random(), 1)]);
    assert_eq!(
        ready(db.commit(CommitPlan {
            allowance,
            ..plan(store, 0, &first, 10)
        }))
        .unwrap(),
        CommitOutcome::Written
    );
    assert_eq!(
        ready(db.commit(CommitPlan {
            allowance,
            ..plan(store, 1, &second, 11)
        }))
        .unwrap(),
        CommitOutcome::AllowanceSpent
    );
    // The next day counts afresh.
    assert_eq!(
        ready(db.commit(CommitPlan {
            allowance: Some(DailyAllowance {
                org,
                day: 4,
                limit: 1,
            }),
            ..plan(store, 1, &third, 12)
        }))
        .unwrap(),
        CommitOutcome::Written
    );
}

#[test]
fn concurrent_commits_to_one_version_write_exactly_one() {
    let (db, org, store) = founded();
    let commits: Vec<Commit> = (1..=8)
        .map(|index| commit(index, vec![object(Id::random(), 1)]))
        .collect();
    let outcomes: Vec<CommitOutcome> = ready(join_all(
        commits
            .iter()
            .map(|commit| db.commit(plan(store, 0, commit, 10))),
    ))
    .into_iter()
    .map(Result::unwrap)
    .collect();
    assert_eq!(outcomes[0], CommitOutcome::Written);
    assert!(
        outcomes[1..]
            .iter()
            .all(|outcome| *outcome == CommitOutcome::VersionMoved)
    );
    let head = ready(db.store_head(org, store)).unwrap().unwrap();
    assert_eq!(head.version, 1);
    assert_eq!(head.index_hash, Some(envelope(1).hash()));
    assert_eq!(ready(db.latest_objects(store)).unwrap().len(), 1);
    assert_eq!(ready(db.index_versions(store)).unwrap().len(), 1);
}

#[test]
fn a_stale_object_version_writes_nothing() {
    let (db, org, store) = founded();
    let id = Id::random();
    let first = commit(1, vec![object(id, 3)]);
    assert_eq!(
        ready(db.commit(plan(store, 0, &first, 10))).unwrap(),
        CommitOutcome::Written
    );
    let stale = commit(2, vec![object(Id::random(), 1), object(id, 3)]);
    assert_eq!(
        ready(db.commit(plan(store, 1, &stale, 11))).unwrap(),
        CommitOutcome::StaleObjectVersion
    );
    let head = ready(db.store_head(org, store)).unwrap().unwrap();
    assert_eq!(head.version, 1);
    assert_eq!(
        ready(db.latest_objects(store)).unwrap(),
        vec![object(id, 3)]
    );
    assert_eq!(ready(db.index(store, 2)).unwrap(), None);
    let lookup = ready(db.store_lookup(org, store)).unwrap().unwrap();
    assert_eq!(lookup.lookup, Some(vec![1]));
}

#[test]
fn a_commit_to_an_unknown_store_writes_nothing() {
    let (db, _, _) = founded();
    let next = commit(1, vec![object(Id::random(), 1)]);
    let unknown = Id::random();
    assert_eq!(
        ready(db.commit(plan(unknown, 0, &next, 10))).unwrap(),
        CommitOutcome::VersionMoved
    );
    assert!(ready(db.latest_objects(unknown)).unwrap().is_empty());
}

#[test]
fn commits_keep_the_last_versions_of_each_object() {
    let (db, _, store) = founded();
    let id = Id::random();
    for version in 1..=HISTORY + 3 {
        let next = commit(1, vec![object(id, version)]);
        assert_eq!(
            ready(db.commit(plan(store, version - 1, &next, version))).unwrap(),
            CommitOutcome::Written
        );
    }
    let latest = HISTORY + 3;
    assert_eq!(
        ready(db.latest_object_version(store, id)).unwrap(),
        Some(latest)
    );
    assert!(
        ready(db.object(store, id, latest - HISTORY + 1))
            .unwrap()
            .is_some()
    );
    assert!(
        ready(db.object(store, id, latest - HISTORY))
            .unwrap()
            .is_none()
    );
    assert!(ready(db.object_written_after(store, id, latest - 1)).unwrap());
    assert!(!ready(db.object_written_after(store, id, latest)).unwrap());
}

#[test]
fn wrappings_are_replaced_only_when_asked() {
    let (db, _, store) = founded();
    let device = Id::random();
    let upload = |byte: u8, full: bool| WrappingUpload {
        device,
        full,
        ciphertext: Bytes(vec![byte]),
    };
    assert_eq!(
        ready(db.put_wrappings(store, 1, Id::random(), false, &[upload(1, true)])).unwrap(),
        1
    );
    assert_eq!(
        ready(db.put_wrappings(store, 1, Id::random(), false, &[upload(2, false)])).unwrap(),
        0
    );
    assert_eq!(
        ready(db.held_wrapping(store, 1, device)).unwrap(),
        Some(true)
    );
    assert_eq!(
        ready(db.put_wrappings(store, 1, Id::random(), true, &[upload(3, false)])).unwrap(),
        1
    );
    let held = ready(db.wrappings(store, device)).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].ciphertext, Bytes(vec![3]));
    assert_eq!(
        ready(db.wrapped_devices(store, 1)).unwrap(),
        BTreeMap::from([(device, false)])
    );
}

#[test]
fn a_purge_deletes_the_named_wrappings_and_the_objects_of_its_epochs() {
    let (db, _, store) = founded();
    let (kept, purged) = (Id::random(), Id::random());
    for epoch in [1, 2] {
        let uploads: Vec<_> = [kept, purged]
            .into_iter()
            .map(|device| WrappingUpload {
                device,
                full: true,
                ciphertext: Bytes(vec![1]),
            })
            .collect();
        ready(db.put_wrappings(store, epoch, Id::random(), false, &uploads)).unwrap();
    }
    let id = Id::random();
    let next = commit(1, vec![object(id, 1)]);
    assert_eq!(
        ready(db.commit(plan(store, 0, &next, 1))).unwrap(),
        CommitOutcome::Written
    );
    assert_eq!(ready(db.all_wrappings(store)).unwrap().len(), 4);
    assert_eq!(
        ready(db.purge_wrappings(store, &[(1, purged), (2, purged), (3, purged)], &[1])).unwrap(),
        (2, 1)
    );
    let left = ready(db.all_wrappings(store)).unwrap();
    assert_eq!(
        left.iter().map(|w| (w.epoch, w.device)).collect::<Vec<_>>(),
        vec![(1, kept), (2, kept)]
    );
    assert!(ready(db.latest_objects(store)).unwrap().is_empty());
}

#[test]
fn chain_links_read_back_in_epoch_order() {
    let (db, org, store) = founded();
    for (seq, epoch) in [(1, 3), (2, 2)] {
        let link = link(epoch);
        let keys = new_epoch(store, epoch, Some(&link), &[]);
        assert!(ready(db.append_epoch(org, seq, &envelope(1), 1, keys)).unwrap());
    }
    let epochs: Vec<u64> = ready(db.chain(store))
        .unwrap()
        .iter()
        .map(|link| link.epoch)
        .collect();
    assert_eq!(epochs, vec![2, 3]);
}

fn link(epoch: u64) -> ChainLink {
    ChainLink {
        epoch,
        prev_names: Bytes(vec![1]),
        prev_data: Bytes(vec![2]),
    }
}

fn new_epoch<'a>(
    store: Id,
    epoch: u64,
    chain: Option<&'a ChainLink>,
    wrappings: &'a [WrappingUpload],
) -> NewEpoch<'a> {
    NewEpoch {
        store,
        epoch,
        uploader: Id([5; 16]),
        chain,
        wrappings,
    }
}

#[test]
fn an_epoch_is_stored_with_its_keys_or_not_at_all() {
    let (db, org, store) = founded();
    let wrapping = |byte, full| WrappingUpload {
        device: Id([byte; 16]),
        full,
        ciphertext: Bytes(vec![byte]),
    };
    let stored = || {
        (
            ready(db.log_last_seq(org)).unwrap(),
            ready(db.chain(store)).unwrap(),
            ready(db.all_wrappings(store)).unwrap(),
        )
    };
    let link = link(1);
    let winner = [wrapping(1, true), wrapping(2, false)];
    let keys = new_epoch(store, 1, Some(&link), &winner);
    assert!(ready(db.append_epoch(org, 1, &envelope(1), 1, keys)).unwrap());
    let first = stored();
    assert_eq!(first.0, Some(1));
    assert_eq!(first.1, vec![link.clone()]);
    assert_eq!(
        first
            .2
            .iter()
            .map(|wrapping| (wrapping.epoch, wrapping.device, wrapping.full))
            .collect::<Vec<_>>(),
        vec![(1, Id([1; 16]), true), (1, Id([2; 16]), false)]
    );

    // Another entry holds the sequence number.
    let loser = [wrapping(3, true)];
    let keys = new_epoch(store, 2, None, &loser);
    assert!(!ready(db.append_epoch(org, 1, &envelope(2), 1, keys)).unwrap());
    assert_eq!(stored(), first);
    // A wrapping that cannot be stored takes the entry with it.
    let twice = [wrapping(3, true), wrapping(3, true)];
    let keys = new_epoch(store, 2, None, &twice);
    assert!(ready(db.append_epoch(org, 2, &envelope(2), 1, keys)).is_err());
    assert_eq!(stored(), first);
}

#[test]
fn enrollments_carry_the_copy_of_their_user() {
    let (db, org, _) = founded();
    let user = Id::random();
    db.remember_user(
        NewUser {
            id: user,
            issuer: "urn:pasejo:passkey",
            subject: "s",
            email: "",
            name: "Ada",
            machine: false,
            created: 1,
        },
        true,
    )
    .unwrap();
    let record = pasejo_protocol::device::DeviceRecord {
        id: Id::random(),
        user,
        kind: pasejo_protocol::device::DeviceKind::Hpke,
        recipient: "r".into(),
        signing_key: crate::memory::test_key(7),
        label: "phone".into(),
        protection: None,
        attestation: None,
    };
    assert!(ready(db.put_enrollment(org, &record, 4)).unwrap());
    assert!(!ready(db.put_enrollment(org, &record, 5)).unwrap());
    let enrollments = ready(db.enrollments(org)).unwrap();
    assert_eq!(enrollments.len(), 1);
    assert_eq!(enrollments[0].record, record);
    assert_eq!(enrollments[0].user_name, "Ada");
    assert!(!enrollments[0].user_machine);
    assert!(enrollments[0].user_active);
    assert!(ready(db.has_enrollment(org, user)).unwrap());
    let machine = Id::random();
    db.remember_user(
        NewUser {
            id: machine,
            issuer: "urn:pasejo:machine",
            subject: "ci",
            email: "",
            name: "ci",
            machine: true,
            created: 2,
        },
        true,
    )
    .unwrap();
    let runner = pasejo_protocol::device::DeviceRecord {
        id: Id::random(),
        user: machine,
        signing_key: crate::memory::test_key(8),
        label: "runner".into(),
        ..record.clone()
    };
    assert!(ready(db.put_enrollment(org, &runner, 6)).unwrap());
    let flags: Vec<bool> = ready(db.enrollments(org))
        .unwrap()
        .iter()
        .map(|enrollment| enrollment.user_machine)
        .collect();
    assert_eq!(flags, [false, true]);
    ready(db.delete_enrollment(org, record.id)).unwrap();
    assert!(!ready(db.has_enrollment(org, user)).unwrap());
}

#[test]
fn join_requests_and_proposals_round_trip() {
    let (db, org, _) = founded();
    let user = Id::random();
    ready(db.put_join_request(org, user, 3)).unwrap();
    assert!(ready(db.put_join_request(org, user, 4)).is_err());
    assert_eq!(
        ready(db.join_requests(org)).unwrap(),
        BTreeMap::from([(user, 3)])
    );
    ready(db.delete_join_request(org, user)).unwrap();
    assert!(ready(db.join_requests(org)).unwrap().is_empty());

    let proposal = pasejo_protocol::api::Proposal {
        id: Id::random(),
        entry: envelope(4),
        created: 6,
    };
    ready(db.put_proposal(org, &proposal)).unwrap();
    ready(db.update_proposal(proposal.id, &envelope(5))).unwrap();
    let stored = ready(db.proposals(org)).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].entry, envelope(5));
    ready(db.delete_proposal(proposal.id)).unwrap();
    assert!(ready(db.proposals(org)).unwrap().is_empty());
}

mod audit {
    use pasejo_protocol::checkpoint::AuditEvent;
    use pasejo_protocol::envelope::Signature;
    use pasejo_protocol::tree::{TreeHead, TreeHeadPayload, TreeLeaf};
    use pasejo_server_core::error::ApiError;
    use pasejo_server_core::storage::{AuditHead, AuditStorage, NewCheckpoint, SealedEvent};

    use super::*;

    const CHAIN: &str = "org-chain";

    fn event(head: AuditHead, time: Millis) -> AuditEvent {
        AuditEvent {
            seq: head.seq + 1,
            time,
            org: None,
            actor_user: Some(Id::random()),
            actor_device: None,
            session_kind: None,
            ip: None,
            user_agent: None,
            action: "object.read".into(),
            store: Some(Id::random()),
            object: Some(Id::random()),
            version: None,
            outcome: "ok".into(),
            detail: None,
            prev_hash: head.hash,
            hash: Hash([u8::try_from(head.seq % 256).unwrap() + 1; 32]),
        }
    }

    fn checkpoint(seq: u64, time: Millis) -> NewCheckpoint {
        NewCheckpoint {
            seq,
            payload: vec![u8::try_from(seq % 256).unwrap()],
            signature: vec![9; 64],
            time,
        }
    }

    /// Appends an event at `time`, with a checkpoint of it when asked.
    fn append(
        db: &OrganizationDatabase<Memory>,
        time: Millis,
        with_checkpoint: bool,
    ) -> AuditEvent {
        ready(db.append_audit(CHAIN, |head| {
            let event = event(head, time);
            Ok(SealedEvent {
                checkpoint: with_checkpoint.then(|| checkpoint(event.seq, time)),
                event,
            })
        }))
        .unwrap()
    }

    #[test]
    fn events_seal_onto_the_head_of_their_chain() {
        let (db, _, _) = founded();
        let first = append(&db, 10, false);
        assert_eq!(first.seq, 1);
        assert_eq!(first.prev_hash, Hash::default());
        let second = append(&db, 11, false);
        assert_eq!(second.seq, 2);
        assert_eq!(second.prev_hash, first.hash);
        assert_eq!(
            ready(db.audit_events(CHAIN, 0, 10)).unwrap(),
            vec![first.clone(), second.clone()]
        );
        assert_eq!(ready(db.audit_events(CHAIN, 1, 10)).unwrap(), vec![second]);
        assert_eq!(ready(db.audit_events(CHAIN, 0, 1)).unwrap(), vec![first]);
        assert_eq!(ready(db.audit_chains()).unwrap(), vec![CHAIN.to_owned()]);
    }

    #[test]
    fn a_failing_seal_writes_nothing() {
        let (db, _, _) = founded();
        append(&db, 10, false);
        assert!(ready(db.append_audit(CHAIN, |_| Err(anyhow::anyhow!("refused").into()))).is_err());
        assert_eq!(ready(db.audit_events(CHAIN, 0, 10)).unwrap().len(), 1);
        assert_eq!(append(&db, 11, false).seq, 2);
    }

    #[test]
    fn checkpoints_written_with_an_event_move_the_head() {
        let (db, _, _) = founded();
        append(&db, 10, false);
        append(&db, 11, true);
        let checkpoints = ready(db.checkpoints(CHAIN, 0)).unwrap();
        assert_eq!(checkpoints.len(), 1);
        assert_eq!(checkpoints[0].0, 2);
        assert_eq!(checkpoints[0].1.payload, Bytes(vec![2]));
        assert_eq!(checkpoints[0].1.server_signature, Bytes(vec![9; 64]));
        assert!(checkpoints[0].1.cosignatures.is_empty());
        assert!(ready(db.checkpoints(CHAIN, 2)).unwrap().is_empty());
        assert!(ready(db.chains_due(1_000)).unwrap().is_empty());
        append(&db, 12, false);
        assert_eq!(ready(db.chains_due(11)).unwrap(), vec![CHAIN.to_owned()]);
        assert!(ready(db.chains_due(10)).unwrap().is_empty());
    }

    #[test]
    fn heads_are_checkpointed_atomically() {
        let (db, _, _) = founded();
        append(&db, 10, false);
        append(&db, 11, false);
        assert!(!ready(db.checkpoint_head(CHAIN, |_| Ok(None))).unwrap());
        assert!(
            ready(db.checkpoint_head(CHAIN, |head| {
                assert_eq!(head.seq, 2);
                assert_eq!(head.checkpoint_seq, 0);
                Ok(Some(checkpoint(head.seq, 20)))
            }))
            .unwrap()
        );
        assert!(ready(db.chains_due(1_000)).unwrap().is_empty());
        assert!(ready(db.checkpoint_head("unknown", |_| Ok(None))).is_err());
    }

    #[test]
    fn a_failing_cosignature_update_writes_nothing() {
        let (db, _, _) = founded();
        append(&db, 10, true);
        append(&db, 11, true);
        assert_eq!(ready(db.uncosigned_checkpoints(CHAIN)).unwrap(), vec![1, 2]);
        let cosignature = Signature {
            device: Id::random(),
            signature: Bytes(vec![4; 64]),
        };
        let refused = ready(db.update_cosignatures(CHAIN, 1, |_, cosignatures| {
            cosignatures.push(cosignature.clone());
            Err(ApiError::forbidden("no"))
        }));
        assert!(refused.is_err());
        assert_eq!(ready(db.uncosigned_checkpoints(CHAIN)).unwrap(), vec![1, 2]);
        assert!(
            ready(db.update_cosignatures(CHAIN, 1, |payload, cosignatures| {
                assert_eq!(payload, [1]);
                cosignatures.push(cosignature.clone());
                Ok(())
            }))
            .unwrap()
        );
        assert_eq!(ready(db.uncosigned_checkpoints(CHAIN)).unwrap(), vec![2]);
        assert_eq!(
            ready(db.checkpoints(CHAIN, 0)).unwrap()[0].1.cosignatures,
            vec![cosignature]
        );
        assert!(!ready(db.update_cosignatures(CHAIN, 9, |_, _| Ok(()))).unwrap());
    }

    #[test]
    fn pruning_keeps_events_after_the_last_old_checkpoint() {
        let (db, _, _) = founded();
        append(&db, 10, false);
        append(&db, 11, true);
        append(&db, 12, false);
        append(&db, 13, true);
        append(&db, 30, false);
        assert_eq!(ready(db.prune_audit(CHAIN, 5)).unwrap(), 0);
        assert_eq!(ready(db.prune_audit(CHAIN, 20)).unwrap(), 4);
        let left: Vec<u64> = ready(db.audit_events(CHAIN, 0, 10))
            .unwrap()
            .iter()
            .map(|event| event.seq)
            .collect();
        assert_eq!(left, vec![5]);
        let checkpoints: Vec<u64> = ready(db.checkpoints(CHAIN, 0))
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect();
        assert_eq!(checkpoints, vec![4]);
    }

    fn tree(seq: u64, time: Millis) -> TreeHead {
        TreeHead {
            payload: Bytes(
                serde_json::to_vec(&TreeHeadPayload {
                    seq,
                    time,
                    size: 0,
                    root: Hash::default(),
                    prev: Hash::default(),
                })
                .unwrap(),
            ),
            signature: Bytes(vec![u8::try_from(seq % 256).unwrap(); 64]),
        }
    }

    /// Appends an event to `chain` at `time`.
    fn append_to(db: &OrganizationDatabase<Memory>, chain: &str, time: Millis) -> AuditEvent {
        ready(db.append_audit(chain, |head| {
            Ok(SealedEvent {
                event: event(head, time),
                checkpoint: None,
            })
        }))
        .unwrap()
    }

    fn leaves_kept(db: &OrganizationDatabase<Memory>) -> Vec<u64> {
        db.db
            .query(
                "SELECT DISTINCT tree FROM audit_tree_leaves ORDER BY tree",
                &[],
            )
            .unwrap()
            .iter()
            .map(|row| row.uint("tree").unwrap())
            .collect()
    }

    #[test]
    fn tree_heads_are_signed_over_the_heads_of_every_chain() {
        let (db, _, _) = founded();
        assert!(
            !ready(db.sign_tree(|latest, leaves| {
                assert!(latest.is_none());
                assert!(leaves.is_empty());
                Ok(None)
            }))
            .unwrap()
        );
        assert!(ready(db.latest_tree()).unwrap().is_none());

        let org = append(&db, 10, false);
        let other = append_to(&db, "account-chain", 11);
        let expected = vec![
            TreeLeaf {
                chain: "account-chain".into(),
                seq: other.seq,
                hash: other.hash,
            },
            TreeLeaf {
                chain: CHAIN.into(),
                seq: org.seq,
                hash: org.hash,
            },
        ];
        assert!(
            ready(db.sign_tree(|latest, leaves| {
                assert!(latest.is_none());
                assert_eq!(leaves, expected);
                Ok(Some(tree(1, 20)))
            }))
            .unwrap()
        );
        assert_eq!(
            ready(db.latest_tree()).unwrap(),
            Some((tree(1, 20), expected.clone()))
        );

        let moved = append(&db, 30, false);
        assert!(
            ready(db.sign_tree(|latest, leaves| {
                assert_eq!(latest, Some(tree(1, 20)));
                assert_eq!(leaves[1].seq, moved.seq);
                Ok(Some(tree(2, 40)))
            }))
            .unwrap()
        );
        assert_eq!(
            ready(db.latest_tree()).unwrap().unwrap().1[1].hash,
            moved.hash
        );
    }

    #[test]
    fn a_failing_tree_seal_writes_nothing() {
        let (db, _, _) = founded();
        append(&db, 10, false);
        assert!(ready(db.sign_tree(|_, _| Err(anyhow::anyhow!("refused").into()))).is_err());
        assert!(ready(db.latest_tree()).unwrap().is_none());
        assert!(leaves_kept(&db).is_empty());
    }

    #[test]
    fn the_leaves_of_the_latest_two_tree_heads_are_kept() {
        let (db, _, _) = founded();
        for seq in 1..=4 {
            append(&db, seq * 10, false);
            assert!(ready(db.sign_tree(|_, _| Ok(Some(tree(seq, seq * 10))))).unwrap());
        }
        assert_eq!(leaves_kept(&db), vec![3, 4]);
    }

    #[test]
    fn tree_heads_are_listed_after_since_up_to_until() {
        let (db, _, _) = founded();
        for seq in 1..=5 {
            append(&db, seq * 10, false);
            ready(db.sign_tree(|_, _| Ok(Some(tree(seq, seq * 10))))).unwrap();
        }
        assert_eq!(
            ready(db.tree_heads(1, 4, 10)).unwrap(),
            vec![tree(2, 20), tree(3, 30), tree(4, 40)]
        );
        assert_eq!(
            ready(db.tree_heads(0, 5, 2)).unwrap(),
            vec![tree(1, 10), tree(2, 20)]
        );
        assert!(ready(db.tree_heads(5, 9, 10)).unwrap().is_empty());
    }

    #[test]
    fn sink_positions_are_stored_and_moved() {
        let (db, _, _) = founded();
        assert_eq!(ready(db.sink_position("hook", CHAIN)).unwrap(), None);
        ready(db.set_sink_position("hook", CHAIN, 3)).unwrap();
        ready(db.set_sink_position("hook", CHAIN, 7)).unwrap();
        ready(db.set_sink_position("other", CHAIN, 1)).unwrap();
        assert_eq!(ready(db.sink_position("hook", CHAIN)).unwrap(), Some(7));
        assert_eq!(ready(db.sink_position("other", CHAIN)).unwrap(), Some(1));
    }

    #[test]
    fn objects_read_are_found_through_the_audit_chain() {
        let (db, org, store) = founded();
        let user = Id::random();
        let read = Id::random();
        ready(db.append_audit(&org.to_string(), |head| {
            let mut event = event(head, 10);
            event.actor_user = Some(user);
            event.store = Some(store);
            event.object = Some(read);
            Ok(SealedEvent {
                event,
                checkpoint: None,
            })
        }))
        .unwrap();
        assert_eq!(
            ready(db.objects_read_by(org, user, store)).unwrap(),
            BTreeSet::from([read])
        );
        assert!(
            ready(db.objects_read_by(org, Id::random(), store))
                .unwrap()
                .is_empty()
        );
    }
}

mod reviews {
    use pasejo_protocol::api::{Decision, Review, ReviewItem};
    use pasejo_protocol::log::{Principal, StoreRole};
    use pasejo_server_core::error::ApiError;
    use pasejo_server_core::storage::ReviewStorage;

    use super::*;

    fn review(store: Id, created: Millis) -> Review {
        Review {
            id: Id::random(),
            store,
            reviewers: vec![Id::random()],
            due: 100,
            created,
            created_by: Id::random(),
            items: vec![ReviewItem {
                principal: Principal::User(Id::random()),
                role: StoreRole::Reader,
                decision: None,
                decided_by: None,
            }],
            complete: false,
        }
    }

    #[test]
    fn reviews_are_stored_in_creation_order() {
        let (db, org, store) = founded();
        let later = review(store, 5);
        let earlier = review(store, 2);
        ready(db.put_review(org, &later)).unwrap();
        ready(db.put_review(org, &earlier)).unwrap();
        assert_eq!(ready(db.reviews(org)).unwrap(), vec![earlier, later]);
        assert!(ready(db.reviews(Id::random())).unwrap().is_empty());
    }

    #[test]
    fn a_failing_review_update_writes_nothing() {
        let (db, org, store) = founded();
        let stored = review(store, 2);
        ready(db.put_review(org, &stored)).unwrap();
        let decide = |review: &mut Review| {
            review.items[0].decision = Some(Decision::Keep);
        };
        assert!(
            ready(db.update_review(org, stored.id, |review| {
                decide(review);
                Err(ApiError::forbidden("no"))
            }))
            .is_err()
        );
        assert_eq!(ready(db.reviews(org)).unwrap(), vec![stored.clone()]);
        let updated = ready(db.update_review(org, stored.id, |review| {
            decide(review);
            Ok(())
        }))
        .unwrap()
        .unwrap();
        assert_eq!(updated.items[0].decision, Some(Decision::Keep));
        let read = ready(db.reviews(org)).unwrap();
        assert_eq!(read[0].items, updated.items);
        assert!(read[0].complete);
        assert_eq!(
            ready(db.update_review(org, Id::random(), |_| Ok(()))).unwrap(),
            None
        );
        assert_eq!(
            ready(db.update_review(Id::random(), stored.id, |_| Ok(()))).unwrap(),
            None
        );
    }
}

mod scim {
    use pasejo_server_core::storage::{NewUser, ScimGroupWrite, ScimStorage, ScimUserWrite};
    use serde_json::json;

    use super::*;

    #[test]
    fn tokens_are_found_until_revoked() {
        let (db, org, _) = founded();
        let id = Id::random();
        ready(db.put_scim_token(org, id, &[1; 32], 4)).unwrap();
        assert_eq!(ready(db.scim_token(org, &[1; 32])).unwrap(), Some(id));
        assert_eq!(ready(db.scim_token(Id::random(), &[1; 32])).unwrap(), None);
        let tokens = ready(db.scim_tokens(org)).unwrap();
        assert_eq!(tokens.len(), 1);
        assert_eq!(tokens[0].id, id);
        assert_eq!(tokens[0].created, 4);
        assert!(ready(db.revoke_scim_token(org, id)).unwrap());
        assert!(!ready(db.revoke_scim_token(org, id)).unwrap());
        assert_eq!(ready(db.scim_token(org, &[1; 32])).unwrap(), None);
        assert!(ready(db.scim_tokens(org)).unwrap().is_empty());
    }

    #[test]
    fn people_are_found_by_email_without_machines() {
        let (db, _, _) = founded();
        let remember = |created: Millis, machine: bool| {
            let id = Id::random();
            db.remember_user(
                NewUser {
                    id,
                    issuer: "https://idp",
                    subject: &id.to_string(),
                    email: "ada@example.org",
                    name: "Ada",
                    machine,
                    created,
                },
                true,
            )
            .unwrap();
            id
        };
        remember(1, true);
        let later = remember(5, false);
        let person = remember(3, false);
        assert_ne!(later, person);
        assert_eq!(
            ready(db.person_by_email("ada@example.org")).unwrap(),
            Some(person)
        );
        assert_eq!(ready(db.person_by_email("bob@example.org")).unwrap(), None);
    }

    #[test]
    fn users_are_created_updated_suspended_and_revived() {
        let (db, org, _) = founded();
        let user = Id::random();
        let resource = json!({"userName": "ada"});
        let write = |active: bool, modified: Millis| ScimUserWrite {
            external_id: Some("ext"),
            user_name: "ada",
            active,
            resource: &resource,
            modified,
        };
        assert!(!ready(db.scim_suspended(org, user)).unwrap());
        ready(db.create_scim_user(org, user, write(true, 2), 2)).unwrap();
        let created = ready(db.scim_user(org, user)).unwrap().unwrap();
        assert_eq!(created.user_name, "ada");
        assert_eq!(created.resource, resource);
        assert!(created.active && !created.deleted);
        ready(db.update_scim_user(org, user, write(false, 3))).unwrap();
        assert!(ready(db.scim_suspended(org, user)).unwrap());
        ready(db.delete_scim_user(org, user, 4)).unwrap();
        assert_eq!(ready(db.scim_user(org, user)).unwrap(), None);
        assert!(ready(db.scim_users(org, false)).unwrap().is_empty());
        let deleted = ready(db.scim_users(org, true)).unwrap();
        assert_eq!(deleted.len(), 1);
        assert!(deleted[0].deleted && !deleted[0].active);
        assert!(ready(db.scim_suspended(org, user)).unwrap());
        ready(db.create_scim_user(org, user, write(true, 5), 5)).unwrap();
        let revived = ready(db.scim_user(org, user)).unwrap().unwrap();
        assert!(revived.active && !revived.deleted);
        assert_eq!(revived.created, 2);
        assert_eq!(revived.modified, 5);
        assert!(!ready(db.scim_suspended(org, user)).unwrap());
    }

    #[test]
    fn groups_are_created_updated_and_deleted() {
        let (db, org, _) = founded();
        let id = Id::random();
        let members = [Id::random(), Id::random()];
        ready(db.create_scim_group(
            org,
            id,
            ScimGroupWrite {
                display_name: "Ops",
                external_id: None,
                members: &members[..1],
                modified: 2,
            },
        ))
        .unwrap();
        let created = ready(db.scim_group(org, id)).unwrap().unwrap();
        assert_eq!(created.display_name, "Ops");
        assert_eq!(created.members, members[..1]);
        assert_eq!((created.created, created.modified), (2, 2));
        ready(db.update_scim_group(
            org,
            id,
            ScimGroupWrite {
                display_name: "Operations",
                external_id: Some("ext"),
                members: &members,
                modified: 3,
            },
        ))
        .unwrap();
        let updated = ready(db.scim_groups(org, false)).unwrap();
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].display_name, "Operations");
        assert_eq!(updated[0].external_id.as_deref(), Some("ext"));
        assert_eq!(updated[0].members, members);
        assert_eq!(updated[0].created, 2);
        ready(db.delete_scim_group(org, id, 4)).unwrap();
        assert_eq!(ready(db.scim_group(org, id)).unwrap(), None);
        assert!(ready(db.scim_groups(org, false)).unwrap().is_empty());
        assert!(ready(db.scim_groups(org, true)).unwrap()[0].deleted);
    }
}
