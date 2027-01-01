// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

#![allow(clippy::unwrap_used)]

use pasejo_protocol::spiffe::SpiffeId;
use pasejo_server_core::auth::Binding;
use pasejo_server_core::flows::GrantStatus;
use pasejo_server_core::passkeys::{
    AccountEventDraft, AccountRefusal, Authority, action, verify_chain,
};
use pasejo_server_core::storage::passkeys::{NewAccount, NewPasskey, PasskeyStorage};

use super::*;
use crate::memory::{Memory, ready, test_key};

const ISSUER: &str = "urn:pasejo:passkey";

fn open() -> AccountDatabase<Memory> {
    AccountDatabase::open(Memory::new()).unwrap()
}

fn user(id: Id, subject: &str, created: Millis) -> NewUser<'_> {
    NewUser {
        id,
        issuer: ISSUER,
        subject,
        email: "ada@example.org",
        name: "Ada",
        machine: false,
        created,
    }
}

fn draft(action: &'static str, time: Millis) -> AccountEventDraft {
    AccountEventDraft {
        time,
        action,
        credential: None,
    }
}

/// A signed-in grant; while the account accepts classic passkeys, no rule
/// looks at the passkey it names.
const BY: Authority<'_> = Authority::Passkey {
    credential: "a2V5LTE",
    signed: true,
};

fn passkey(id: &[u8], user: Id, created: Millis) -> NewPasskey<'_> {
    NewPasskey {
        id,
        user,
        static_state: b"static",
        dynamic_state: b"dynamic",
        transports: 3,
        label: "phone",
        created,
    }
}

/// An account with one passkey and two recovery codes.
fn account() -> (AccountDatabase<Memory>, Id) {
    let db = open();
    let id = Id::random();
    let subject = id.to_string();
    let created = ready(db.create_account(NewAccount {
        user: user(id, &subject, 1),
        passkey: passkey(b"key-1", id, 1),
        recovery_codes: &[[1; 32], [2; 32]],
        event: &draft(action::CREATE, 1),
    }))
    .unwrap();
    assert_eq!(created.unwrap().seq, 1);
    (db, id)
}

fn session<'a>(
    token_hash: &'a [u8],
    user: Option<Id>,
    signing_key: &'a PublicKey,
    kind: SessionKind,
) -> NewSession<'a> {
    NewSession {
        token_hash,
        user,
        signing_key,
        kind,
        source: None,
        created: 1,
        expires: 100,
        binding: None,
    }
}

#[test]
fn users_are_found_by_identity_and_email_and_change_in_place() {
    let db = open();
    let first = Id::random();
    let second = Id::random();
    ready(db.insert_user(user(first, "a", 2))).unwrap();
    ready(db.insert_user(user(second, "b", 1))).unwrap();
    assert!(ready(db.insert_user(user(Id::random(), "a", 3))).is_err());
    assert_eq!(
        ready(db.user_by_identity(ISSUER, "a")).unwrap(),
        Some(first)
    );
    assert_eq!(ready(db.user_by_identity(ISSUER, "c")).unwrap(), None);
    assert_eq!(
        ready(db.user_by_email(ISSUER, "ada@example.org")).unwrap(),
        Some(second)
    );
    ready(db.update_user(first, "grace@example.org", "Grace")).unwrap();
    let summary = ready(db.user_summary(first)).unwrap().unwrap();
    assert_eq!(summary.name, "Grace");
    assert_eq!(summary.email, "grace@example.org");
    assert!(summary.active);
    assert!(!summary.machine);
    let ids: Vec<Id> = ready(db.user_summaries())
        .unwrap()
        .iter()
        .map(|summary| summary.id)
        .collect();
    assert_eq!(ids, vec![second, first]);
    assert_eq!(ready(db.user_summary(Id::random())).unwrap(), None);
}

#[test]
fn users_link_only_from_their_issuer_and_deactivate() {
    let db = open();
    let id = Id::random();
    ready(db.insert_user(user(id, "a", 1))).unwrap();
    ready(db.link_user(id, "https://other", "https://idp", "x", "Linked")).unwrap();
    assert!(ready(db.user_has_issuer(id, ISSUER)).unwrap());
    ready(db.link_user(id, ISSUER, "https://idp", "x", "Linked")).unwrap();
    assert!(ready(db.user_has_issuer(id, "https://idp")).unwrap());
    assert!(!ready(db.user_has_issuer(id, ISSUER)).unwrap());
    assert_eq!(
        ready(db.user_by_identity("https://idp", "x")).unwrap(),
        Some(id)
    );
    assert!(ready(db.set_user_active(id, false)).unwrap());
    assert!(!ready(db.user_summary(id)).unwrap().unwrap().active);
    assert!(!ready(db.set_user_active(Id::random(), false)).unwrap());
}

#[test]
fn sessions_read_back_with_their_user_state_and_revoke_by_count() {
    let db = open();
    let id = Id::random();
    ready(db.insert_user(user(id, "a", 1))).unwrap();
    let (key_1, key_2) = (test_key(1), test_key(2));
    ready(db.insert_session(session(b"t1", Some(id), &key_1, SessionKind::Person))).unwrap();
    ready(db.insert_session(session(b"t2", Some(id), &key_2, SessionKind::Person))).unwrap();
    ready(db.insert_session(session(b"t3", None, &key_2, SessionKind::BreakGlass))).unwrap();
    let record = ready(db.session(b"t1")).unwrap().unwrap();
    assert_eq!(record.user, Some(id));
    assert_eq!(record.kind, SessionKind::Person);
    assert_eq!(record.expires, 100);
    assert_eq!(record.user_active, Some(true));
    assert!(!record.revoked);
    assert_eq!(record.signing_key, key_1);
    assert_eq!(ready(db.session(b"t3")).unwrap().unwrap().user_active, None);
    assert!(ready(db.session(b"none")).unwrap().is_none());

    ready(db.revoke_session(b"t1")).unwrap();
    assert!(ready(db.session(b"t1")).unwrap().unwrap().revoked);
    assert_eq!(ready(db.revoke_sessions_of_user(id)).unwrap(), 1);
    assert_eq!(ready(db.revoke_sessions_of_user(id)).unwrap(), 0);
    assert_eq!(
        ready(db.revoke_sessions_of_key(&key_2, Id::random())).unwrap(),
        1
    );
    assert_eq!(
        ready(db.revoke_sessions_of_key(&key_2, Id::random())).unwrap(),
        0
    );
    assert_eq!(
        ready(db.revoke_sessions_of_kind(SessionKind::BreakGlass)).unwrap(),
        1
    );
    assert_eq!(
        ready(db.revoke_sessions_of_kind(SessionKind::Machine)).unwrap(),
        0
    );
}

/// Without columns for the binding the session would span the account's
/// organizations.
#[test]
fn a_session_confined_to_an_organization_is_not_stored() {
    let db = open();
    let key = test_key(1);
    let binding = Binding {
        org: Id::random(),
        spiffe_id: SpiffeId::parse("spiffe://example.org/ci").unwrap(),
        seq: 3,
    };
    let confined = NewSession {
        binding: Some(&binding),
        ..session(b"t1", None, &key, SessionKind::Workload)
    };
    assert!(ready(db.insert_session(confined)).is_err());
    assert!(ready(db.session(b"t1")).unwrap().is_none());
}

#[test]
fn an_account_lists_and_ends_its_live_sessions_only() {
    let db = open();
    let (id, other) = (Id::random(), Id::random());
    ready(db.insert_user(user(id, "a", 1))).unwrap();
    ready(db.insert_user(user(other, "b", 1))).unwrap();
    let key = test_key(1);
    let insert = |hash: &[u8], user, created, expires| {
        ready(db.insert_session(NewSession {
            source: Some(SessionSource::Console),
            created,
            expires,
            ..session(hash, Some(user), &key, SessionKind::Person)
        }))
        .unwrap();
    };
    insert(b"old", id, 1, 100);
    insert(b"new", id, 2, 100);
    insert(b"ended", id, 3, 100);
    insert(b"expired", id, 4, 50);
    insert(b"theirs", other, 5, 100);
    ready(db.revoke_session(b"ended")).unwrap();
    ready(db.touch_session(b"old", 7)).unwrap();

    let listed = ready(db.sessions_of_user(id, 50)).unwrap();
    let hashes: Vec<_> = listed
        .iter()
        .map(|session| session.token_hash.as_slice())
        .collect();
    assert_eq!(hashes, [b"new", b"old"]);
    assert_eq!(listed[1].source, Some(SessionSource::Console));
    assert_eq!(listed[1].last_used, Some(7));
    assert_eq!(listed[0].last_used, None);
    assert_eq!(
        ready(db.session(b"old")).unwrap().unwrap().last_used,
        Some(7)
    );

    assert_eq!(ready(db.revoke_other_sessions(id, b"old", 50)).unwrap(), 1);
    assert_eq!(ready(db.sessions_of_user(id, 50)).unwrap().len(), 1);
    assert!(!ready(db.session(b"theirs")).unwrap().unwrap().revoked);
}

#[test]
fn sessions_stored_before_their_route_and_use_keep_working() {
    let db = Database::new(Memory::new());
    let before: Vec<_> = schema::ACCOUNT
        .iter()
        .copied()
        .filter(|(version, _)| *version < 12)
        .collect();
    schema::apply(&db, &before).unwrap();
    let id = Id::random();
    db.run(
        "INSERT INTO sessions (token_hash, user_id, signing_key, kind, created, expires, revoked) VALUES ($1, $2, $3, 'person', 1, 100, 0)",
        crate::params![b"t1".as_slice(), id, test_key(1).bytes()],
    )
    .unwrap();
    schema::apply(&db, schema::ACCOUNT).unwrap();
    let account = AccountDatabase { db };
    let listed = ready(account.sessions_of_user(id, 2)).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].source, None);
    assert_eq!(listed[0].last_used, None);
}

#[test]
fn a_session_row_without_a_composite_signing_key_is_a_storage_error() {
    let db = open();
    db.db
        .run(
            "INSERT INTO sessions (token_hash, user_id, signing_key, kind, created, expires, revoked) VALUES ($1, NULL, $2, 'person', 1, 100, 0)",
            crate::params![b"t1".as_slice(), [2u8; 32].as_slice()],
        )
        .unwrap();
    assert!(ready(db.session(b"t1")).is_err());
}

#[test]
fn a_nonce_is_remembered_once() {
    let db = open();
    assert!(ready(db.remember_nonce("n", 10)).unwrap());
    assert!(!ready(db.remember_nonce("n", 20)).unwrap());
}

#[test]
fn device_grants_are_decided_once_and_consumed_once() {
    let db = open();
    let id = Id::random();
    ready(db.insert_device_grant(NewDeviceGrant {
        code_hash: b"code",
        user_code: "ABCD-EFGH",
        signing_key: &test_key(5),
        label: "laptop",
        created: 1,
        expires: 50,
    }))
    .unwrap();
    assert!(ready(db.user_code_taken("ABCD-EFGH")).unwrap());
    assert!(!ready(db.user_code_taken("ZZZZ-ZZZZ")).unwrap());
    assert_eq!(
        ready(db.pending_grant("ABCD-EFGH", 10)).unwrap(),
        Some(PendingGrant {
            label: "laptop".to_owned(),
            signing_key: test_key(5),
        })
    );
    assert_eq!(ready(db.pending_grant("ABCD-EFGH", 50)).unwrap(), None);
    assert!(!ready(db.consume_device_grant(b"code")).unwrap());
    assert!(!ready(db.decide_device_grant("ABCD-EFGH", id, true, 50)).unwrap());
    assert!(ready(db.decide_device_grant("ABCD-EFGH", id, true, 10)).unwrap());
    assert!(!ready(db.decide_device_grant("ABCD-EFGH", id, false, 10)).unwrap());
    ready(db.record_grant_poll(b"code", 12)).unwrap();
    let grant = ready(db.device_grant(b"code")).unwrap().unwrap();
    assert_eq!(grant.status, GrantStatus::Approved);
    assert_eq!(grant.user, Some(id));
    assert_eq!(grant.last_poll, 12);
    assert_eq!(grant.signing_key, test_key(5));
    assert_eq!(grant.expires, 50);
    assert!(ready(db.consume_device_grant(b"code")).unwrap());
    assert!(!ready(db.consume_device_grant(b"code")).unwrap());
    assert_eq!(
        ready(db.device_grant(b"code")).unwrap().unwrap().status,
        GrantStatus::Consumed
    );
    assert_eq!(ready(db.device_grant(b"other")).unwrap(), None);
}

#[test]
fn flows_are_claimed_and_found_by_their_approval() {
    let db = open();
    let id = Id::random();
    let app = AppReturn {
        challenge: "c".to_owned(),
        redirect: "app://back".to_owned(),
        state: "s".to_owned(),
    };
    let flow = SignInFlow::passkey("state".to_owned(), "app", None, Some(app), 3);
    ready(db.insert_flow(&flow)).unwrap();
    let device = SignInFlow {
        state: "device".to_owned(),
        nonce: "n".to_owned(),
        verifier: "v".to_owned(),
        purpose: "device".to_owned(),
        user_code: Some("ABCD-EFGH".to_owned()),
        created: 4,
        app: None,
    };
    ready(db.insert_flow(&device)).unwrap();
    assert_eq!(ready(db.unclaimed_flow("state")).unwrap(), Some(flow));
    assert_eq!(ready(db.unclaimed_flow("device")).unwrap(), Some(device));
    ready(db.claim_flow("device", id, "approval")).unwrap();
    assert_eq!(ready(db.unclaimed_flow("device")).unwrap(), None);
    assert_eq!(
        ready(db.flow_by_approval("approval")).unwrap(),
        Some(ApprovalFlow {
            state: "device".to_owned(),
            user: Some(id),
            user_code: Some("ABCD-EFGH".to_owned()),
            created: 4,
        })
    );
    assert_eq!(ready(db.flow_by_approval("other")).unwrap(), None);
    ready(db.delete_flow("state")).unwrap();
    assert_eq!(ready(db.unclaimed_flow("state")).unwrap(), None);
}

#[test]
fn web_and_app_logins_are_taken_once() {
    let db = open();
    let id = Id::random();
    ready(db.insert_web_login(b"cookie", id, 9)).unwrap();
    assert_eq!(
        ready(db.take_web_login(b"cookie")).unwrap(),
        Some(WebLogin {
            user: id,
            expires: 9,
        })
    );
    assert_eq!(ready(db.take_web_login(b"cookie")).unwrap(), None);
    ready(db.insert_app_login(b"code", "challenge", id, 8)).unwrap();
    assert_eq!(
        ready(db.take_app_login(b"code")).unwrap(),
        Some(AppLogin {
            challenge: "challenge".to_owned(),
            user: id,
            expires: 8,
        })
    );
    assert_eq!(ready(db.take_app_login(b"code")).unwrap(), None);
}

#[test]
fn pruning_deletes_only_what_expired_before_each_cutoff() {
    let db = open();
    let id = Id::random();
    let key = test_key(5);
    let grant = |code_hash: &'static [u8], user_code: &'static str, expires| NewDeviceGrant {
        code_hash,
        user_code,
        signing_key: &key,
        label: "laptop",
        created: 1,
        expires,
    };
    ready(db.remember_nonce("old", 9)).unwrap();
    ready(db.remember_nonce("new", 10)).unwrap();
    ready(db.insert_device_grant(grant(b"old", "OLD", 19))).unwrap();
    ready(db.insert_device_grant(grant(b"new", "NEW", 20))).unwrap();
    ready(db.insert_flow(&SignInFlow::passkey(
        "old".to_owned(),
        "web",
        None,
        None,
        29,
    )))
    .unwrap();
    ready(db.insert_flow(&SignInFlow::passkey(
        "new".to_owned(),
        "web",
        None,
        None,
        30,
    )))
    .unwrap();
    ready(db.insert_web_login(b"old", id, 39)).unwrap();
    ready(db.insert_web_login(b"new", id, 40)).unwrap();
    ready(db.insert_app_login(b"old", "old", id, 44)).unwrap();
    ready(db.insert_app_login(b"new", "new", id, 45)).unwrap();
    let key = test_key(1);
    let mut old = session(b"old", None, &key, SessionKind::Person);
    old.expires = 49;
    let mut new = session(b"new", None, &key, SessionKind::Person);
    new.expires = 50;
    ready(db.insert_session(old)).unwrap();
    ready(db.insert_session(new)).unwrap();
    ready(db.prune_expired(ExpiryCutoffs {
        nonces: 10,
        device_grants: 20,
        flows: 30,
        web_logins: 40,
        app_logins: 45,
        sessions: 50,
    }))
    .unwrap();
    assert!(ready(db.remember_nonce("old", 9)).unwrap());
    assert!(!ready(db.remember_nonce("new", 10)).unwrap());
    assert_eq!(ready(db.device_grant(b"old")).unwrap(), None);
    assert!(ready(db.device_grant(b"new")).unwrap().is_some());
    assert_eq!(ready(db.unclaimed_flow("old")).unwrap(), None);
    assert!(ready(db.unclaimed_flow("new")).unwrap().is_some());
    assert_eq!(ready(db.take_web_login(b"old")).unwrap(), None);
    assert!(ready(db.take_web_login(b"new")).unwrap().is_some());
    assert_eq!(ready(db.take_app_login(b"old")).unwrap(), None);
    assert!(ready(db.take_app_login(b"new")).unwrap().is_some());
    assert!(ready(db.session(b"old")).unwrap().is_none());
    assert!(ready(db.session(b"new")).unwrap().is_some());
}

#[test]
fn an_account_starts_with_its_passkey_codes_and_chain() {
    let (db, id) = account();
    assert_eq!(
        ready(db.user_by_identity(ISSUER, &id.to_string())).unwrap(),
        Some(id)
    );
    let stored = ready(db.passkey(b"key-1")).unwrap().unwrap();
    assert_eq!(stored.user, id);
    assert_eq!(stored.static_state, b"static");
    assert_eq!(stored.dynamic_state, b"dynamic");
    assert_eq!(ready(db.recovery_codes_left(id)).unwrap(), 2);
    let events = ready(db.account_events(id)).unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].action, action::CREATE);
    assert!(verify_chain(id, &events));
}

#[test]
fn an_account_with_a_taken_passkey_writes_nothing() {
    let (db, _) = account();
    let other = Id::random();
    let subject = other.to_string();
    assert_eq!(
        ready(db.create_account(NewAccount {
            user: user(other, &subject, 2),
            passkey: passkey(b"key-1", other, 2),
            recovery_codes: &[[3; 32]],
            event: &draft(action::CREATE, 2),
        }))
        .unwrap(),
        None
    );
    assert_eq!(ready(db.user_summary(other)).unwrap(), None);
    assert_eq!(ready(db.recovery_codes_left(other)).unwrap(), 0);
    assert_eq!(ready(db.account_events(other)).unwrap(), Vec::new());
}

#[test]
fn a_second_passkey_is_added_once_and_recorded_in_the_chain() {
    let (db, id) = account();
    let event = ready(db.add_passkey(passkey(b"key-2", id, 5), BY, &draft(action::PASSKEY_ADD, 5)))
        .unwrap()
        .unwrap();
    assert_eq!(event.seq, 2);
    assert_eq!(
        ready(db.add_passkey(passkey(b"key-2", id, 6), BY, &draft(action::PASSKEY_ADD, 6),))
            .unwrap(),
        Err(AccountRefusal::Registered)
    );
    assert_eq!(ready(db.account_events(id)).unwrap().len(), 2);
    ready(db.record_passkey_use(b"key-2", Some(b"moved"), 7)).unwrap();
    ready(db.record_passkey_use(b"key-1", None, 8)).unwrap();
    assert_eq!(
        ready(db.passkey(b"key-2")).unwrap().unwrap().dynamic_state,
        b"moved"
    );
    assert_eq!(
        ready(db.passkey(b"key-1")).unwrap().unwrap().dynamic_state,
        b"dynamic"
    );
    let summaries = ready(db.passkeys_of(id)).unwrap();
    assert_eq!(summaries.len(), 2);
    assert_eq!(summaries[0].id, b"key-1");
    assert_eq!(summaries[0].last_used, Some(8));
    assert_eq!(summaries[1].label, "phone");
    assert_eq!(summaries[1].created, 5);
    assert_eq!(summaries[1].last_used, Some(7));
    assert_eq!(ready(db.passkey(b"key-3")).unwrap(), None);
}

#[test]
fn a_recovery_code_is_spent_once() {
    let (db, id) = account();
    assert_eq!(
        ready(db.spend_recovery_code(&[1; 32], &draft(action::RECOVER, 3), 3)).unwrap(),
        Some(id)
    );
    assert_eq!(
        ready(db.spend_recovery_code(&[1; 32], &draft(action::RECOVER, 4), 4)).unwrap(),
        None
    );
    assert_eq!(
        ready(db.spend_recovery_code(&[9; 32], &draft(action::RECOVER, 4), 4)).unwrap(),
        None
    );
    assert_eq!(ready(db.recovery_codes_left(id)).unwrap(), 1);
    let events = ready(db.account_events(id)).unwrap();
    assert_eq!(events.len(), 2);
    assert!(verify_chain(id, &events));
}

#[test]
fn recovery_codes_are_replaced_as_a_whole() {
    let (db, id) = account();
    let event = ready(db.replace_recovery_codes(
        id,
        &[[4; 32], [5; 32], [6; 32]],
        BY,
        &draft(action::RECOVERY_CODES, 5),
        5,
    ))
    .unwrap()
    .unwrap();
    assert_eq!(event.seq, 2);
    assert_eq!(ready(db.recovery_codes_left(id)).unwrap(), 3);
    assert_eq!(
        ready(db.spend_recovery_code(&[1; 32], &draft(action::RECOVER, 6), 6)).unwrap(),
        None
    );
    assert_eq!(
        ready(db.spend_recovery_code(&[4; 32], &draft(action::RECOVER, 6), 6)).unwrap(),
        Some(id)
    );
}

#[test]
fn a_challenge_is_spent_once_and_apart_from_nonces() {
    let db = open();
    assert!(ready(db.spend_challenge(b"challenge", 10)).unwrap());
    assert!(!ready(db.spend_challenge(b"challenge", 10)).unwrap());
    assert!(ready(db.remember_nonce("challenge", 10)).unwrap());
}

#[test]
fn account_events_chain_onto_each_other() {
    let (db, id) = account();
    for time in 2..5 {
        ready(db.append_account_event(id, &draft(action::SIGN_IN, time))).unwrap();
    }
    let events = ready(db.account_events(id)).unwrap();
    let seqs: Vec<u64> = events.iter().map(|event| event.seq).collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    assert!(verify_chain(id, &events));
    assert_eq!(ready(db.account_events(Id::random())).unwrap(), Vec::new());
}

#[test]
fn a_passkey_is_removed_unless_it_is_the_last_or_unknown() {
    let (db, id) = account();
    assert_eq!(
        ready(db.remove_passkey(id, b"key-1", BY, &draft(action::PASSKEY_REMOVE, 3))).unwrap(),
        Err(AccountRefusal::LastPasskey)
    );
    ready(db.add_passkey(passkey(b"key-2", id, 4), BY, &draft(action::PASSKEY_ADD, 4)))
        .unwrap()
        .unwrap();
    assert_eq!(
        ready(db.remove_passkey(id, b"key-3", BY, &draft(action::PASSKEY_REMOVE, 5))).unwrap(),
        Err(AccountRefusal::UnknownPasskey)
    );
    assert_eq!(
        ready(db.remove_passkey(
            Id::random(),
            b"key-1",
            BY,
            &draft(action::PASSKEY_REMOVE, 5)
        ))
        .unwrap(),
        Err(AccountRefusal::UnknownPasskey)
    );
    let event = ready(db.remove_passkey(id, b"key-1", BY, &draft(action::PASSKEY_REMOVE, 6)))
        .unwrap()
        .unwrap();
    assert_eq!(event.seq, 3);
    assert_eq!(ready(db.passkey(b"key-1")).unwrap(), None);
    let summaries = ready(db.passkeys_of(id)).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].algorithm, None);
}

#[test]
fn accounts_from_before_the_refusal_accept_classic_passkeys() {
    let db = Database::new(Memory::new());
    let before = schema::ACCOUNT
        .iter()
        .position(|(version, _)| *version == 12)
        .unwrap();
    schema::apply(&db, &schema::ACCOUNT[..before]).unwrap();
    let id = Id::random();
    db.run(
        "INSERT INTO users (id, issuer, subject, email, name, active, machine, created) VALUES ($1, 'i', 's', '', 'Ada', 1, 0, 1)",
        params![id],
    )
    .unwrap();
    schema::apply(&db, schema::ACCOUNT).unwrap();
    let row = db
        .query(
            "SELECT refuse_classic FROM users WHERE id = $1",
            params![id],
        )
        .unwrap();
    assert!(!row[0].flag("refuse_classic").unwrap());
}
