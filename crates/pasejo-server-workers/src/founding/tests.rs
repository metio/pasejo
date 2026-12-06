// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

use pasejo_protocol::api::{ErrorCode, OrgCreation};

use super::*;
use crate::directory::tests::open;
use crate::memory::ready;

const NOW: Millis = 1_800_000_000_000;

fn me(user: Id) -> Me {
    Me {
        user,
        name: "Ada".into(),
        email: String::new(),
        machine: false,
        orgs: Vec::new(),
        org_creation: None,
        founding_request: None,
        invite_only: false,
    }
}

fn operator(directory: &crate::DirectoryDatabase<crate::memory::Memory>, call: Call) -> Reply {
    ready(operate(directory, call, NOW))
}

#[test]
fn operator_routes_name_their_call() {
    let account = Id::random();
    assert_eq!(route("GET", PREFIX), Some(Call::List));
    assert_eq!(
        route("POST", &format!("{PREFIX}/{account}/grant")),
        Some(Call::Decide(account, Decision::Granted))
    );
    assert_eq!(
        route("POST", &format!("{PREFIX}/{account}/decline")),
        Some(Call::Decide(account, Decision::Declined))
    );
    for (method, path) in [
        ("POST", PREFIX.to_owned()),
        ("GET", format!("{PREFIX}/{account}/grant")),
        ("POST", format!("{PREFIX}/{account}/approve")),
        ("POST", format!("{PREFIX}/not-an-id/grant")),
        ("GET", format!("{PREFIX}x")),
    ] {
        assert_eq!(route(method, &path), None, "{method} {path}");
    }
}

#[test]
fn an_account_asks_once_and_learns_where_its_request_stands() {
    let directory = open();
    let account = Id::random();
    let answer = |admission| ready(answer_me(&directory, me(account), admission)).unwrap();
    let before = answer(Admission::InviteOnly);
    assert_eq!(
        (
            before.org_creation,
            before.founding_request,
            before.invite_only
        ),
        (
            Some(OrgCreation::Forbidden),
            Some(FoundingRequestStatus::None),
            true
        )
    );
    assert!(!answer(Admission::Open).invite_only);

    let body = br#"{"note":"  a team of five  "}"#;
    assert_eq!(
        ready(request(&directory, account, body, NOW)).unwrap(),
        FoundingRequestStatus::Pending
    );
    let stored = ready(directory.founding_request(account)).unwrap().unwrap();
    assert_eq!(stored.note.as_deref(), Some("a team of five"));
    assert_eq!(
        answer(Admission::InviteOnly).founding_request,
        Some(FoundingRequestStatus::Pending)
    );
    assert_eq!(
        ready(request(&directory, account, b"", NOW))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
}

#[test]
fn malformed_requests_store_nothing() {
    let directory = open();
    let account = Id::random();
    let long = format!(r#"{{"note":"{}"}}"#, "x".repeat(281));
    for body in [b"not json".to_vec(), long.into_bytes()] {
        assert_eq!(
            ready(request(&directory, account, &body, NOW))
                .unwrap_err()
                .code,
            ErrorCode::BadRequest
        );
    }
    assert_eq!(ready(directory.founding_request(account)).unwrap(), None);
}

#[test]
fn granting_a_request_lets_the_account_found_and_declining_lets_it_ask_again() {
    let directory = open();
    let (granted, declined) = (Id::random(), Id::random());
    for account in [granted, declined] {
        ready(request(&directory, account, b"{}", NOW)).unwrap();
    }
    let listed: serde_json::Value =
        serde_json::from_slice(&operator(&directory, Call::List).body).unwrap();
    assert_eq!(listed["requests"].as_array().unwrap().len(), 2);

    let reply = operator(&directory, Call::Decide(granted, Decision::Granted));
    assert_eq!(reply.status, 200);
    let reply = operator(&directory, Call::Decide(declined, Decision::Declined));
    assert_eq!(reply.status, 200);

    let granted_me = ready(answer_me(&directory, me(granted), Admission::InviteOnly)).unwrap();
    assert_eq!(
        (granted_me.org_creation, granted_me.founding_request),
        (
            Some(OrgCreation::Allowed),
            Some(FoundingRequestStatus::Granted)
        )
    );
    assert_eq!(
        ready(request(&directory, granted, b"{}", NOW))
            .unwrap_err()
            .code,
        ErrorCode::Conflict
    );
    let declined_me = ready(answer_me(&directory, me(declined), Admission::InviteOnly)).unwrap();
    assert_eq!(
        (declined_me.org_creation, declined_me.founding_request),
        (
            Some(OrgCreation::Forbidden),
            Some(FoundingRequestStatus::Declined)
        )
    );
    assert!(!ready(directory.founding_granted(declined)).unwrap());

    for call in [
        Call::Decide(declined, Decision::Granted),
        Call::Decide(Id::random(), Decision::Granted),
    ] {
        assert_eq!(operator(&directory, call).status, 404);
    }
    assert!(!ready(directory.founding_granted(declined)).unwrap());
    assert_eq!(
        ready(request(&directory, declined, b"{}", NOW)).unwrap(),
        FoundingRequestStatus::Pending
    );
}
