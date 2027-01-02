// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! An account lists its live sessions and ends them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, Harness, Reply};
use pasejo_protocol::Millis;
use pasejo_protocol::api::{
    AccountSession, AccountSessions, AuditPage, SessionsEnded, TokenRequest, TokenResponse,
};
use pasejo_protocol::checkpoint::AuditEvent;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::envelope::Signer as _;
use pasejo_server::auth::{PERSON_LIFETIME, SessionKind, SessionSource, create_session};
use reqwest::{Method, StatusCode};

const SESSIONS: &str = "/v1/me/sessions";
const OTHERS: &str = "/v1/me/sessions/revoke-others";

async fn sessions(client: &Client) -> Vec<AccountSession> {
    client.get(SESSIONS).await.ok::<AccountSessions>().sessions
}

fn path(session: &AccountSession) -> String {
    format!("{SESSIONS}/{}", session.id)
}

/// The listed session bound to `client`'s key.
fn of<'a>(sessions: &'a [AccountSession], client: &Client) -> &'a AccountSession {
    sessions
        .iter()
        .find(|session| session.signing_key == client.key.public_key())
        .expect("a session of this key")
}

/// Signs `subject` in to the console: the provider's sign-in, then the
/// exchange of its cookie.
async fn console(harness: &Harness, subject: &str) -> Client {
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &common::capitalize(subject),
    );
    let reply = harness
        .follow_to_callback(&format!("{}/auth/web/start", harness.url))
        .await;
    let cookie = reply.header("set-cookie").unwrap();
    let key = CompositeKey::generate();
    let request = TokenRequest {
        claim: harness.claim(&key, "web", ""),
        jwt: None,
        verifier: None,
    };
    let reply = Reply::from(
        harness
            .http
            .post(format!("{}/v1/auth/web", harness.url))
            .header("cookie", cookie.split(';').next().unwrap())
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&request).unwrap())
            .send()
            .await
            .unwrap(),
    )
    .await;
    harness.client(key, reply.ok::<TokenResponse>())
}

/// A session of `kind` stored directly, for the kinds whose sign-in needs
/// more than a person.
async fn stored(
    harness: &Harness,
    user: Option<pasejo_protocol::Id>,
    kind: SessionKind,
    source: SessionSource,
) -> Client {
    let key = CompositeKey::generate();
    let (token, expires) = create_session(
        &harness.state,
        user,
        &key.public_key(),
        kind,
        source,
        PERSON_LIFETIME,
        None,
    )
    .await
    .unwrap();
    harness.client(
        key,
        TokenResponse {
            token,
            expires,
            user,
            org: None,
        },
    )
}

/// The events of `client`'s account chain with one of `actions`.
async fn events(client: &Client, actions: &[&str]) -> Vec<AuditEvent> {
    client
        .get("/v1/me/audit")
        .await
        .ok::<AuditPage>()
        .events
        .into_iter()
        .filter(|event| actions.contains(&event.action.as_str()))
        .collect()
}

#[tokio::test]
async fn an_account_lists_the_sessions_of_its_devices() {
    let harness = Harness::start().await;
    let laptop = harness.sign_in("alice").await;
    let browser = console(&harness, "alice").await;
    harness.sign_in("bob").await;

    let listed = sessions(&browser).await;
    assert_eq!(listed.len(), 2);
    assert!(listed[0].current);
    assert_eq!(of(&listed, &browser), &listed[0]);
    assert_eq!(listed[0].source.as_deref(), Some("console"));
    let other = of(&listed, &laptop);
    assert!(!other.current);
    assert_eq!(other.source.as_deref(), Some("device-code"));
    assert_eq!(other.last_used, None);
    for session in &listed {
        assert_eq!(session.kind, "person");
        assert_eq!(session.expires, session.created + PERSON_LIFETIME);
    }
}

#[tokio::test]
async fn the_last_use_moves_once_a_minute_with_verified_requests() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let watcher = harness.sign_in("alice").await;
    let last_used = async || of(&sessions(&watcher).await, &alice).last_used;

    let thief = Client {
        key: CompositeKey::generate(),
        ..alice.clone()
    };
    thief
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "invalid_proof");
    assert_eq!(last_used().await, None);

    let before = harness.now();
    assert_eq!(alice.get("/v1/me").await.status, StatusCode::OK);
    let first: Millis = last_used().await.unwrap();
    assert!((before..=harness.now()).contains(&first));

    harness.advance(30_000);
    assert_eq!(alice.get("/v1/me").await.status, StatusCode::OK);
    assert_eq!(last_used().await, Some(first));

    harness.advance(31_000);
    thief
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "invalid_proof");
    assert_eq!(last_used().await, Some(first));
    assert_eq!(alice.get("/v1/me").await.status, StatusCode::OK);
    assert!(last_used().await.unwrap() >= first + 60_000);
}

#[tokio::test]
async fn ending_another_session_signs_its_device_out() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let lost = harness.sign_in("alice").await;
    let ended = of(&sessions(&alice).await, &lost).clone();

    let reply = alice.delete(&path(&ended)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    lost.get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(sessions(&alice).await.len(), 1);
    let recorded = events(&alice, &["auth.session.end", "auth.logout"]).await;
    assert_eq!(recorded.len(), 1);
    assert_eq!(recorded[0].action, "auth.session.end");
    assert_eq!(recorded[0].detail.as_deref(), Some(ended.id.as_str()));
    assert_eq!(recorded[0].actor_user, alice.user);
}

#[tokio::test]
async fn ending_the_own_session_is_a_sign_out() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let other = harness.sign_in("alice").await;
    let own = sessions(&alice).await.remove(0);
    assert!(own.current);

    let reply = alice.delete(&path(&own)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    alice
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    let recorded = events(&other, &["auth.session.end", "auth.logout"]).await;
    let actions: Vec<_> = recorded.iter().map(|event| event.action.as_str()).collect();
    assert_eq!(actions, ["auth.logout"]);
}

#[tokio::test]
async fn sessions_of_other_accounts_are_as_unknown_as_made_up_ones() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let bob = harness.sign_in("bob").await;
    let theirs = path(&sessions(&bob).await[0]);
    let unknown = format!("{SESSIONS}/AAAAAAAAAAAAAAAAAAAAAA");

    let expected = alice.delete(&unknown).await;
    expected.expect(StatusCode::NOT_FOUND, "not_found");
    for path in [theirs, format!("{SESSIONS}/not%20an%20id")] {
        let reply = alice.delete(&path).await;
        assert_eq!(reply.status, expected.status);
        assert_eq!(reply.body, expected.body);
    }
    assert_eq!(bob.get("/v1/me").await.status, StatusCode::OK);
}

#[tokio::test]
async fn ending_all_others_keeps_the_asking_session() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let phone = harness.sign_in("alice").await;
    let bob = harness.sign_in("bob").await;

    let ended: SessionsEnded = alice.post_empty(OTHERS).await.ok();
    assert_eq!(ended.ended, 1);
    phone
        .get("/v1/me")
        .await
        .expect(StatusCode::UNAUTHORIZED, "unauthorized");
    assert_eq!(sessions(&alice).await.len(), 1);
    assert_eq!(bob.get("/v1/me").await.status, StatusCode::OK);
    let recorded = events(&alice, &["auth.session.end"]).await;
    assert_eq!(recorded[0].detail.as_deref(), Some("1 others"));

    let again: SessionsEnded = alice.post_empty(OTHERS).await.ok();
    assert_eq!(again.ended, 0);
}

#[tokio::test]
async fn expired_sessions_are_neither_listed_nor_counted() {
    let harness = Harness::start().await;
    let old = harness.sign_in("alice").await;
    harness.advance(i64::try_from(PERSON_LIFETIME).unwrap());
    let fresh = stored(
        &harness,
        old.user,
        SessionKind::Person,
        SessionSource::DeviceCode,
    )
    .await;
    assert_eq!(sessions(&fresh).await.len(), 1);
    let ended: SessionsEnded = fresh.post_empty(OTHERS).await.ok();
    assert_eq!(ended.ended, 0);
}

#[tokio::test]
async fn break_glass_and_paper_sessions_reach_no_session_list() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    let id = sessions(&alice).await[0].id.clone();
    let operator = stored(
        &harness,
        None,
        SessionKind::BreakGlass,
        SessionSource::BreakGlass,
    )
    .await;
    let paper = stored(
        &harness,
        alice.user,
        SessionKind::Paper,
        SessionSource::Paper,
    )
    .await;
    for client in [operator, paper] {
        for (method, path) in [
            (Method::GET, SESSIONS.to_owned()),
            (Method::POST, OTHERS.to_owned()),
            (Method::DELETE, format!("{SESSIONS}/{id}")),
        ] {
            client
                .send(method, &path, Vec::new())
                .await
                .expect(StatusCode::FORBIDDEN, "forbidden");
        }
    }
    assert_eq!(alice.get("/v1/me").await.status, StatusCode::OK);
}

#[tokio::test]
async fn sessions_stored_without_a_route_list_without_one() {
    let harness = Harness::start().await;
    let alice = harness.sign_in("alice").await;
    sqlx::query("UPDATE sessions SET source = NULL")
        .execute(harness.state.db.pool())
        .await
        .unwrap();
    assert_eq!(sessions(&alice).await[0].source, None);
}
