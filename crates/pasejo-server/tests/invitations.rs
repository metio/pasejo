// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Invitations: an admin creates one, a person redeems it once with a
//! passkey sign-up under `registration = "invited"` or through the API,
//! and expired and revoked invitations redeem nothing.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use common::passkeys::{Algorithm, Authenticator};
use common::{Client, Harness, Member, Options, Reply};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Action, Actions, Appended, InvitationCreated, Invitations, Me, Redeemed, Stores,
};
use pasejo_protocol::log::{Body, RoleChange, Settings};
use pasejo_server_core::plans::DAY;
use pasejo_server_core::storage::MemberStorage;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};

/// A server where people sign in at the identity provider or with a
/// passkey, and only invited people sign up with a passkey.
async fn start() -> Harness {
    Harness::start_with(Options {
        extra: "[passkeys]\nenabled = true\nregistration = \"invited\"\n".into(),
        ..Options::default()
    })
    .await
}

async fn invite(admin: &Member, org: Id) -> InvitationCreated {
    admin
        .client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .ok()
}

/// Starts a passkey sign-up redeeming `invitation`.
async fn sign_up_options(harness: &Harness, invitation: &str) -> Reply {
    harness
        .passkey_post(
            "/auth/passkey/sign-up/options",
            &json!({"name": "Dana", "invitation": invitation}),
            &[],
        )
        .await
}

/// The organizations `GET /v1/me` lists for `client`'s account.
async fn listed_orgs(client: &Client) -> Vec<Id> {
    let me: Me = client.get("/v1/me").await.ok();
    me.orgs.into_iter().map(|org| org.id).collect()
}

async fn actions(admin: &Member, org: Id) -> Vec<Action> {
    let actions: Actions = admin
        .client
        .get(&format!("/v1/orgs/{org}/actions"))
        .await
        .ok();
    actions.actions
}

#[tokio::test]
async fn an_invited_person_signs_up_with_a_passkey_and_joins_once_approved() {
    let harness = start().await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let invitation = invite(&alice, org).await;
    assert!(invitation.token.starts_with("pasejo-invite-"));
    assert!(invitation.expires > harness.now() + 7 * DAY - 60_000);

    let page = harness.raw(Method::GET, "/auth/signup", None).await;
    assert!(page.text().contains("data-sign-up=\"false\""));
    let page = harness
        .raw(
            Method::GET,
            &format!("/auth/signup?invitation={}", invitation.token),
            None,
        )
        .await;
    assert!(page.text().contains("data-sign-up=\"true\""));
    assert!(page.text().contains(&invitation.token));
    harness
        .passkey_post(
            "/auth/passkey/sign-up/options",
            &json!({"name": "Dana"}),
            &[],
        )
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");

    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    let finished: Value = harness
        .passkey_sign_up_invited(&mut authenticator, "Dana", &invitation.token)
        .await
        .ok();
    assert_eq!(finished["recovery_codes"].as_array().unwrap().len(), 10);
    let dana_id = Id(authenticator.user_handle().try_into().unwrap());

    let listed: Invitations = alice
        .client
        .get(&format!("/v1/orgs/{org}/invitations"))
        .await
        .ok();
    assert_eq!(listed.invitations.len(), 1);
    assert_eq!(listed.invitations[0].id, invitation.id);
    assert_eq!(listed.invitations[0].used_by, Some(dana_id));
    assert!(
        actions(&alice, org)
            .await
            .iter()
            .any(|action| matches!(action, Action::JoinMember { user, .. } if *user == dana_id))
    );

    // The invitation was spent.
    sign_up_options(&harness, &invitation.token)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");

    // Dana signs a device in with the passkey; it stays pending until an
    // admin adds it.
    let dana = Member::new(harness.passkey_client(&mut authenticator, "Dana").await);
    assert_eq!(dana.user(), dana_id);
    // The sign-up left a join request, which is enough to be listed.
    assert_eq!(listed_orgs(&dana.client).await, [org]);
    dana.enroll(org).await.ok::<Value>();
    dana.client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .expect(StatusCode::FORBIDDEN, "pending_device");
    alice
        .append(
            org,
            Body::MemberRole {
                user: dana_id,
                role: RoleChange::Member,
            },
        )
        .await
        .ok::<Appended>();
    // The entry settled the join request; Dana is listed as a member.
    assert_eq!(listed_orgs(&dana.client).await, [org]);
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: dana.record.clone(),
            },
        )
        .await
        .ok::<Appended>();
    dana.client
        .get(&format!("/v1/orgs/{org}/stores"))
        .await
        .ok::<Stores>();
}

#[tokio::test]
async fn expired_and_revoked_invitations_redeem_nothing() {
    let harness = start().await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let revoked = invite(&alice, org).await;
    let reply = alice
        .client
        .delete(&format!("/v1/orgs/{org}/invitations/{}", revoked.id))
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    alice
        .client
        .delete(&format!("/v1/orgs/{org}/invitations/{}", revoked.id))
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    sign_up_options(&harness, &revoked.token)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    let bob = harness.oidc_member("bob").await;
    bob.client
        .post("/v1/invitations/redeem", &json!({"token": revoked.token}))
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");

    let expiring = invite(&alice, org).await;
    let mut authenticator = Authenticator::new(&harness.url, Algorithm::Es256);
    // A ceremony started while the invitation was open is refused once it
    // expired.
    let options: Value = sign_up_options(&harness, &expiring.token).await.ok();
    harness.advance(i64::try_from(7 * DAY).unwrap());
    let credential = authenticator.create(&options["options"]);
    let late = harness
        .passkey_post(
            "/auth/passkey/sign-up",
            &json!({"token": options["token"], "credential": credential}),
            &[],
        )
        .await;
    assert!(late.status.is_client_error(), "{}", late.text());
    sign_up_options(&harness, &expiring.token)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    sign_up_options(&harness, "pasejo-invite-unknown")
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
}

#[tokio::test]
async fn a_signed_in_person_redeems_an_invitation_once() {
    let harness = start().await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let invitation = invite(&alice, org).await;
    let bob = harness.oidc_member("bob").await;
    assert!(listed_orgs(&bob.client).await.is_empty());
    let redeemed: Redeemed = bob
        .client
        .post(
            "/v1/invitations/redeem",
            &json!({"token": invitation.token}),
        )
        .await
        .ok();
    assert_eq!(redeemed.org, org);
    assert_eq!(listed_orgs(&bob.client).await, [org]);
    assert!(
        actions(&alice, org)
            .await
            .iter()
            .any(|action| matches!(action, Action::JoinMember { user, .. } if *user == bob.user()))
    );
    let carol = harness.oidc_member("carol").await;
    assert!(listed_orgs(&carol.client).await.is_empty());
    carol
        .client
        .post(
            "/v1/invitations/redeem",
            &json!({"token": invitation.token}),
        )
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    // A member has nothing to redeem, and keeps the invitation open.
    let other = invite(&alice, org).await;
    alice
        .client
        .post("/v1/invitations/redeem", &json!({"token": other.token}))
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    carol
        .client
        .post("/v1/invitations/redeem", &json!({"token": other.token}))
        .await
        .ok::<Redeemed>();
}

/// How many redemptions the organization's audit chain records.
async fn redemptions(admin: &Member, org: Id) -> usize {
    let page: Value = admin
        .client
        .get(&format!("/v1/orgs/{org}/audit?limit=1000"))
        .await
        .ok();
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["action"] == "invitation.redeem")
        .count()
}

#[tokio::test]
async fn the_redeemer_gets_the_same_answer_while_the_request_waits() {
    let harness = start().await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let invitation = invite(&alice, org).await;
    let bob = harness.oidc_member("bob").await;
    let carol = harness.oidc_member("carol").await;
    let body = json!({"token": invitation.token});
    for _ in 0..2 {
        let redeemed: Redeemed = bob.client.post("/v1/invitations/redeem", &body).await.ok();
        assert_eq!(redeemed.org, org);
        let requests = harness.state.db.join_requests(org).await.unwrap();
        assert_eq!(requests.keys().collect::<Vec<_>>(), [&bob.user()]);
        assert_eq!(redemptions(&alice, org).await, 1);
    }
    carol
        .client
        .post("/v1/invitations/redeem", &body)
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");

    // Once an admin settled the request, the token is spent for Bob too,
    // also after he left again.
    for role in [RoleChange::Member, RoleChange::None] {
        alice
            .append(
                org,
                Body::MemberRole {
                    user: bob.user(),
                    role,
                },
            )
            .await
            .ok::<Appended>();
        bob.client
            .post("/v1/invitations/redeem", &body)
            .await
            .expect(StatusCode::NOT_FOUND, "not_found");
    }
}

#[tokio::test]
async fn only_admins_create_list_and_revoke_invitations() {
    let harness = start().await;
    let alice = harness.oidc_member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.oidc_member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let invitation = invite(&alice, org).await;
    bob.client
        .post_empty(&format!("/v1/orgs/{org}/invitations"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    bob.client
        .get(&format!("/v1/orgs/{org}/invitations"))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    bob.client
        .delete(&format!("/v1/orgs/{org}/invitations/{}", invitation.id))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
}
