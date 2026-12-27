// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Refusing and withdrawing pending enrollments.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Harness, Member};
use pasejo_protocol::Id;
use pasejo_protocol::api::{Appended, Enrollment, Enrollments, Me};
use pasejo_protocol::log::{Body, RoleChange, Settings};
use pasejo_server::audit;
use reqwest::StatusCode;

fn path(org: Id, device: Id) -> String {
    format!("/v1/orgs/{org}/enrollments/{device}")
}

async fn pending(member: &Member, org: Id) -> Vec<Id> {
    let listed: Enrollments = member
        .client
        .get(&format!("/v1/orgs/{org}/enrollments"))
        .await
        .ok();
    listed
        .enrollments
        .into_iter()
        .map(|enrollment| enrollment.device.id)
        .collect()
}

/// The successful events of `org` that took an enrollment back, as action
/// and device.
async fn taken_back(harness: &Harness, org: Id) -> Vec<(String, String)> {
    audit::events(&harness.state, &org.to_string(), 0, 1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|event| event.outcome == "ok" && event.action.starts_with("device.enrollment."))
        .inspect(|event| {
            assert_eq!(
                pasejo_server_core::audit::is_alert(event),
                event.action == "device.enrollment.refuse",
                "{}",
                event.action
            );
        })
        .map(|event| (event.action, event.detail.unwrap_or_default()))
        .collect()
}

#[tokio::test]
async fn the_owner_refuses_a_pending_device_which_may_ask_again() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let second = harness.member("bob").await;
    second.enroll(org).await.ok::<Enrollment>();
    assert_eq!(pending(&bob, org).await, [second.record.id]);

    let refused = bob.client.delete(&path(org, second.record.id)).await;
    assert_eq!(refused.status, StatusCode::NO_CONTENT, "{}", refused.text());
    assert!(pending(&bob, org).await.is_empty());
    assert!(pending(&alice, org).await.is_empty());
    assert_eq!(
        taken_back(&harness, org).await,
        [(
            "device.enrollment.refuse".to_owned(),
            second.record.id.to_string()
        )]
    );
    // Bob stays a member and keeps the organization.
    let me: Me = bob.client.get("/v1/me").await.ok();
    assert_eq!(me.orgs.len(), 1);

    bob.client
        .delete(&path(org, second.record.id))
        .await
        .expect(StatusCode::NOT_FOUND, "not_found");
    second.enroll(org).await.ok::<Enrollment>();
    assert_eq!(pending(&bob, org).await, [second.record.id]);
}

#[tokio::test]
async fn the_enrolling_device_withdraws_its_own_enrollment_only() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let phone = harness.member("alice").await;
    let tablet = harness.member("alice").await;
    phone.enroll(org).await.ok::<Enrollment>();
    tablet.enroll(org).await.ok::<Enrollment>();

    // A device that is not active itself refuses nobody else.
    phone
        .client
        .delete(&path(org, tablet.record.id))
        .await
        .expect(StatusCode::FORBIDDEN, "forbidden");
    let withdrawn = phone.client.delete(&path(org, phone.record.id)).await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert_eq!(pending(&alice, org).await, [tablet.record.id]);
    assert_eq!(
        taken_back(&harness, org).await,
        [(
            "device.enrollment.withdraw".to_owned(),
            phone.record.id.to_string()
        )]
    );
}

#[tokio::test]
async fn admins_and_approvers_refuse_other_people_and_members_do_not() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let bob = harness.member("bob").await;
    harness.join(&alice, &bob, org, RoleChange::Member).await;
    let erin = harness.member("erin").await;
    harness.join(&alice, &erin, org, RoleChange::Approver).await;
    let carol = harness.member("carol").await;

    for approver in [&alice, &erin] {
        carol.enroll(org).await.ok::<Enrollment>();
        bob.client
            .delete(&path(org, carol.record.id))
            .await
            .expect(StatusCode::FORBIDDEN, "forbidden");
        assert_eq!(pending(approver, org).await, [carol.record.id]);
        let refused = approver.client.delete(&path(org, carol.record.id)).await;
        assert_eq!(refused.status, StatusCode::NO_CONTENT, "{}", refused.text());
        assert!(pending(approver, org).await.is_empty());
    }
    assert_eq!(taken_back(&harness, org).await.len(), 2);
}

#[tokio::test]
async fn unknown_and_added_devices_are_not_found() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let phone = harness.member("alice").await;
    phone.enroll(org).await.ok::<Enrollment>();
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: phone.record.clone(),
            },
        )
        .await
        .ok::<Appended>();
    for device in [phone.record.id, alice.record.id, Id::random()] {
        alice
            .client
            .delete(&path(org, device))
            .await
            .expect(StatusCode::NOT_FOUND, "not_found");
    }
    assert!(taken_back(&harness, org).await.is_empty());
}

#[tokio::test]
async fn a_newcomers_join_request_goes_with_their_last_enrollment() {
    use pasejo_server_core::storage::MemberStorage;

    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness
        .org(
            &alice,
            Settings {
                auto_join: true,
                ..Settings::default()
            },
        )
        .await;
    let phone = harness.member("bob").await;
    let laptop = harness.member("bob").await;
    phone.enroll(org).await.ok::<Enrollment>();
    laptop.enroll(org).await.ok::<Enrollment>();
    let requests = async || harness.state.db.join_requests(org).await.unwrap().len();
    assert_eq!(requests().await, 1);

    alice.client.delete(&path(org, phone.record.id)).await;
    assert_eq!(requests().await, 1, "another enrollment still waits");
    alice.client.delete(&path(org, laptop.record.id)).await;
    assert_eq!(requests().await, 0);
    let me: Me = laptop.client.get("/v1/me").await.ok();
    assert!(me.orgs.is_empty());
}
