// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization policies in the membership log: admission and audit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::Harness;
use pasejo_protocol::api::{Append, Appended, Cosign, Proposal};
use pasejo_protocol::encoding::Fixed;
use pasejo_protocol::envelope::{Context, Signature, sign};
use pasejo_protocol::log::{Body, PolicySetting, RoleChange, Settings};
use pasejo_protocol::policy::Scope;
use reqwest::StatusCode;
use serde_json::{Value, json};

fn patch(set: &[(&str, Scope, Value)], unset: &[&str]) -> Body {
    Body::OrgPolicy {
        set: set
            .iter()
            .map(|(key, scope, value)| {
                (
                    (*key).to_owned(),
                    PolicySetting {
                        scope: *scope,
                        value: value.clone(),
                    },
                )
            })
            .collect(),
        unset: unset.iter().map(|key| (*key).to_owned()).collect(),
    }
}

#[tokio::test]
async fn the_server_admits_known_policies_and_audits_their_keys() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    alice
        .append(
            org,
            patch(
                &[
                    ("clipboard_allowed", Scope::Client, json!(false)),
                    ("min_client_version", Scope::Client, json!("2026.11.30")),
                ],
                &["export_allowed"],
            ),
        )
        .await
        .ok::<Appended>();
    let log = alice.log(org).await;
    assert_eq!(
        log.state()
            .policy
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["clipboard_allowed", "min_client_version"]
    );
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    let append = events
        .iter()
        .find(|event| event.action == "log.append" && event.outcome == "ok")
        .unwrap();
    assert_eq!(
        append.detail.as_deref(),
        Some("org.policy: set clipboard_allowed, min_client_version; unset export_allowed")
    );
}

#[tokio::test]
async fn the_server_refuses_policies_it_does_not_know_or_cannot_parse() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    for (key, scope, value) in [
        ("org_future", Scope::Client, json!(true)),
        ("allowed_networks", Scope::Server, json!(["10.0.0.0/8"])),
        ("clipboard_clear_seconds", Scope::Client, json!(2)),
        ("clipboard_allowed", Scope::Server, json!(false)),
    ] {
        alice
            .append(org, patch(&[(key, scope, value)], &[]))
            .await
            .expect(StatusCode::BAD_REQUEST, "rejected");
    }
    assert!(alice.log(org).await.state().policy.is_empty());
    alice
        .append(org, patch(&[], &["org_future"]))
        .await
        .ok::<Appended>();
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    let refused: Vec<&str> = events
        .iter()
        .filter(|event| event.action == "log.append" && event.outcome == "denied")
        .filter_map(|event| event.detail.as_deref())
        .collect();
    assert_eq!(refused.len(), 4, "{refused:?}");
    assert!(
        refused[0].starts_with("org.policy: set org_future: ")
            && refused[0].contains("the policy org_future is unknown"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn a_second_admin_is_never_asked_to_cosign_a_policy_the_server_refuses() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let bob = harness.member("bob").await;
    let org = harness.org(&alice, Settings::default()).await;
    harness.join(&alice, &bob, org, RoleChange::Admin).await;
    let two_admin = alice
        .sealed(
            org,
            Body::OrgSettings {
                settings: Settings {
                    two_admin: true,
                    ..Settings::default()
                },
            },
        )
        .await;
    let proposal: Proposal = alice
        .client
        .post(
            &format!("/v1/orgs/{org}/log/proposals"),
            &Append {
                entry: two_admin.clone(),
            },
        )
        .await
        .ok();
    let signature = Signature {
        device: bob.record.id,
        signature: Fixed(sign(
            Context::LogEntry,
            &two_admin.payload.0,
            &bob.client.key,
        )),
    };
    bob.client
        .post(
            &format!("/v1/orgs/{org}/log/proposals/{}/cosign", proposal.id),
            &Cosign { signature },
        )
        .await
        .ok::<Appended>();
    assert!(alice.log(org).await.state().settings.two_admin);

    let unknown = alice
        .sealed(
            org,
            patch(&[("org_future", Scope::Client, json!(true))], &[]),
        )
        .await;
    alice
        .client
        .post(
            &format!("/v1/orgs/{org}/log/proposals"),
            &Append { entry: unknown },
        )
        .await
        .expect(StatusCode::BAD_REQUEST, "rejected");
    let known = alice
        .sealed(
            org,
            patch(&[("export_allowed", Scope::Client, json!(false))], &[]),
        )
        .await;
    alice
        .client
        .post(
            &format!("/v1/orgs/{org}/log/proposals"),
            &Append { entry: known },
        )
        .await
        .ok::<Proposal>();
}
