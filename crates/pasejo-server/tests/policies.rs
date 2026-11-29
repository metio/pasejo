// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization policies in the membership log: admission and audit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, Harness, Options};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Action, Actions, Append, Appended, Cosign, CreateOrg, ErrorBody, Proposal, ServerInfo,
};
use pasejo_protocol::encoding::Fixed;
use pasejo_protocol::envelope::{Context, Signature, sign};
use pasejo_protocol::log::{Approval, Body, PolicySetting, RoleChange, Settings, genesis};
use pasejo_protocol::policy::{Protection, Scope};
use reqwest::{Method, StatusCode};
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

/// Asserts that `reply` is a `policy` refusal naming `key`.
#[track_caller]
fn refused_by(reply: &common::Reply, key: &str) {
    reply.expect(StatusCode::FORBIDDEN, "policy");
    assert_eq!(reply.json::<ErrorBody>().policy.as_deref(), Some(key));
}

fn operator(policy: &str) -> Options {
    Options {
        extra: format!("[policy]\n{policy}"),
        ..Options::default()
    }
}

#[tokio::test]
async fn the_server_publishes_its_operator_layer_and_holds_organizations_to_it() {
    let harness = Harness::start_with(operator(
        "clipboard_allowed = false\ndevice_approval = \"manual\"\n",
    ))
    .await;
    let info: ServerInfo = harness.raw(Method::GET, "/v1/server", None).await.ok();
    assert_eq!(
        info.policy.keys().map(String::as_str).collect::<Vec<_>>(),
        ["clipboard_allowed", "device_approval"]
    );
    let alice = harness.member("alice").await;
    let loose = genesis(
        Id::random(),
        "Acme",
        alice.record.clone(),
        Settings {
            device_approval: Approval::Automatic,
            ..Settings::default()
        },
        harness.now(),
        &alice.client.key,
    )
    .unwrap();
    refused_by(
        &alice
            .client
            .post("/v1/orgs", &CreateOrg { genesis: loose })
            .await,
        "device_approval",
    );
    let org = harness.org(&alice, Settings::default()).await;
    refused_by(
        &alice
            .append(
                org,
                patch(&[("clipboard_allowed", Scope::Client, json!(true))], &[]),
            )
            .await,
        "clipboard_allowed",
    );
    refused_by(
        &alice
            .append(
                org,
                Body::OrgSettings {
                    settings: Settings {
                        device_approval: Approval::Automatic,
                        ..Settings::default()
                    },
                },
            )
            .await,
        "device_approval",
    );
    for body in [
        patch(&[("clipboard_allowed", Scope::Client, json!(false))], &[]),
        patch(&[("approval_compare", Scope::Client, json!(false))], &[]),
        patch(&[], &["clipboard_allowed"]),
    ] {
        alice.append(org, body).await.ok::<Appended>();
    }
}

#[tokio::test]
async fn a_server_refuses_to_start_with_an_operator_policy_it_cannot_parse() {
    let config = |policy: &str| {
        format!(
            "public_url = \"https://pasejo.example\"\ndatabase_url = \"sqlite::memory:\"\nmaster_key_file = \"key\"\n[policy]\n{policy}\n"
        )
    };
    assert!(pasejo_server::config::Config::parse(&config("clipboard_allowed = false")).is_ok());
    for policy in [
        "clipboard_allowed = \"no\"",
        "unlock_max_seconds = 1",
        "no_such_policy = true",
    ] {
        assert!(
            pasejo_server::config::Config::parse(&config(policy)).is_err(),
            "{policy}"
        );
    }
}

/// `client` declaring `user_agent` in every request.
fn declaring(client: &Client, user_agent: &str) -> Client {
    Client {
        url: client.url.clone(),
        http: reqwest::Client::builder()
            .user_agent(user_agent)
            .build()
            .unwrap(),
        clock: client.clock.clone(),
        token: client.token.clone(),
        key: client.key.clone(),
        user: client.user,
    }
}

#[tokio::test]
async fn outdated_clients_read_the_log_and_their_enrollment_but_nothing_else() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    alice
        .append(
            org,
            patch(
                &[("min_client_version", Scope::Client, json!("2026.11.30"))],
                &[],
            ),
        )
        .await
        .ok::<Appended>();
    let stores = format!("/v1/orgs/{org}/stores");
    let outdated = declaring(&alice.client, "pasejo/1.0.0 (cli)");
    refused_by(&outdated.get(&stores).await, "min_client_version");
    outdated
        .get(&format!("/v1/orgs/{org}/log"))
        .await
        .ok::<Value>();
    outdated
        .get(&format!("/v1/orgs/{org}/enrollments/{}", alice.record.id))
        .await
        .ok::<Value>();
    declaring(&alice.client, "pasejo/2026.11.30 (cli)")
        .get(&stores)
        .await
        .ok::<Value>();
    declaring(&alice.client, "Mozilla/5.0")
        .get(&stores)
        .await
        .ok::<Value>();
}

#[tokio::test]
async fn devices_short_of_the_key_protection_policy_are_refused_and_replaced() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let store = alice.create_store(org).await;
    let keys = pasejo_protocol::crypto::EpochKeys::generate();
    alice
        .start_epoch(
            org,
            store,
            0,
            &keys,
            None,
            &[common::stores::Target::Age(&alice)],
        )
        .await
        .expect(StatusCode::NO_CONTENT, "");
    alice
        .append(
            org,
            patch(&[("key_protection", Scope::Client, json!("verified"))], &[]),
        )
        .await
        .ok::<Appended>();

    let mut bob = harness.member("bob").await;
    refused_by(&bob.enroll(org).await, "key_protection");
    bob.record.protection = Some(Protection::File);
    refused_by(&bob.enroll(org).await, "key_protection");
    alice
        .append(
            org,
            Body::MemberRole {
                user: bob.user(),
                role: RoleChange::Member,
            },
        )
        .await
        .ok::<Appended>();
    refused_by(
        &alice
            .append(
                org,
                Body::DeviceAdd {
                    device: bob.record.clone(),
                },
            )
            .await,
        "key_protection",
    );
    bob.record.protection = Some(Protection::Hardware);
    bob.enroll(org).await.ok::<Value>();
    alice
        .append(
            org,
            Body::DeviceAdd {
                device: bob.record.clone(),
            },
        )
        .await
        .ok::<Appended>();
    assert_eq!(
        alice.log(org).await.state().devices[&bob.record.id]
            .record
            .protection,
        Some(Protection::Hardware)
    );

    // Alice's device declared nothing, which counts as a plain file: it
    // holds the current epoch, so the epoch is stale, and it is listed for
    // replacement.
    let actions: Actions = alice
        .client
        .get(&format!("/v1/orgs/{org}/actions"))
        .await
        .ok();
    assert!(actions.actions.contains(&Action::ReplaceDevice {
        device: alice.record.id,
        user: alice.user(),
    }));
    assert!(
        actions
            .actions
            .contains(&Action::RotateEpoch { store, epoch: 1 })
    );
    let next = pasejo_protocol::crypto::EpochKeys::generate();
    let epoch = |full: Vec<Id>| Body::StoreEpoch {
        store,
        epoch: 1,
        names_commit: pasejo_protocol::crypto::names_commitment(store, 1, &next.names),
        data_commit: pasejo_protocol::crypto::data_commitment(store, 1, next.data().unwrap()),
        full,
        names_only: Vec::new(),
    };
    refused_by(
        &alice.append(org, epoch(vec![alice.record.id])).await,
        "key_protection",
    );
    alice.append(org, epoch(Vec::new())).await.ok::<Appended>();
}

#[tokio::test]
async fn only_machine_sessions_declare_a_machine_protection() {
    let harness = Harness::start().await;
    let alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let mut bob = harness.member("bob").await;
    bob.record.protection = Some(Protection::Machine);
    refused_by(&bob.enroll(org).await, "key_protection");
    refused_by(
        &alice
            .append(
                org,
                Body::DeviceAdd {
                    device: bob.record.clone(),
                },
            )
            .await,
        "key_protection",
    );
}
