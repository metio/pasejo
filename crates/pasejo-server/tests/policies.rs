// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Organization policies in the membership log: admission and audit.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::{Client, Harness, Options};
use pasejo_protocol::Id;
use pasejo_protocol::api::{
    Action, Actions, Append, Appended, Cosign, CreateOrg, ErrorBody, Proposal, ReplaceReason,
    ServerInfo,
};
use pasejo_protocol::encoding::Bytes;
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
        ("allowed_networks", Scope::Server, json!(["not a network"])),
        ("attestation_required", Scope::Server, json!("always")),
        ("attestation_boot_keys", Scope::Server, json!([])),
        ("attestation_boot_keys", Scope::Server, json!(["ABCD"])),
        ("attestation_max_age_seconds", Scope::Server, json!(60)),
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
    assert_eq!(refused.len(), 8, "{refused:?}");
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
        signature: Bytes(sign(Context::LogEntry, &two_admin.payload.0, &bob.client.key).unwrap()),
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
        http: pasejo_server::tls::http_client()
            .unwrap()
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
        .ok::<Appended>();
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
        reason: ReplaceReason::KeyProtection,
    }));
    assert!(
        actions
            .actions
            .contains(&Action::RotateEpoch { store, epoch: 1 })
    );
    let next = pasejo_protocol::crypto::EpochKeys::generate();
    let rotated = alice
        .start_epoch(
            org,
            store,
            1,
            &next,
            Some(&keys),
            &[common::stores::Target::Age(&alice)],
        )
        .await;
    refused_by(&rotated, "key_protection");
    // Without her device nobody could open the epoch.
    alice
        .start_epoch(org, store, 1, &next, Some(&keys), &[])
        .await
        .expect(StatusCode::BAD_REQUEST, "bad_request");
    assert_eq!(
        alice.log(org).await.state().stores[&store].current_epoch(),
        Some(0)
    );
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

/// `client` behind a trusted proxy that names `address` as the client.
fn from_address(client: &Client, address: &str) -> Client {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert("x-forwarded-for", address.parse().unwrap());
    Client {
        url: client.url.clone(),
        http: pasejo_server::tls::http_client()
            .unwrap()
            .default_headers(headers)
            .build()
            .unwrap(),
        clock: client.clock.clone(),
        token: client.token.clone(),
        key: client.key.clone(),
        user: client.user,
    }
}

fn behind_proxy(policy: &str) -> Options {
    Options {
        top: "trusted_proxies = [\"127.0.0.1/32\"]\n".to_owned(),
        extra: if policy.is_empty() {
            String::new()
        } else {
            format!("[policy]\n{policy}")
        },
        ..Options::default()
    }
}

#[tokio::test]
async fn requests_from_outside_the_allowed_networks_are_refused() {
    let harness = Harness::start_with(behind_proxy("")).await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let inside = from_address(&alice.client, "10.1.2.3");
    let outside = from_address(&alice.client, "192.0.2.7");
    alice.client = outside.clone();
    refused_by(
        &alice
            .append(
                org,
                patch(
                    &[("allowed_networks", Scope::Server, json!(["10.0.0.0/8"]))],
                    &[],
                ),
            )
            .await,
        "allowed_networks",
    );
    alice.client = inside.clone();
    alice
        .append(
            org,
            patch(
                &[(
                    "allowed_networks",
                    Scope::Server,
                    json!(["10.0.0.0/8", "2001:db8::/32"]),
                )],
                &[],
            ),
        )
        .await
        .ok::<Appended>();
    let stores = format!("/v1/orgs/{org}/stores");
    refused_by(&outside.get(&stores).await, "allowed_networks");
    refused_by(
        &outside.get(&format!("/v1/orgs/{org}/log")).await,
        "allowed_networks",
    );
    inside.get(&stores).await.ok::<Value>();
    from_address(&alice.client, "2001:db8::1")
        .get(&stores)
        .await
        .ok::<Value>();
    alice
        .append(org, patch(&[], &["allowed_networks"]))
        .await
        .ok::<Appended>();
    outside.get(&stores).await.ok::<Value>();
}

#[tokio::test]
async fn the_operator_restricts_the_networks_of_every_organization() {
    let harness = Harness::start_with(behind_proxy("allowed_networks = [\"10.0.0.0/8\"]\n")).await;
    let info: ServerInfo = harness.raw(Method::GET, "/v1/server", None).await.ok();
    assert_eq!(
        info.policy.get("allowed_networks").map(|held| held.scope),
        Some(Scope::Server)
    );
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    let stores = format!("/v1/orgs/{org}/stores");
    refused_by(
        &from_address(&alice.client, "192.0.2.7").get(&stores).await,
        "allowed_networks",
    );
    alice.client = from_address(&alice.client, "10.1.2.3");
    alice.client.get(&stores).await.ok::<Value>();
    alice
        .append(
            org,
            patch(
                &[("allowed_networks", Scope::Server, json!(["10.9.0.0/16"]))],
                &[],
            ),
        )
        .await
        .expect(StatusCode::FORBIDDEN, "policy");
}

#[test]
fn a_server_refuses_an_operator_network_list_it_cannot_parse() {
    let config = |policy: &str| {
        format!(
            "public_url = \"https://pasejo.example\"\ndatabase_url = \"sqlite::memory:\"\nmaster_key_file = \"key\"\n[policy]\n{policy}\n"
        )
    };
    assert!(
        pasejo_server::config::Config::parse(&config("allowed_networks = [\"10.0.0.0/8\"]"))
            .is_ok()
    );
    for policy in [
        "allowed_networks = []",
        "allowed_networks = [\"10.0.0.0/33\"]",
        "allowed_networks = \"10.0.0.0/8\"",
    ] {
        assert!(
            pasejo_server::config::Config::parse(&config(policy)).is_err(),
            "{policy}"
        );
    }
}

#[tokio::test]
async fn a_sign_in_is_refused_where_no_organization_of_the_person_allows_it() {
    let mut harness = Harness::start_with(behind_proxy("")).await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    alice.client = from_address(&alice.client, "10.1.2.3");
    alice
        .append(
            org,
            patch(
                &[("allowed_networks", Scope::Server, json!(["10.0.0.0/8"]))],
                &[],
            ),
        )
        .await
        .ok::<Appended>();
    let forwarding = |address: &str| {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-forwarded-for", address.parse().unwrap());
        pasejo_server::tls::http_client()
            .unwrap()
            .redirect(reqwest::redirect::Policy::none())
            .default_headers(headers)
            .build()
            .unwrap()
    };
    harness.http = forwarding("10.1.2.3, 192.0.2.7");
    let key = pasejo_protocol::composite::CompositeKey::generate();
    let (authorization, approval) = harness.device_grant(&key, "alice").await;
    harness.approve(&approval, "approve").await;
    refused_by(
        &harness.poll(&key, &authorization.device_code).await,
        "allowed_networks",
    );
    harness.http = forwarding("192.0.2.7, 10.1.2.3");
    harness.sign_in("alice").await;
    harness.http = forwarding("192.0.2.7");
    harness.sign_in("bob").await;
}

#[tokio::test]
async fn a_refused_request_from_outside_the_allowed_networks_is_audited() {
    let harness = Harness::start_with(behind_proxy("")).await;
    let mut alice = harness.member("alice").await;
    let org = harness.org(&alice, Settings::default()).await;
    alice.client = from_address(&alice.client, "10.1.2.3");
    alice
        .append(
            org,
            patch(
                &[("allowed_networks", Scope::Server, json!(["10.0.0.0/8"]))],
                &[],
            ),
        )
        .await
        .ok::<Appended>();
    let stores = format!("/v1/orgs/{org}/stores");
    refused_by(
        &from_address(&alice.client, "10.1.2.3, 192.0.2.7")
            .get(&stores)
            .await,
        "allowed_networks",
    );
    let events = pasejo_server::audit::events(&harness.state, &org.to_string(), 0, 100)
        .await
        .unwrap();
    assert!(
        events.iter().any(|event| event.action == "request.refused"
            && event.detail.as_deref() == Some(&format!("GET {stores} 403 policy"))),
        "{events:?}"
    );
}

mod attestation {
    use pasejo_protocol::attestation::testing::{
        Authority, Description, LeafKey, PivIssuer, hybrid_recipient,
    };
    use pasejo_protocol::attestation::{BootState, DeviceAttestation};
    use pasejo_protocol::device::agreement_key;

    use super::*;

    const DAY: u64 = 86_400;

    /// An attestation of `member`'s device keys, as `description` says.
    fn attest(
        authority: &Authority,
        harness: &Harness,
        member: &common::Member,
        description: &Description,
    ) -> DeviceAttestation {
        let now = harness.now() / 1000;
        let agreement = agreement_key(member.record.kind, &member.record.recipient).unwrap();
        DeviceAttestation {
            platform: "android".into(),
            signing: authority.chain(
                LeafKey::P384(
                    member
                        .record
                        .signing_key
                        .ecdsa_half()
                        .unwrap()
                        .try_into()
                        .unwrap(),
                ),
                description,
                now - DAY,
                now + DAY,
            ),
            agreement: authority.chain(
                LeafKey::X25519(agreement),
                description,
                now - DAY,
                now + DAY,
            ),
        }
    }

    async fn harness(authority: &Authority) -> Harness {
        Harness::start_with(Options {
            attestation: Some(authority.anchors()),
            ..Options::default()
        })
        .await
    }

    #[tokio::test]
    async fn an_enrollment_without_the_required_attestation_is_refused() {
        let authority = Authority::new();
        let harness = harness(&authority).await;
        let alice = harness.member("alice").await;
        let org = harness.org(&alice, Settings::default()).await;
        alice
            .append(
                org,
                patch(
                    &[("attestation_required", Scope::Server, json!("hardware"))],
                    &[],
                ),
            )
            .await
            .ok::<Appended>();

        let mut bob = harness.member("bob").await;
        refused_by(&bob.enroll(org).await, "attestation_required");

        let carol = harness.member("carol").await;
        bob.record.attestation = Some(attest(
            &authority,
            &harness,
            &carol,
            &Description::verified(),
        ));
        refused_by(&bob.enroll(org).await, "attestation_required");

        let software = Description {
            security: pasejo_protocol::attestation::SecurityLevel::Software,
            origin: 0,
            boot: None,
            ..Description::verified()
        };
        bob.record.attestation = Some(attest(&authority, &harness, &bob, &software));
        refused_by(&bob.enroll(org).await, "attestation_required");

        bob.record.attestation = Some(attest(&authority, &harness, &bob, &Description::verified()));
        bob.enroll(org).await.ok::<Value>();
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
        let mut stripped = bob.record.clone();
        stripped.attestation = None;
        refused_by(
            &alice
                .append(org, Body::DeviceAdd { device: stripped })
                .await,
            "attestation_required",
        );
        alice
            .append(
                org,
                Body::DeviceAdd {
                    device: bob.record.clone(),
                },
            )
            .await
            .ok::<Appended>();
        assert!(
            alice.log(org).await.state().devices[&bob.record.id]
                .record
                .attestation
                .is_some()
        );
    }

    #[tokio::test]
    async fn changed_keys_need_the_required_attestation() {
        let authority = Authority::new();
        for required in [true, false] {
            let harness = Harness::start_with(Options {
                attestation: Some(authority.anchors()),
                ..if required {
                    operator("attestation_required = \"hardware\"\n")
                } else {
                    Options::default()
                }
            })
            .await;
            let mut alice = harness.member("alice").await;
            let org = harness.org(&alice, Settings::default()).await;
            alice.record.recipient = harness.member("bob").await.record.recipient;
            let keys = |attestation| Body::DeviceKeys {
                device: alice.record.id,
                recipient: alice.record.recipient.clone(),
                attestation,
            };
            let bare = alice.append(org, keys(None)).await;
            if !required {
                bare.ok::<Appended>();
                continue;
            }
            refused_by(&bare, "attestation_required");
            let attestation = attest(&authority, &harness, &alice, &Description::verified());
            alice
                .append(org, keys(Some(attestation.clone())))
                .await
                .ok::<Appended>();
            let record = alice.log(org).await.state().devices[&alice.record.id]
                .record
                .clone();
            assert_eq!(record.recipient, alice.record.recipient);
            assert_eq!(record.attestation, Some(attestation));
        }
    }

    #[tokio::test]
    async fn a_self_signed_boot_counts_only_with_a_boot_key_the_organization_accepts() {
        let authority = Authority::new();
        let harness = harness(&authority).await;
        let alice = harness.member("alice").await;
        let org = harness.org(&alice, Settings::default()).await;
        alice
            .append(
                org,
                patch(
                    &[(
                        "attestation_required",
                        Scope::Server,
                        json!("verified_boot"),
                    )],
                    &[],
                ),
            )
            .await
            .ok::<Appended>();
        let grapheneos = [9u8; 32];
        let self_signed = Description {
            boot: Some((grapheneos.to_vec(), true, BootState::SelfSigned)),
            ..Description::verified()
        };
        let unlocked = Description {
            boot: Some((vec![7; 32], false, BootState::Unverified)),
            ..Description::verified()
        };

        let mut bob = harness.member("bob").await;
        bob.record.attestation = Some(attest(&authority, &harness, &bob, &unlocked));
        refused_by(&bob.enroll(org).await, "attestation_required");
        bob.record.attestation = Some(attest(&authority, &harness, &bob, &self_signed));
        refused_by(&bob.enroll(org).await, "attestation_required");

        alice
            .append(
                org,
                patch(
                    &[(
                        "attestation_boot_keys",
                        Scope::Server,
                        json!([pasejo_protocol::attestation::hex(&grapheneos)]),
                    )],
                    &[],
                ),
            )
            .await
            .ok::<Appended>();
        bob.enroll(org).await.ok::<Value>();

        let mut carol = harness.member("carol").await;
        carol.record.attestation = Some(attest(
            &authority,
            &harness,
            &carol,
            &Description::verified(),
        ));
        carol.enroll(org).await.ok::<Value>();
    }

    #[tokio::test]
    async fn a_device_older_than_the_attestation_max_age_is_listed_for_replacement() {
        let authority = Authority::new();
        let harness = harness(&authority).await;
        let alice = harness.member("alice").await;
        let org = harness.org(&alice, Settings::default()).await;
        let actions = || async {
            alice
                .client
                .get(&format!("/v1/orgs/{org}/actions"))
                .await
                .ok::<Actions>()
                .actions
        };
        let aged = Action::ReplaceDevice {
            device: alice.record.id,
            user: alice.user(),
            reason: ReplaceReason::AttestationAge,
        };
        alice
            .append(
                org,
                patch(
                    &[("attestation_max_age_seconds", Scope::Server, json!(3600))],
                    &[],
                ),
            )
            .await
            .ok::<Appended>();
        assert!(!actions().await.contains(&aged));
        harness.advance(3_601_000);
        assert!(actions().await.contains(&aged));
    }

    /// An age-plugin-yubikey recipient for a fresh P-256 key, and the key.
    fn yubikey() -> (String, p256::PublicKey) {
        use p256::elliptic_curve::sec1::ToEncodedPoint as _;
        let key = p256::PublicKey::from(
            p256::ecdsa::SigningKey::random(&mut rand_core::OsRng).verifying_key(),
        );
        let recipient = bech32::encode::<bech32::Bech32>(
            bech32::Hrp::parse("age1yubikey").unwrap(),
            key.to_encoded_point(true).as_bytes(),
        )
        .unwrap();
        (recipient, key)
    }

    #[tokio::test]
    async fn a_yubikey_attests_a_cli_device_for_hardware_but_not_for_a_verified_boot() {
        let authority = Authority::new();
        let harness = harness(&authority).await;
        let alice = harness.member("alice").await;
        let org = harness.org(&alice, Settings::default()).await;
        let require = |level: &str| {
            patch(
                &[("attestation_required", Scope::Server, json!(level))],
                &[],
            )
        };
        alice
            .append(org, require("hardware"))
            .await
            .ok::<Appended>();
        let now = harness.now() / 1000;
        let piv = |key: &p256::PublicKey| DeviceAttestation {
            platform: "yubikey-piv".into(),
            signing: Vec::new(),
            agreement: authority.piv_chain(key, now - DAY, now + DAY),
        };

        let mut bob = harness.member("bob").await;
        let (recipient, key) = yubikey();
        bob.record.recipient = recipient;
        bob.record.attestation = Some(piv(&yubikey().1));
        refused_by(&bob.enroll(org).await, "attestation_required");
        bob.record.attestation = Some(DeviceAttestation {
            agreement: authority.piv_chain_through(
                &key,
                &[PivIssuer::new(true), PivIssuer::new(false)],
                now - DAY,
                now + DAY,
            ),
            ..piv(&key)
        });
        refused_by(&bob.enroll(org).await, "attestation_required");
        bob.record.attestation = Some(piv(&key));
        bob.enroll(org).await.ok::<Value>();

        alice
            .append(org, require("verified_boot"))
            .await
            .ok::<Appended>();
        let mut carol = harness.member("carol").await;
        let (recipient, key) = yubikey();
        carol.record.recipient = recipient;
        carol.record.attestation = Some(piv(&key));
        refused_by(&carol.enroll(org).await, "attestation_required");
    }

    #[tokio::test]
    async fn a_post_quantum_yubikey_enrolls_under_hardware_with_post_quantum_wrappings() {
        let authority = Authority::new();
        let harness = harness(&authority).await;
        let mut alice = harness.member("alice").await;
        alice.record.recipient = age::pq::Identity::generate().to_public().to_string();
        let settings = Settings {
            pq_wrappings: true,
            ..Settings::default()
        };
        let org = harness.org(&alice, settings).await;
        let require = |level: &str| {
            patch(
                &[("attestation_required", Scope::Server, json!(level))],
                &[],
            )
        };
        alice
            .append(org, require("hardware"))
            .await
            .ok::<Appended>();
        let now = harness.now() / 1000;
        let piv = |key: &p256::PublicKey| DeviceAttestation {
            platform: "yubikey-piv".into(),
            signing: Vec::new(),
            agreement: authority.piv_chain(key, now - DAY, now + DAY),
        };

        let (_, key) = yubikey();
        let mut bob = harness.member("bob").await;
        bob.record.recipient = hybrid_recipient(&[3; 1184], &key);
        bob.record.attestation = Some(piv(&yubikey().1));
        refused_by(&bob.enroll(org).await, "attestation_required");
        bob.record.attestation = Some(piv(&key));
        bob.enroll(org).await.ok::<Value>();

        alice
            .append(org, require("verified_boot"))
            .await
            .ok::<Appended>();
        let mut carol = harness.member("carol").await;
        carol.record.recipient = hybrid_recipient(&[3; 1184], &key);
        carol.record.attestation = Some(piv(&key));
        refused_by(&carol.enroll(org).await, "attestation_required");
    }
}
