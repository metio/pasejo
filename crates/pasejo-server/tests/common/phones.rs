// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A laptop that founds organizations and a phone running the apps' core,
//! `pasejo-mobile`, signing in to the harness and enrolling.

// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use pasejo_client::session::Poll;
use pasejo_client::transport::Clock;
use pasejo_client::{Client, DeviceIdentity};
use pasejo_mobile::{
    Device, DeviceSigner, KeyAgreement, generate_secret, software_agreement, software_signer,
};
use pasejo_protocol::Id;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::log::{Body, OrgLog};
use rand_core::OsRng;
use reqwest::StatusCode;

use super::Harness;

pub const REDIRECT: &str = "wtf.metio.pasejo:/auth";

pub fn sync<T>(work: impl FnOnce() -> T) -> T {
    tokio::task::block_in_place(work)
}

pub fn clock(harness: &Harness) -> Clock {
    let clock = Arc::clone(&harness.state.clock);
    Arc::new(move || clock.now())
}

pub struct Laptop {
    pub client: Client,
    pub identity: age::x25519::Identity,
}

impl Laptop {
    pub fn identities(&self) -> Vec<Box<dyn age::Identity>> {
        vec![Box::new(self.identity.clone())]
    }
}

pub async fn laptop(harness: &Harness, subject: &str) -> Laptop {
    let identity = age::x25519::Identity::generate();
    let mut client = Client::new(
        &harness.url,
        DeviceIdentity {
            id: Id::random(),
            signer: Arc::new(SigningKey::generate(&mut OsRng)),
            kind: DeviceKind::Age,
            recipient: identity.to_public().to_string(),
            label: "laptop".into(),
            protection: None,
            attestation: None,
        },
        clock(harness),
        Duration::from_secs(20),
    );
    let authorization = sync(|| client.start_login()).unwrap();
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &super::capitalize(subject),
    );
    let page = harness
        .follow_to_callback(&authorization.verification_uri_complete)
        .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text());
    let approval = super::between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
    assert!(matches!(
        sync(|| client.poll_login(&authorization)).unwrap(),
        Poll::Done(_)
    ));
    Laptop { client, identity }
}

pub struct Phone {
    pub device: Arc<Device>,
    pub signer: Arc<dyn DeviceSigner>,
    pub agreement: Arc<dyn KeyAgreement>,
}

pub fn phone(harness: &Harness) -> Phone {
    let signer = software_signer(generate_secret()).unwrap();
    let agreement = software_agreement(generate_secret()).unwrap();
    let device = Device::create(
        harness.url.clone(),
        "phone".into(),
        Arc::clone(&signer),
        agreement.public_key(),
        vec![],
    )
    .unwrap();
    Phone {
        device,
        signer,
        agreement,
    }
}

pub async fn sign_in(harness: &Harness, phone: &Phone, subject: &str) {
    let url = phone.device.start_sign_in(REDIRECT.into());
    harness.idp.set_user(
        subject,
        &format!("{subject}@example.com"),
        &super::capitalize(subject),
    );
    let redirect = harness.follow_to_callback(&url).await.location().unwrap();
    assert!(redirect.starts_with(REDIRECT), "{redirect}");
    sync(|| phone.device.finish_sign_in(redirect)).unwrap();
}

/// Approves the phone's enrollment and wraps the store keys to it.
pub fn approve(alice: &Laptop, log: &mut OrgLog, phone: &Phone) {
    let org = log.state().org;
    let id: Id = phone.device.device_id().parse().unwrap();
    sync(|| {
        let enrollment = alice
            .client
            .enrollments(org)
            .unwrap()
            .into_iter()
            .find(|enrollment| enrollment.device.id == id)
            .unwrap();
        assert_eq!(enrollment.fingerprint, phone.device.fingerprint());
        alice
            .client
            .append_fresh(
                log,
                Body::DeviceAdd {
                    device: enrollment.device,
                },
            )
            .unwrap();
        alice
            .client
            .run_actions(log, &alice.identities(), &[0; 32])
            .unwrap();
    });
}
