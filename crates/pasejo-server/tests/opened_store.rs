// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! One suite over [`OpenedStore`], run against a store on a real server, in
//! a directory and in a pack.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]

mod common;

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use common::{Harness, NewStore as _, between};
use pasejo_client::files::{
    Area, Created, Directory, FileStore, Found, Founder, Identities, Opening, PackFiles, Seat,
    StoreFiles, found, found_pack,
};
use pasejo_client::opened::{Access, OpenedStore, Remembered};
use pasejo_client::server_store::ServerStore;
use pasejo_client::session::Poll;
use pasejo_client::store::{Changes, Kind};
use pasejo_client::{Client, DeviceIdentity, Error, Result};
use pasejo_protocol::Id;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::log::Settings;
use pasejo_protocol::passkey::{ML_DSA_87, Passkey};
use pasejo_protocol::store::{ObjectPlain, OtpParams};
use reqwest::StatusCode;

fn device() -> (DeviceIdentity, age::pq::Identity) {
    let identity = age::pq::Identity::generate();
    let device = DeviceIdentity {
        id: Id::random(),
        signer: Arc::new(CompositeKey::generate()),
        kind: DeviceKind::Age,
        recipient: identity.to_public().to_string(),
        label: "laptop".into(),
        protection: None,
        attestation: None,
    };
    (device, identity)
}

fn boxed(identity: &age::pq::Identity) -> Vec<Box<dyn age::Identity>> {
    vec![Box::new(identity.clone())]
}

fn secrets(values: &[(&str, Option<&str>)]) -> Changes {
    Changes {
        secrets: values
            .iter()
            .map(|(name, value)| ((*name).into(), value.map(Into::into)))
            .collect(),
        ..Changes::default()
    }
}

fn secret(store: &dyn OpenedStore, name: &str) -> String {
    let key = (Kind::Secret, name.to_owned());
    match store.objects(std::slice::from_ref(&key)).unwrap().get(&key) {
        Some(ObjectPlain::Secret { secret }) => secret.clone(),
        other => panic!("{other:?}"),
    }
}

/// Runs the suite on an empty `store`; `elsewhere` is the same store as
/// another program has it open, and `again` opens it anew.
fn suite(
    store: &mut dyn OpenedStore,
    elsewhere: &mut dyn OpenedStore,
    again: &dyn Fn() -> Box<dyn OpenedStore>,
) {
    let commit = |store: &mut dyn OpenedStore, changes: &Changes| {
        let committed = store.commit(changes, &[]).unwrap();
        assert!(committed.settled.is_empty());
    };
    assert_eq!(store.view().access, Access::Writable);
    assert!(store.view().plain.secrets.is_empty());

    // Write, with lookup fields.
    let mut changes = secrets(&[
        ("web/mail", Some("one\nurl: https://mail.example")),
        ("web/news", Some("two\nurl: https://news.example")),
        ("gone", Some("three")),
    ]);
    let otp = OtpParams {
        secret: "JBSWY3DPEHPK3PXP".into(),
        otp_type: "hotp".into(),
        algorithm: "sha1".into(),
        digits: 6,
        period: 30,
        counter: 7,
        skew: 0,
    };
    changes.otp.insert("bank".into(), Some(otp.clone()));
    commit(store, &changes);
    assert_eq!(secret(store, "web/mail"), "one\nurl: https://mail.example");
    let bank = (Kind::Otp, "bank".to_owned());
    let values = store.objects(std::slice::from_ref(&bank)).unwrap();
    assert_eq!(values.get(&bank), Some(&ObjectPlain::Otp { otp }));
    let lookup = store.lookup().unwrap();
    assert!(lookup.incomplete.is_empty());
    assert!(lookup.plain.secrets["web/mail"].contains("https://mail.example"));
    assert!(!lookup.plain.secrets["web/mail"].contains("one"));

    // Rename, which keeps the object, and remove.
    let id = store.view().plain.secrets["web/mail"].id;
    let mut changes = secrets(&[("gone", None)]);
    changes
        .renames
        .push((Kind::Secret, "web/mail".into(), "mail".into()));
    commit(store, &changes);
    let plain = &store.view().plain;
    assert_eq!(plain.secrets["mail"].id, id);
    assert_eq!(
        plain.secrets.keys().collect::<Vec<_>>(),
        ["mail", "web/news"]
    );
    assert!(matches!(
        store.objects(&[(Kind::Secret, "gone".into())]),
        Err(Error::Unavailable(_))
    ));
    let lookup = store.lookup().unwrap();
    assert!(lookup.plain.secrets["mail"].contains("https://mail.example"));

    // Rewrite, which changes the object and not the value.
    let before = store.view().plain.secrets["mail"].clone();
    let rewrite = Changes {
        rewrite: [(Kind::Secret, "mail".into())].into(),
        ..Changes::default()
    };
    commit(store, &rewrite);
    let after = &store.view().plain.secrets["mail"];
    assert_eq!((after.id, after.version), (before.id, before.version + 1));
    assert_ne!(after.hash, before.hash);
    assert_eq!(secret(store, "mail"), "one\nurl: https://mail.example");

    // A passkey, whose lookup metadata holds no key.
    let passkey = Passkey::generate("example.com", "aGFuZGxl", "anna", "", ML_DSA_87, 1).unwrap();
    let changes = Changes {
        passkeys: [("web/login".into(), Some(passkey.clone()))].into(),
        ..Changes::default()
    };
    commit(store, &changes);
    assert_eq!(
        store.lookup().unwrap().plain.passkeys["web/login"],
        passkey.lookup()
    );
    let key = (Kind::Passkey, "web/login".to_owned());
    let values = store.objects(std::slice::from_ref(&key)).unwrap();
    assert!(
        matches!(values.get(&key), Some(ObjectPlain::Passkey { passkey: held }) if *held == passkey)
    );

    // The other program wrote nothing yet and knows only the empty store.
    // What it adds does not touch what changed meanwhile.
    commit(elsewhere, &secrets(&[("theirs", Some("x"))]));
    assert_eq!(secret(elsewhere, "mail"), "one\nurl: https://mail.example");
    commit(store, &secrets(&[("ours", Some("y"))]));
    assert_eq!(secret(store, "theirs"), "x");

    // A change of an entry this program has not seen is not undone.
    commit(elsewhere, &secrets(&[("theirs", Some("x2"))]));
    let error = store
        .commit(&secrets(&[("theirs", Some("lost"))]), &[])
        .unwrap_err();
    assert!(
        matches!(&error, Error::ConcurrentChange(name) if name == "theirs"),
        "{error}"
    );

    let fresh = again();
    assert_eq!(secret(&*fresh, "ours"), "y");
    assert_eq!(secret(&*fresh, "theirs"), "x2");
    assert_eq!(fresh.view().tips, elsewhere.view().tips);
    assert!(fresh.view().conflicts.is_empty());
}

fn open_files<F: StoreFiles>(
    files: F,
    device: &DeviceIdentity,
    identity: &age::pq::Identity,
) -> FileStore<F> {
    let opening = Opening::FirstUse {
        genesis: None,
        head: None,
    };
    Found::new(files, opening)
        .unwrap()
        .read(Seat::Device(device.clone()))
        .unwrap()
        .unlock(&Identities {
            list: &boxed(identity),
            complete: true,
        })
        .map_err(|locked| locked.into_error())
        .unwrap()
}

#[test]
fn a_directory_passes_the_suite() {
    let (device, identity) = device();
    let parent = tempfile::tempdir().unwrap();
    let target = parent.path().join("family");
    let identities = boxed(&identity);
    let founder = Founder {
        user: Id::random(),
        device: &device,
        identities: &identities,
    };
    let time = pasejo_client::transport::system_clock()();
    let mut store = found(&target, "Family", &founder, time).unwrap();
    let open = || open_files(Directory::open(&target).unwrap(), &device, &identity);
    suite(&mut store, &mut open(), &|| Box::new(open()));
    assert!(matches!(store.remembered(), Remembered::Files(_)));
}

/// A pack two programs have open.
#[derive(Clone)]
struct SharedPack(Rc<RefCell<PackFiles>>);

impl StoreFiles for SharedPack {
    fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
        self.0.borrow().list(area, each)
    }

    fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>> {
        self.0.borrow().read(path)
    }

    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
        self.0.borrow_mut().create(path, bytes)
    }

    fn remove(&mut self, path: &FilePath) -> Result<()> {
        self.0.borrow_mut().remove(path)
    }
}

#[test]
fn a_pack_passes_the_suite() {
    let (device, identity) = device();
    let identities = boxed(&identity);
    let founder = Founder {
        user: Id::random(),
        device: &device,
        identities: &identities,
    };
    let time = pasejo_client::transport::system_clock()();
    let founded = found_pack("Family", &founder, time).unwrap();
    let pack = SharedPack(Rc::new(RefCell::new(founded.files().clone())));
    let open = || open_files(pack.clone(), &device, &identity);
    suite(&mut open(), &mut open(), &|| Box::new(open()));
    let document = pack.0.borrow().encode().unwrap();
    assert_eq!(PackFiles::decode(&document).unwrap(), *pack.0.borrow());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_store_passes_the_suite() {
    let harness = Harness::start().await;
    let (device, identity) = device();
    let clock = Arc::clone(&harness.state.clock);
    let mut client = Client::new(
        &harness.url,
        device,
        Arc::new(move || clock.now()),
        Duration::from_secs(20),
    );
    let authorization = tokio::task::block_in_place(|| client.start_login()).unwrap();
    harness.idp.set_user("alice", "alice@example.com", "Alice");
    let page = harness
        .follow_to_callback(&authorization.verification_uri_complete)
        .await;
    let approval = between(&page.text(), "name=\"approval\" value=\"", "\"").unwrap();
    assert_eq!(
        harness.approve(&approval, "approve").await.status,
        StatusCode::OK
    );
    tokio::task::block_in_place(|| {
        assert!(matches!(
            client.poll_login(&authorization).unwrap(),
            Poll::Done(_)
        ));
        let mut log = client
            .create_org(Id::random(), "Acme", Settings::founding())
            .unwrap();
        let (ring, _) = client.new_store(&mut log, "s").unwrap();
        let open = || {
            let (client, log, ring) = (client.clone(), log.clone(), ring.clone());
            ServerStore::open(client, log, ring, boxed(&identity), None).unwrap()
        };
        let mut store = open();
        suite(&mut store, &mut open(), &|| Box::new(open()));
        assert!(matches!(store.remembered(), Remembered::Server(Some(_))));
    });
}
