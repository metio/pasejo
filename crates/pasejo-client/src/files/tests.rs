// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Tests over stores that an honest founder made and whose further log
//! entries are signed by hand, since this module offers no operation that
//! changes who has access.

mod directory;
mod floods;
mod founding;
mod opening;
mod packs;
mod wrappings;
mod writing;

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use age_core::format::{FileKey, Stanza};
use pasejo_protocol::Id;
use pasejo_protocol::api::ChainLink;
use pasejo_protocol::composite::CompositeKey;
use pasejo_protocol::crypto::{EpochKeys, data_commitment, names_commitment, seal_chain};
use pasejo_protocol::device::DeviceKind;
use pasejo_protocol::encoding::{Bytes, Hash};
use pasejo_protocol::filestore::StoreIds;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::sealed::{self, sealing_epoch};
use pasejo_protocol::log::{
    Body, OrgLog, Principal, RoleChange, StoreRoleChange, next_entry, seal_entry,
};
use pasejo_protocol::store::OtpParams;
use pasejo_protocol::wrapping::wrap_age;

use super::pack::PackFiles;
use super::*;
use crate::opened::{Access, Block, Committed, OpenedStore as _};
use crate::store::{Changes, Kind};
use crate::transport::{DeviceIdentity, system_clock};
use crate::{Error, Result};

/// A person with one device.
#[derive(Clone)]
struct Member {
    user: Id,
    device: DeviceIdentity,
    identity: age::pq::Identity,
}

impl Member {
    fn new(label: &str) -> Self {
        let identity = age::pq::Identity::generate();
        Self {
            user: Id::random(),
            device: DeviceIdentity {
                id: Id::random(),
                signer: Arc::new(CompositeKey::generate()),
                kind: DeviceKind::Age,
                recipient: identity.to_public().to_string(),
                label: label.into(),
                protection: None,
                attestation: None,
            },
            identity,
        }
    }

    fn identities(&self) -> Vec<Box<dyn age::Identity>> {
        vec![Box::new(self.identity.clone())]
    }

    fn seat(&self) -> Seat {
        Seat::Device(self.device.clone())
    }

    /// Founds a store in a pack.
    fn found(&self) -> FileStore<PackFiles> {
        let founder = Founder {
            user: self.user,
            device: &self.device,
            identities: &self.identities(),
        };
        found_pack("Family", &founder, system_clock()()).unwrap()
    }

    /// Opens `files`, holding every identity.
    fn open<F: StoreFiles>(
        &self,
        files: F,
        opening: Opening,
    ) -> Result<FileStore<F>, Box<Locked<F>>> {
        let sealed = Found::new(files, opening)
            .unwrap()
            .read(self.seat())
            .unwrap();
        sealed.unlock(&Identities {
            list: &self.identities(),
            complete: true,
        })
    }

    fn open_new<F: StoreFiles>(&self, files: F) -> Result<FileStore<F>, Box<Locked<F>>> {
        self.open(files, FIRST_USE)
    }
}

const FIRST_USE: Opening = Opening::FirstUse {
    genesis: None,
    head: None,
};

fn known(memory: Memory) -> Opening {
    Opening::Known(Box::new(memory))
}

/// The refusal behind `error`.
fn refusal(error: &Error) -> &Refusal {
    match error {
        Error::FileStore(refusal) => refusal,
        other => panic!("{other} is no refusal of a file store"),
    }
}

fn why<T, F: StoreFiles>(opened: Result<T, Box<Locked<F>>>) -> Refusal {
    match opened {
        Ok(_) => panic!("the store opened"),
        Err(locked) => refusal(locked.error()).clone(),
    }
}

/// An identity that counts how often it is asked, as a hardware key would
/// ask for a touch.
struct Counting {
    inner: age::pq::Identity,
    asked: Rc<Cell<usize>>,
}

impl age::Identity for Counting {
    fn unwrap_stanza(&self, stanza: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        self.inner.unwrap_stanza(stanza)
    }

    fn unwrap_stanzas(&self, stanzas: &[Stanza]) -> Option<Result<FileKey, age::DecryptError>> {
        self.asked.set(self.asked.get() + 1);
        self.inner.unwrap_stanzas(stanzas)
    }
}

/// An identity whose plugin fails.
struct Failing;

impl age::Identity for Failing {
    fn unwrap_stanza(&self, _: &Stanza) -> Option<Result<FileKey, age::DecryptError>> {
        Some(Err(age::DecryptError::KeyDecryptionFailed))
    }
}

/// The log and the keys of a store, to sign entries by hand.
#[derive(Clone)]
struct Hand {
    files: PackFiles,
    ids: StoreIds,
    log: OrgLog,
    keys: Vec<EpochKeys>,
}

impl Hand {
    fn of(store: &FileStore<PackFiles>) -> Self {
        Self {
            files: store.files().clone(),
            ids: store.ids(),
            log: store.log().clone(),
            keys: store.judged.log.keys.clone(),
        }
    }

    fn put(&mut self, path: FilePath, bytes: &[u8]) -> FilePath {
        self.files.create(&path, bytes).unwrap();
        path
    }

    fn append(&mut self, author: &Member, body: Body) -> FilePath {
        let time = self.log.state().last_time + 10;
        let entry = next_entry(&self.log, author.device.id, time, body);
        let envelope = seal_entry(&entry, &*author.device.signer).unwrap();
        self.log.append(envelope.clone()).unwrap();
        let epoch = sealing_epoch(self.log.state(), self.ids.store);
        let keys = &self.keys[usize::try_from(epoch).unwrap()];
        let bytes = sealed::seal(self.ids, epoch, keys, &envelope).unwrap();
        let file = Hash::of(&bytes);
        self.put(
            FilePath::Log {
                seq: entry.seq,
                file,
            },
            &bytes,
        )
    }

    /// Wraps `keys` as those of `epoch`, for the recipient `to` in a file
    /// named for `reader`.
    fn wrap(&mut self, epoch: u64, keys: &EpochKeys, reader: Id, to: &str) -> FilePath {
        let recipient = crate::recipient::parse(to).unwrap();
        let bytes = wrap_age(self.ids.store, epoch, keys, recipient.as_ref()).unwrap();
        let path = FilePath::Keys {
            epoch,
            device: reader,
            file: Hash::of(&bytes),
        };
        self.put(path, &bytes)
    }

    fn wrap_current(&mut self, member: &Member) -> FilePath {
        let keys = self.keys.last().unwrap().clone();
        let epoch = self.keys.len() as u64 - 1;
        self.wrap(epoch, &keys, member.device.id, &member.device.recipient)
    }

    /// Adds a person with a device, a grant and the current keys.
    fn add(&mut self, admin: &Member, role: StoreRoleChange) -> Member {
        let member = Member::new("Phone");
        self.append(
            admin,
            Body::MemberRole {
                user: member.user,
                role: RoleChange::Member,
            },
        );
        self.append(
            admin,
            Body::DeviceAdd {
                device: member.device.record(member.user),
            },
        );
        self.append(
            admin,
            Body::StoreGrant {
                store: self.ids.store,
                principal: Principal::User(member.user),
                role,
                expires: None,
            },
        );
        self.wrap_current(&member);
        member
    }

    fn expel(&mut self, admin: &Member, member: &Member) -> FilePath {
        self.append(
            admin,
            Body::MemberRole {
                user: member.user,
                role: RoleChange::None,
            },
        )
    }

    /// The chain link and the wrappings of the next epoch, without its
    /// entry.
    fn prepare_rotation(&mut self, to: &[&Member]) -> EpochKeys {
        let keys = EpochKeys::generate();
        let epoch = self.keys.len() as u64;
        let link = seal_chain(self.ids.store, epoch, &keys, self.keys.last().unwrap()).unwrap();
        let bytes = serde_json::to_vec(&ChainLink {
            epoch,
            prev_names: Bytes(link.prev_names),
            prev_data: Bytes(link.prev_data),
        })
        .unwrap();
        let file = Hash::of(&bytes);
        self.put(FilePath::Chain { epoch, file }, &bytes);
        for member in to {
            self.wrap(epoch, &keys, member.device.id, &member.device.recipient);
        }
        keys
    }

    /// Rotates and answers the file of the entry.
    fn rotate(&mut self, admin: &Member, to: &[&Member]) -> FilePath {
        let keys = self.prepare_rotation(to);
        let epoch = self.keys.len() as u64;
        let store = self.ids.store;
        let entitled = self
            .log
            .state()
            .entitled(store, self.log.state().last_time + 10);
        let body = Body::StoreEpoch {
            store,
            epoch,
            names_commit: names_commitment(store, epoch, &keys.names),
            data_commit: data_commitment(store, epoch, keys.data().unwrap()),
            full: entitled.full.into_iter().collect(),
            names_only: entitled.names_only.into_iter().collect(),
        };
        self.keys.push(keys);
        self.append(admin, body)
    }
}

fn secret(name: &str, value: &str) -> Changes {
    Changes {
        secrets: [(name.into(), Some(value.into()))].into(),
        ..Changes::default()
    }
}

fn hotp(name: &str, counter: u64) -> Changes {
    let otp = OtpParams {
        secret: "JBSWY3DPEHPK3PXP".into(),
        otp_type: "hotp".into(),
        algorithm: "sha1".into(),
        digits: 6,
        period: 30,
        counter,
        skew: 0,
    };
    Changes {
        otp: [(name.into(), Some(otp))].into(),
        ..Changes::default()
    }
}

fn write<F: StoreFiles>(store: &mut FileStore<F>, changes: &Changes) -> Committed {
    store.commit(changes, &[]).unwrap()
}

fn value<F: StoreFiles>(store: &FileStore<F>, name: &str) -> String {
    match store
        .objects(&[(Kind::Secret, name.into())])
        .unwrap()
        .into_values()
        .next()
    {
        Some(pasejo_protocol::store::ObjectPlain::Secret { ref secret }) => secret.clone(),
        other => panic!("{other:?}"),
    }
}

fn counter<F: StoreFiles>(store: &FileStore<F>, name: &str) -> u64 {
    match store
        .objects(&[(Kind::Otp, name.into())])
        .unwrap()
        .into_values()
        .next()
    {
        Some(pasejo_protocol::store::ObjectPlain::Otp { ref otp }) => otp.counter,
        other => panic!("{other:?}"),
    }
}

fn blocks<F: StoreFiles>(store: &FileStore<F>) -> Vec<Block> {
    match &store.view().access {
        Access::Blocked(blocks) => blocks.clone(),
        other => panic!("{other:?}"),
    }
}

/// Copies `files` into a store directory at `root`.
fn lay_out(files: &PackFiles, root: &std::path::Path) -> Directory {
    std::fs::create_dir_all(root).unwrap();
    let mut directory = Directory::open(root).unwrap();
    for (path, bytes) in files.files() {
        directory.create(&path, &bytes).unwrap();
    }
    directory
}

/// A founded store with one secret and a second person in it.
fn shared() -> (Member, Member, Hand, Memory) {
    let anna = Member::new("Laptop");
    let mut store = anna.found();
    write(&mut store, &secret("a", "1"));
    let mut hand = Hand::of(&store);
    let bert = hand.add(&anna, StoreRoleChange::Writer);
    let memory = anna.open_new(hand.files.clone()).unwrap().memory();
    (anna, bert, hand, memory)
}

/// Opens `files` with an identity that counts its unwraps.
fn counted(
    member: &Member,
    files: &PackFiles,
    opening: Opening,
) -> (usize, Result<FileStore<PackFiles>, Box<Locked<PackFiles>>>) {
    let asked = Rc::new(Cell::new(0));
    let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(Counting {
        inner: member.identity.clone(),
        asked: Rc::clone(&asked),
    })];
    let opened = Found::new(files.clone(), opening)
        .unwrap()
        .read(member.seat())
        .unwrap()
        .unlock(&Identities {
            list: &identities,
            complete: true,
        });
    (asked.get(), opened)
}

/// A wrapping for nobody in particular in a file named for `member`.
fn junk_wrapping(hand: &mut Hand, epoch: u64, member: &Member) -> FilePath {
    let stranger = Member::new("Stranger").device.recipient;
    hand.wrap(epoch, &EpochKeys::generate(), member.device.id, &stranger)
}

/// A log file named for `position` that says it is sealed under `epoch`
/// and that nobody's keys open.
fn junk_entry(hand: &mut Hand, position: u64, epoch: u64) -> FilePath {
    let envelope = hand.log.entries()[0].clone();
    let bytes = sealed::seal(hand.ids, epoch, &EpochKeys::generate(), &envelope).unwrap();
    let file = Hash::of(&bytes);
    hand.put(
        FilePath::Log {
            seq: position,
            file,
        },
        &bytes,
    )
}
