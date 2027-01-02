// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Copying and moving one entry between any two open stores: store file
//! to store file, store file to server store and back, server store to
//! server store.
//!
//! The target is written first. A server store takes the write when the
//! server commits it; a store file takes it only when the app has written
//! a save holding it and reported that with [`FileStores::committed`]. A
//! move removes the entry from the source only after that, so a move into
//! a store file ends in two calls: [`Device::transfer`] (or
//! [`FileStores::transfer`]) puts the entry into the target's edits, and
//! `finish_move` removes it from the source once the target's written file
//! holds it. A failure at any point leaves the entry in one store or in
//! both, never in neither.
//!
//! Copying out of a server store into a store file is an export of the
//! organization's value and needs the policy's `export` permission;
//! copying between two server stores of the organization is a read.
//!
//! The hosted service's account passkey is kept in a local store file
//! named `passkeys` and must never be copied into a server store, since
//! reading a server store needs the signed-in session that passkey
//! provides. Passkeys are not yet an entry kind of a transfer; the kind
//! that adds them refuses that copy.

use std::collections::BTreeSet;
use std::sync::Arc;

use pasejo_client::store::Kind;
use pasejo_protocol::policy::Action;
use pasejo_protocol::store::ObjectPlain;

use crate::device::{Device, parse_id};
use crate::error::{MobileError, TransferRefusal};
use crate::files::FileStores;

/// One open store: a store file of [`FileStores`] or a server store of
/// [`Device`], by the id the app knows it under.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum StoreRef {
    File { id: String },
    Server { id: String },
}

/// The kinds of entries a transfer carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferEntry {
    Secret,
    OneTimePassword,
}

/// Whether the source keeps the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransferMode {
    Copy,
    Move,
}

/// Copy or move the entry `name` of `from` to `new_name` in `to`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TransferRequest {
    pub from: StoreRef,
    pub name: String,
    pub to: StoreRef,
    pub new_name: String,
    pub entry: TransferEntry,
    pub mode: TransferMode,
    /// Whether an entry of the same kind under `new_name` in `to` is
    /// replaced; otherwise the transfer is refused with `TargetTaken`.
    pub overwrite: bool,
}

/// A move whose target is a store file: the entry is in the target's
/// edits, and leaves the source with `finish_move` once the target's save
/// is written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PendingMove {
    pub from: StoreRef,
    pub name: String,
    /// The target store file.
    pub to: String,
    pub new_name: String,
    pub entry: TransferEntry,
}

/// What a transfer asks the app to do.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum TransferOutcome {
    /// The transfer is done once the app saves these store files, as it
    /// saves every other edit; empty when only server stores took part.
    Done { save: Vec<String> },
    /// Save the store file `target`, write the bytes, report them with
    /// `FileStores::committed`, then call `finish_move` with `pending`.
    /// Until then the source keeps the entry.
    SaveTarget {
        target: String,
        pending: PendingMove,
    },
}

/// Who can read a store's values.
///
/// For a store file it is a recipient: `key` is its public key, `name` the
/// name the store gives it. For a server store it is a person with a grant:
/// `key` is the user id, `name` the email address or `machine:NAME`.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct StoreReader {
    pub key: String,
    pub name: String,
}

/// The target's readers for the confirmation screen, and whether they are
/// not the source's: different recipients, different people, or a store
/// file against a server store.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct TransferReaders {
    pub target: Vec<StoreReader>,
    pub differ: bool,
}

/// A store a transfer reads or writes.
enum End<'a> {
    File(&'a FileStores, String),
    Server(&'a Device, pasejo_protocol::Id),
}

impl<'a> End<'a> {
    fn of(
        store: &StoreRef,
        files: &'a FileStores,
        device: Option<&'a Device>,
    ) -> Result<Self, MobileError> {
        match store {
            StoreRef::File { id } => Ok(Self::File(files, id.clone())),
            StoreRef::Server { id } => {
                let device = device.ok_or(TransferRefusal::NeedsDevice)?;
                Ok(Self::Server(device, parse_id(id)?))
            }
        }
    }

    const fn is_file(&self) -> bool {
        matches!(self, Self::File(..))
    }

    fn file_id(&self) -> Option<String> {
        match self {
            Self::File(_, id) => Some(id.clone()),
            Self::Server(..) => None,
        }
    }

    fn read(&self, kind: Kind, name: &str, action: Action) -> Result<ObjectPlain, MobileError> {
        let object = match self {
            Self::File(files, id) => files.entry_value(id, kind, name)?,
            Self::Server(device, id) => device.entry_value(*id, kind, name, action)?,
        };
        let matches = matches!(
            (&object, kind),
            (ObjectPlain::Secret { .. }, Kind::Secret) | (ObjectPlain::Otp { .. }, Kind::Otp)
        );
        if matches {
            Ok(object)
        } else {
            Err(MobileError::verification(
                "the object is not of the asked kind",
            ))
        }
    }

    fn contains(&self, kind: Kind, name: &str) -> Result<bool, MobileError> {
        match self {
            Self::File(files, id) => files.entry_exists(id, kind, name),
            Self::Server(device, id) => device.entry_exists(*id, kind, name),
        }
    }

    fn writable(&self) -> Result<(), MobileError> {
        match self {
            Self::File(files, id) => files.entries_writable(id),
            Self::Server(device, id) => device.entries_writable(*id),
        }
    }

    fn write(&self, name: &str, object: &ObjectPlain) -> Result<(), MobileError> {
        match self {
            Self::File(files, id) => files.entry_write(id, name, object),
            Self::Server(device, id) => device.entry_write(*id, name, object),
        }
    }

    fn remove(&self, kind: Kind, name: &str) -> Result<(), MobileError> {
        match self {
            Self::File(files, id) => files.entry_remove(id, kind, name),
            Self::Server(device, id) => device.entry_remove(*id, kind, name),
        }
    }

    fn readers(&self) -> Result<Vec<StoreReader>, MobileError> {
        let pairs = match self {
            Self::File(files, id) => files.store_readers(id)?,
            Self::Server(device, id) => device.store_readers(*id)?,
        };
        Ok(pairs
            .into_iter()
            .map(|(key, name)| StoreReader { key, name })
            .collect())
    }
}

const fn kind(entry: TransferEntry) -> Kind {
    match entry {
        TransferEntry::Secret => Kind::Secret,
        TransferEntry::OneTimePassword => Kind::Otp,
    }
}

/// What reading the source releases: an export when the value leaves the
/// organization's server stores for a store file.
const fn action(from: &End<'_>, to: &End<'_>) -> Action {
    match (from, to) {
        (End::Server(..), End::File(..)) => Action::Export,
        _ => Action::Reveal,
    }
}

pub fn transfer(
    files: &FileStores,
    device: Option<&Device>,
    request: &TransferRequest,
) -> Result<TransferOutcome, MobileError> {
    if request.from == request.to {
        return Err(TransferRefusal::SameStore.into());
    }
    if request.new_name.trim().is_empty() {
        return Err(TransferRefusal::NameMissing.into());
    }
    let from = End::of(&request.from, files, device)?;
    let to = End::of(&request.to, files, device)?;
    let kind = kind(request.entry);
    let object = from.read(kind, &request.name, action(&from, &to))?;
    if request.mode == TransferMode::Move {
        from.writable()?;
    }
    to.writable()?;
    if !request.overwrite && to.contains(kind, &request.new_name)? {
        return Err(TransferRefusal::TargetTaken.into());
    }
    to.write(&request.new_name, &object)?;
    let target_file = to.file_id();
    match (request.mode, target_file) {
        (TransferMode::Copy, target) => Ok(TransferOutcome::Done {
            save: target.into_iter().collect(),
        }),
        (TransferMode::Move, Some(target)) => Ok(TransferOutcome::SaveTarget {
            target: target.clone(),
            pending: PendingMove {
                from: request.from.clone(),
                name: request.name.clone(),
                to: target,
                new_name: request.new_name.clone(),
                entry: request.entry,
            },
        }),
        (TransferMode::Move, None) => remove_source(&from, kind, &request.name),
    }
}

pub fn finish_move(
    files: &FileStores,
    device: Option<&Device>,
    pending: &PendingMove,
) -> Result<TransferOutcome, MobileError> {
    let from = End::of(&pending.from, files, device)?;
    let to = End::File(files, pending.to.clone());
    let kind = kind(pending.entry);
    let object = from.read(kind, &pending.name, action(&from, &to))?;
    if !files.entry_written(&pending.to, &pending.new_name, &object)? {
        return Err(TransferRefusal::TargetNotSaved.into());
    }
    remove_source(&from, kind, &pending.name)
}

fn remove_source(from: &End<'_>, kind: Kind, name: &str) -> Result<TransferOutcome, MobileError> {
    from.remove(kind, name)
        .map_err(|error| TransferRefusal::SourceKept {
            reason: error.to_string(),
        })?;
    Ok(TransferOutcome::Done {
        save: from.file_id().into_iter().collect(),
    })
}

pub fn readers(
    files: &FileStores,
    device: Option<&Device>,
    from: &StoreRef,
    to: &StoreRef,
) -> Result<TransferReaders, MobileError> {
    let source = End::of(from, files, device)?;
    let target = End::of(to, files, device)?;
    let target_readers = target.readers()?;
    let keys = |readers: &[StoreReader]| -> BTreeSet<String> {
        readers.iter().map(|reader| reader.key.clone()).collect()
    };
    let differ =
        source.is_file() != target.is_file() || keys(&source.readers()?) != keys(&target_readers);
    Ok(TransferReaders {
        target: target_readers,
        differ,
    })
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl Device {
    /// Copies or moves one entry between two open stores, server stores of
    /// this device or store files of `files`. See [`TransferOutcome`] for
    /// what the app does next.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store or entry, when either
    /// store refuses the write before anything is written, with
    /// `TargetTaken` when the target holds the name and `overwrite` is
    /// off, when the policy refuses the read, and with `SourceKept` when
    /// the target took the entry but the source did not let it go.
    pub fn transfer(
        &self,
        files: Arc<FileStores>,
        request: TransferRequest,
    ) -> Result<TransferOutcome, MobileError> {
        transfer(&files, Some(self), &request)
    }

    /// Removes the entry of a [`TransferOutcome::SaveTarget`] move from its
    /// source, once the target's written file holds it.
    ///
    /// # Errors
    ///
    /// `TargetNotSaved` while the target's written file does not hold the
    /// source's value under the new name, and `SourceKept` when removing
    /// it from the source fails.
    pub fn finish_move(
        &self,
        files: Arc<FileStores>,
        pending: PendingMove,
    ) -> Result<TransferOutcome, MobileError> {
        finish_move(&files, Some(self), &pending)
    }

    /// The target's readers, for the screen that confirms a transfer.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and when the server does
    /// not list the organization's members.
    pub fn transfer_readers(
        &self,
        files: Arc<FileStores>,
        from: StoreRef,
        to: StoreRef,
    ) -> Result<TransferReaders, MobileError> {
        readers(&files, Some(self), &from, &to)
    }
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)]
impl FileStores {
    /// [`Device::transfer`] between two store files, for an app that is
    /// signed in to no server.
    ///
    /// # Errors
    ///
    /// As [`Device::transfer`], and `NeedsDevice` for a server store.
    pub fn transfer(&self, request: TransferRequest) -> Result<TransferOutcome, MobileError> {
        transfer(self, None, &request)
    }

    /// [`Device::finish_move`] between two store files.
    ///
    /// # Errors
    ///
    /// As [`Device::finish_move`], and `NeedsDevice` for a server store.
    pub fn finish_move(&self, pending: PendingMove) -> Result<TransferOutcome, MobileError> {
        finish_move(self, None, &pending)
    }

    /// [`Device::transfer_readers`] between two store files.
    ///
    /// # Errors
    ///
    /// Fails while locked, for an unknown store, and `NeedsDevice` for a
    /// server store.
    pub fn transfer_readers(
        &self,
        from: StoreRef,
        to: StoreRef,
    ) -> Result<TransferReaders, MobileError> {
        readers(self, None, &from, &to)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use pasejo_store::{OneTimePassword, OneTimePasswordType, PasswordStore, Recipient};

    use super::*;
    use crate::files::SaveOutcome;
    use crate::keys::{DecryptionIdentity, generate_secret, software_agreement};

    struct Phone {
        key: Arc<DecryptionIdentity>,
        recipient: String,
    }

    /// A phone enrolled before post-quantum keys, with a classic X25519
    /// identity.
    fn phone() -> Phone {
        let key =
            DecryptionIdentity::classic(software_agreement(generate_secret()).unwrap()).unwrap();
        let recipient = key.recipient();
        Phone { key, recipient }
    }

    fn file(id: &str) -> StoreRef {
        StoreRef::File { id: id.into() }
    }

    /// Opens two store files, `a` holding the secret `mail` and the TOTP
    /// entry `mail`, and `b`, empty, readable by `b_readers` beside the
    /// phone. Returns the bytes of `b`'s file.
    fn two_files(phone: &Phone, b_readers: &[&str]) -> (Arc<FileStores>, Vec<u8>) {
        let files = FileStores::new();
        let mut b_bytes = Vec::new();
        let mut a = PasswordStore::default();
        a.recipients.push(Recipient {
            name: "phone".into(),
            public_key: phone.recipient.clone(),
        });
        let mut b = a.clone();
        for key in b_readers {
            b.recipients.push(Recipient {
                name: "colleague".into(),
                public_key: (*key).to_owned(),
            });
        }
        a.secrets.insert("mail".into(), "hunter2".into());
        let mut otp = OneTimePassword::default();
        otp.secret = "JEQDYMZAN5YGK3RAONXXK4TDMU".into();
        otp.otp_type = OneTimePasswordType::Totp;
        otp.digits = 6;
        otp.period = 30;
        a.otp.insert("mail".into(), otp);
        for (id, store) in [("a", a), ("b", b)] {
            let recipients =
                pasejo_store::recipient::encryption_recipients(&store.recipients).unwrap();
            let bytes = pasejo_store::encrypt_store(&store, &recipients).unwrap();
            files
                .open(id.into(), id.into(), bytes.clone(), Arc::clone(&phone.key))
                .unwrap();
            b_bytes = bytes;
        }
        (files, b_bytes)
    }

    fn request(entry: TransferEntry, mode: TransferMode) -> TransferRequest {
        TransferRequest {
            from: file("a"),
            name: "mail".into(),
            to: file("b"),
            new_name: "shared/mail".into(),
            entry,
            mode,
            overwrite: false,
        }
    }

    /// Saves store file `id` against the bytes it last read and reports
    /// the write, as the app does.
    fn save(files: &FileStores, id: &str, current: Vec<u8>) -> Vec<u8> {
        let SaveOutcome::Write { bytes } = files.save(id.into(), current, None).unwrap() else {
            panic!("expected bytes to write");
        };
        files.committed(id.into(), bytes.clone()).unwrap();
        bytes
    }

    #[test]
    fn a_copy_between_store_files_edits_only_the_target() {
        let phone = phone();
        let (files, _) = two_files(&phone, &[]);
        let outcome = files
            .transfer(request(TransferEntry::Secret, TransferMode::Copy))
            .unwrap();
        assert_eq!(
            outcome,
            TransferOutcome::Done {
                save: vec!["b".into()]
            }
        );
        assert_eq!(files.reveal("a".into(), "mail".into()).unwrap(), b"hunter2");
        assert_eq!(
            files.reveal("b".into(), "shared/mail".into()).unwrap(),
            b"hunter2"
        );
        assert!(!files.edited("a".into()).unwrap());
        assert!(files.edited("b".into()).unwrap());
    }

    #[test]
    fn a_one_time_password_copies_with_its_parameters() {
        let phone = phone();
        let (files, _) = two_files(&phone, &[]);
        files
            .transfer(request(TransferEntry::OneTimePassword, TransferMode::Copy))
            .unwrap();
        // Each code has its own reading of the clock. The copy's is taken
        // between the original's two, so it belongs to the step of one of
        // them even when a step ends meanwhile.
        let original_code = || files.totp("a".into(), "mail".into()).unwrap().code;
        let before = original_code();
        let copied = files.totp("b".into(), "shared/mail".into()).unwrap().code;
        let after = original_code();
        assert!(
            copied == before || copied == after,
            "the copy's code {copied:?} is neither {before:?} nor {after:?}"
        );
        assert!(!files.is_hotp("b".into(), "shared/mail".into()).unwrap());
    }

    #[test]
    fn a_move_into_a_store_file_keeps_the_source_until_the_target_is_written() {
        let phone = phone();
        let (files, b) = two_files(&phone, &[]);
        let TransferOutcome::SaveTarget { target, pending } = files
            .transfer(request(TransferEntry::Secret, TransferMode::Move))
            .unwrap()
        else {
            panic!("a move into a store file waits for its save");
        };
        assert_eq!(target, "b");
        assert_eq!(files.reveal("a".into(), "mail".into()).unwrap(), b"hunter2");

        // Not saved yet, and saved but not reported as written.
        assert_eq!(
            files.finish_move(pending.clone()),
            Err(TransferRefusal::TargetNotSaved.into())
        );
        let SaveOutcome::Write { bytes } = files.save("b".into(), b, None).unwrap() else {
            panic!("expected bytes to write");
        };
        assert_eq!(
            files.finish_move(pending.clone()),
            Err(TransferRefusal::TargetNotSaved.into())
        );
        files.committed("b".into(), bytes).unwrap();

        assert_eq!(
            files.finish_move(pending).unwrap(),
            TransferOutcome::Done {
                save: vec!["a".into()]
            }
        );
        assert_eq!(
            files.reveal("a".into(), "mail".into()),
            Err(MobileError::NotFound)
        );
    }

    #[test]
    fn a_move_is_not_finished_when_the_written_target_holds_another_value() {
        let phone = phone();
        let (files, b) = two_files(&phone, &[]);
        let TransferOutcome::SaveTarget { pending, .. } = files
            .transfer(request(TransferEntry::Secret, TransferMode::Move))
            .unwrap()
        else {
            panic!("a move into a store file waits for its save");
        };
        save(&files, "b", b);
        files
            .set_secret("a".into(), "mail".into(), "changed".into())
            .unwrap();
        assert_eq!(
            files.finish_move(pending),
            Err(TransferRefusal::TargetNotSaved.into())
        );
        assert_eq!(files.reveal("a".into(), "mail".into()).unwrap(), b"changed");
    }

    #[test]
    fn a_taken_name_is_kept_unless_the_request_overwrites_it() {
        let phone = phone();
        let (files, _) = two_files(&phone, &[]);
        files
            .set_secret("b".into(), "shared/mail".into(), "theirs".into())
            .unwrap();
        assert_eq!(
            files.transfer(request(TransferEntry::Secret, TransferMode::Copy)),
            Err(TransferRefusal::TargetTaken.into())
        );
        assert_eq!(
            files.reveal("b".into(), "shared/mail".into()).unwrap(),
            b"theirs"
        );
        let mut overwrite = request(TransferEntry::Secret, TransferMode::Copy);
        overwrite.overwrite = true;
        files.transfer(overwrite).unwrap();
        assert_eq!(
            files.reveal("b".into(), "shared/mail".into()).unwrap(),
            b"hunter2"
        );
    }

    #[test]
    fn a_target_that_takes_no_edit_leaves_both_stores_untouched() {
        let phone = phone();
        let (files, b) = two_files(&phone, &[]);
        files
            .set_secret("b".into(), "other".into(), "x".into())
            .unwrap();
        // A save that is not reported as written blocks every edit.
        let _ = files.save("b".into(), b, None).unwrap();
        assert_eq!(
            files.transfer(request(TransferEntry::Secret, TransferMode::Move)),
            Err(crate::error::FileRefusal::SaveNotWritten.into())
        );
        assert_eq!(files.reveal("a".into(), "mail".into()).unwrap(), b"hunter2");
        assert!(!files.edited("a".into()).unwrap());
    }

    #[test]
    fn requests_the_core_cannot_run_are_refused() {
        let phone = phone();
        let (files, _) = two_files(&phone, &[]);
        let mut same = request(TransferEntry::Secret, TransferMode::Copy);
        same.to = file("a");
        assert_eq!(files.transfer(same), Err(TransferRefusal::SameStore.into()));
        let mut unnamed = request(TransferEntry::Secret, TransferMode::Copy);
        unnamed.new_name = " ".into();
        assert_eq!(
            files.transfer(unnamed),
            Err(TransferRefusal::NameMissing.into())
        );
        let mut server = request(TransferEntry::Secret, TransferMode::Copy);
        server.to = StoreRef::Server {
            id: pasejo_protocol::Id::random().to_string(),
        };
        assert_eq!(
            files.transfer(server),
            Err(TransferRefusal::NeedsDevice.into())
        );
        let mut missing = request(TransferEntry::Secret, TransferMode::Copy);
        missing.name = "bank".into();
        assert_eq!(files.transfer(missing), Err(MobileError::NotFound));
    }

    #[test]
    fn readers_differ_when_the_target_has_other_recipients() {
        let phone = phone();
        let colleague = age::x25519::Identity::generate().to_public().to_string();
        let (files, _) = two_files(&phone, &[&colleague]);
        let readers = files.transfer_readers(file("a"), file("b")).unwrap();
        assert!(readers.differ);
        assert_eq!(
            readers
                .target
                .iter()
                .map(|reader| reader.name.as_str())
                .collect::<Vec<_>>(),
            vec!["phone", "colleague"]
        );
        assert_eq!(readers.target[1].key, colleague);

        let (same, _) = two_files(&phone, &[]);
        assert!(!same.transfer_readers(file("a"), file("b")).unwrap().differ);
    }
}
