// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Founding a file store.
//!
//! The store is built and opened in memory first. Its directory appears
//! under its name only once it is whole: the files go to a staging
//! directory beside it, which no reader takes for a store, and that is
//! renamed.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use pasejo_protocol::encoding::Hash;
use pasejo_protocol::filestore::names::FilePath;
use pasejo_protocol::filestore::{self, StoreIds, sealed};
use pasejo_protocol::wrapping::{post_quantum, wrap_age};
use pasejo_protocol::{Id, Millis};

use super::access::StoreFiles;
use super::commit::{Write, carry_out};
use super::directory::Directory;
use super::open::{Found, Identities, Opening, Seat};
use super::pack::PackFiles;
use super::refusal::Refusal;
use super::store::FileStore;
use crate::error::{Result, Unavailable};
use crate::opened::OpenedStore as _;
use crate::store::Changes;
use crate::transport::DeviceIdentity;

/// Who founds a store.
pub struct Founder<'a> {
    /// The person, under an identifier of this store's log.
    pub user: Id,
    /// The person's first device, which has to hold a post-quantum
    /// recipient.
    pub device: &'a DeviceIdentity,
    /// The identities that open what is encrypted to the device.
    pub identities: &'a [Box<dyn age::Identity>],
}

/// Founds a store named `label` and answers it as a pack, open. Nothing is
/// written anywhere.
///
/// # Errors
///
/// Fails when the device cannot sign or its identities do not open what it
/// founded.
pub fn found_pack(
    label: &str,
    founder: &Founder<'_>,
    time: Millis,
) -> Result<FileStore<PackFiles>> {
    let device = founder.device;
    let ids = StoreIds {
        org: Id::random(),
        store: Id::random(),
    };
    let record = device.record(founder.user);
    let founding = filestore::found(ids, label, record, time, &*device.signer)?;
    let recipient = crate::recipient::parse(&device.recipient)?;
    let wrapping = wrap_age(ids.store, 0, &founding.keys, recipient.as_ref())?;
    if !post_quantum(&wrapping) {
        return Err(Unavailable::ClassicWrapping.into());
    }
    let mut writes: Vec<Write> = vec![(
        FilePath::Keys {
            epoch: 0,
            device: device.id,
            file: Hash::of(&wrapping),
        },
        wrapping,
    )];
    for (seq, envelope) in (0..).zip(&founding.entries) {
        let bytes = sealed::seal(ids, 0, &founding.keys, envelope)?;
        let file = Hash::of(&bytes);
        writes.push((FilePath::Log { seq, file }, bytes));
    }
    writes.push((FilePath::Format, ids.format_file()));
    let mut pack = PackFiles::new(ids);
    carry_out(&mut pack, &writes)?;
    let genesis = founding
        .entries
        .first()
        .map(pasejo_protocol::envelope::Envelope::hash);
    let opening = Opening::FirstUse {
        genesis,
        head: None,
    };
    let identities = Identities {
        list: founder.identities,
        complete: false,
    };
    let mut store = Found::new(pack, opening)?
        .read(Seat::Device(device.clone()))?
        .unlock(&identities)
        .map_err(|locked| locked.into_error())?;
    let first = Changes {
        label: Some(label.to_owned()),
        ..Changes::default()
    };
    store.commit(&first, &[])?;
    Ok(store)
}

/// Founds a store named `label` in the directory `target`, which must not
/// exist or be empty. The caller holds the lock for `target`.
///
/// # Errors
///
/// Fails when something stands at `target` or the files cannot be written.
/// `target` is as it was then.
pub fn found(
    target: &Path,
    label: &str,
    founder: &Founder<'_>,
    time: Millis,
) -> Result<FileStore<Directory>> {
    found_through(target, label, founder, time, |files| files)
}

/// [`found`] with every write going through what `through` makes of the
/// staging directory.
pub(super) fn found_through<F: StoreFiles>(
    target: &Path,
    label: &str,
    founder: &Founder<'_>,
    time: Millis,
    through: impl FnOnce(Directory) -> F,
) -> Result<FileStore<Directory>> {
    let (parent, name) = place(target)?;
    check_free(target)?;
    let store = found_pack(label, founder, time)?;
    fs::create_dir_all(&parent).map_err(|error| Refusal::io(parent.display(), &error))?;
    sweep(&parent, &name);
    let staging = parent.join(format!("{}{}", staging_prefix(&name), Id::random()));
    let staged = stage(&staging, &store, through)
        .and_then(|()| take_place(&staging, target, &parent))
        .and_then(|()| Directory::open(target));
    match staged {
        Ok(files) => Ok(store.moved_to(files)),
        Err(error) => {
            // The next founding removes what stays.
            let _ = fs::remove_dir_all(&staging);
            Err(error)
        }
    }
}

/// The directory `target` lies in, and its name.
fn place(target: &Path) -> Result<(PathBuf, String)> {
    let occupied = || Refusal::Occupied(target.display().to_string());
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(occupied)?;
    let parent = match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        _ => PathBuf::from("."),
    };
    Ok((parent, name.to_owned()))
}

/// Refuses a target that is anything but absent or an empty directory.
fn check_free(target: &Path) -> Result<()> {
    let free = match fs::symlink_metadata(target) {
        Ok(metadata) if metadata.is_dir() => fs::read_dir(target)
            .map_err(|error| Refusal::io(target.display(), &error))?
            .next()
            .is_none(),
        Ok(_) => false,
        Err(error) if error.kind() == ErrorKind::NotFound => true,
        Err(error) => return Err(Refusal::io(target.display(), &error)),
    };
    if free {
        Ok(())
    } else {
        Err(Refusal::Occupied(target.display().to_string()).into())
    }
}

fn staging_prefix(name: &str) -> String {
    format!(".{name}.founding-")
}

/// Removes the staging directories of earlier foundings of `name`. The
/// caller's lock rules out one that is still at work.
fn sweep(parent: &Path, name: &str) {
    let prefix = staging_prefix(name);
    let Ok(listed) = fs::read_dir(parent) else {
        return;
    };
    for entry in listed.flatten() {
        let is_staging = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .is_some_and(|id| id.parse::<Id>().is_ok())
            && entry.file_type().is_ok_and(|kind| kind.is_dir());
        if is_staging {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

fn stage<F: StoreFiles>(
    staging: &Path,
    store: &FileStore<PackFiles>,
    through: impl FnOnce(Directory) -> F,
) -> Result<()> {
    create_private(staging).map_err(|error| Refusal::io(staging.display(), &error))?;
    let mut files = through(Directory::open(staging)?);
    let (format, others): (Vec<Write>, Vec<Write>) = store
        .files()
        .files()
        .partition(|(path, _)| *path == FilePath::Format);
    carry_out(&mut files, &others)?;
    carry_out(&mut files, &format)
}

#[cfg(unix)]
fn create_private(directory: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    fs::DirBuilder::new().mode(0o700).create(directory)
}

#[cfg(not(unix))]
fn create_private(directory: &Path) -> std::io::Result<()> {
    fs::create_dir(directory)
}

/// Renames the staging directory to its target.
fn take_place(staging: &Path, target: &Path, parent: &Path) -> Result<()> {
    let refuse = |error: &std::io::Error| Refusal::io(target.display(), error);
    // Windows renames no directory over another, not even an empty one.
    if cfg!(windows) && target.exists() {
        fs::remove_dir(target).map_err(|error| refuse(&error))?;
    }
    fs::rename(staging, target).map_err(|error| match error.kind() {
        ErrorKind::DirectoryNotEmpty | ErrorKind::AlreadyExists | ErrorKind::NotADirectory => {
            Refusal::Occupied(target.display().to_string()).into()
        }
        _ => refuse(&error),
    })?;
    if cfg!(unix) {
        // The store is whole either way; only its name could still be lost
        // to a power failure.
        let _ = fs::File::open(parent).and_then(|parent| parent.sync_all());
    }
    Ok(())
}
