// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A store directory on Unix.
//!
//! Every component below the root is opened from the descriptor of the one
//! above it without following links, so nobody who can write the directory
//! makes this device read, replace or remove a file outside of it, not even
//! by swapping a directory for a link while a call runs.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use pasejo_protocol::filestore::names::FilePath;
use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::access::{Area, Created, StoreFiles};
use super::directory::{Held, is_epoch, is_leftover, judge, sound, split, temporary_name};
use super::limits::size_limit;
use super::refusal::Refusal;
use crate::error::Result;

/// A store kept as a directory.
#[derive(Debug)]
pub struct Directory {
    root: OwnedFd,
    path: PathBuf,
    /// The directories searched for leftovers since this one was opened.
    swept: BTreeSet<String>,
}

fn refuse(at: &str, errno: Errno) -> crate::Error {
    Refusal::io(at, &errno.into())
}

/// What opening a link or a special file without following it answers;
/// which one differs between the systems.
const fn is_unsafe(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::LOOP | Errno::NOTDIR | Errno::MLINK | Errno::NXIO | Errno::OPNOTSUPP
    )
}

fn open_directory(parent: BorrowedFd<'_>, name: &str, at: &str) -> Result<Option<OwnedFd>> {
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match rustix::fs::openat(parent, name, flags, Mode::empty()) {
        Ok(directory) => Ok(Some(directory)),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) if is_unsafe(errno) => Err(Refusal::Unsafe(at.to_owned()).into()),
        Err(errno) => Err(refuse(at, errno)),
    }
}

/// Makes the names in a directory durable. File systems that cannot say so.
fn sync(directory: BorrowedFd<'_>, at: &str) -> Result<()> {
    match rustix::fs::fsync(directory) {
        Ok(()) | Err(Errno::INVAL | Errno::NOTSUP) => Ok(()),
        Err(errno) => Err(refuse(at, errno)),
    }
}

/// The names in a directory.
fn names(directory: BorrowedFd<'_>, at: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(directory).map_err(|errno| refuse(at, errno))? {
        let entry = entry.map_err(|errno| refuse(at, errno))?;
        if let Ok(name) = entry.file_name().to_str()
            && name != "."
            && name != ".."
        {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

/// The size of the regular file `name`; `None` when it is gone.
fn size_of(directory: BorrowedFd<'_>, name: &str, at: &str) -> Result<Option<u64>> {
    match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) if FileType::from_raw_mode(stat.st_mode).is_file() => {
            Ok(Some(u64::try_from(stat.st_size).unwrap_or(u64::MAX)))
        }
        Ok(_) => Err(Refusal::Unsafe(at.to_owned()).into()),
        Err(Errno::NOENT) => Ok(None),
        Err(errno) => Err(refuse(at, errno)),
    }
}

fn hold(directory: BorrowedFd<'_>, name: &str, path: &FilePath) -> Result<Held> {
    let at = path.to_string();
    // A FIFO without a writer would block a plain open for ever.
    let flags =
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::NOCTTY | OFlags::CLOEXEC;
    let file = match rustix::fs::openat(directory, name, flags, Mode::empty()) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(Held::Absent),
        Err(errno) if is_unsafe(errno) => return Err(Refusal::Unsafe(at).into()),
        Err(errno) => return Err(refuse(&at, errno)),
    };
    let stat = rustix::fs::fstat(&file).map_err(|errno| refuse(&at, errno))?;
    if !FileType::from_raw_mode(stat.st_mode).is_file() {
        return Err(Refusal::Unsafe(at).into());
    }
    let limit = size_limit(path);
    if u64::try_from(stat.st_size).unwrap_or(u64::MAX) > limit {
        return Ok(Held::Damaged);
    }
    let mut bytes = Vec::new();
    File::from(file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Refusal::io(&at, &error))?;
    if bytes.len() as u64 > limit || !sound(path, &bytes) {
        return Ok(Held::Damaged);
    }
    Ok(Held::Whole(bytes))
}

impl Directory {
    /// The store directory at `root`, which may be reached through links.
    ///
    /// # Errors
    ///
    /// Fails when there is no directory or it cannot be opened.
    pub fn open(root: &Path) -> Result<Self> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let opened = rustix::fs::open(root, flags, Mode::empty()).map_err(|errno| match errno {
            Errno::NOENT | Errno::NOTDIR => Refusal::NotAStore.into(),
            errno => Refusal::io(root.display(), &errno.into()),
        })?;
        Ok(Self {
            root: opened,
            path: root.to_owned(),
            swept: BTreeSet::new(),
        })
    }

    /// Where the directory is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens the directory `segments` lead to, and makes those that are
    /// missing when `make` says so.
    fn descend(&self, segments: &[String], make: bool) -> Result<Option<OwnedFd>> {
        let mut directory = self
            .root
            .try_clone()
            .map_err(|error| Refusal::io(self.path.display(), &error))?;
        for (depth, segment) in segments.iter().enumerate() {
            let at = segments[..=depth].join("/");
            let mut next = open_directory(directory.as_fd(), segment, &at)?;
            if next.is_none() && make {
                match rustix::fs::mkdirat(&directory, segment.as_str(), Mode::RWXU) {
                    Ok(()) => sync(directory.as_fd(), &at)?,
                    Err(Errno::EXIST) => {}
                    Err(errno) => return Err(refuse(&at, errno)),
                }
                next = open_directory(directory.as_fd(), segment, &at)?;
            }
            match next {
                Some(next) => directory = next,
                None => return Ok(None),
            }
        }
        Ok(Some(directory))
    }

    /// Lists the files of one directory of the store.
    fn list_in(&self, segments: &[String], each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
        let prefix = segments.join("/");
        let Some(directory) = self.descend(segments, false)? else {
            return Ok(());
        };
        for name in names(directory.as_fd(), &prefix)? {
            let at = format!("{prefix}/{name}");
            if let Some(path) = FilePath::parse(&at)
                && let Some(size) = size_of(directory.as_fd(), &name, &at)?
            {
                each(path, size);
            }
        }
        Ok(())
    }

    /// Removes what earlier writes left in the directory.
    fn sweep(&mut self, directory: BorrowedFd<'_>, at: &str) -> Result<()> {
        if !self.swept.insert(at.to_owned()) {
            return Ok(());
        }
        let now = SystemTime::now();
        for name in names(directory, at)? {
            let Ok(stat) = rustix::fs::statat(directory, name.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            else {
                continue;
            };
            let modified = u64::try_from(stat.st_mtime).map_or(now, |seconds| {
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
            });
            if FileType::from_raw_mode(stat.st_mode).is_file() && is_leftover(&name, modified, now)
            {
                // The next write finds it again.
                let _ = rustix::fs::unlinkat(directory, name.as_str(), AtFlags::empty());
            }
        }
        Ok(())
    }
}

/// Writes `bytes` to a temporary file beside `name` and renames it there.
fn replace(directory: BorrowedFd<'_>, name: &str, bytes: &[u8], at: &str) -> Result<()> {
    let temporary = temporary_name();
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = rustix::fs::openat(
        directory,
        temporary.as_str(),
        flags,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|errno| refuse(at, errno))?;
    let mut file = File::from(file);
    let written = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| Refusal::io(at, &error))
        .and_then(|()| {
            rustix::fs::renameat(directory, temporary.as_str(), directory, name)
                .map_err(|errno| refuse(at, errno))
        });
    if written.is_err() {
        let _ = rustix::fs::unlinkat(directory, temporary.as_str(), AtFlags::empty());
        return written;
    }
    // A file whose name may not last counts as not written.
    sync(directory, at).inspect_err(|_| {
        let _ = rustix::fs::unlinkat(directory, name, AtFlags::empty());
    })
}

impl StoreFiles for Directory {
    fn list(&self, area: Area, each: &mut dyn FnMut(FilePath, u64)) -> Result<()> {
        let top = area.directory().to_owned();
        if area != Area::Keys {
            return self.list_in(&[top], each);
        }
        let Some(directory) = self.descend(std::slice::from_ref(&top), false)? else {
            return Ok(());
        };
        for epoch in names(directory.as_fd(), &top)? {
            if is_epoch(&epoch) {
                self.list_in(&[top.clone(), epoch], each)?;
            }
        }
        Ok(())
    }

    fn read(&self, path: &FilePath) -> Result<Option<Vec<u8>>> {
        let (segments, name) = split(path);
        let Some(directory) = self.descend(&segments, false)? else {
            return Ok(None);
        };
        Ok(match hold(directory.as_fd(), &name, path)? {
            Held::Whole(bytes) => Some(bytes),
            Held::Absent | Held::Damaged => None,
        })
    }

    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
        judge(path, bytes, &Held::Absent)?;
        let (segments, name) = split(path);
        let at = path.to_string();
        let Some(directory) = self.descend(&segments, true)? else {
            return Err(refuse(&at, Errno::NOENT));
        };
        let held = hold(directory.as_fd(), &name, path)?;
        let created = judge(path, bytes, &held)?;
        if created != Created::Held {
            self.sweep(directory.as_fd(), &segments.join("/"))?;
            replace(directory.as_fd(), &name, bytes, &at)?;
        }
        Ok(created)
    }

    fn remove(&mut self, path: &FilePath) -> Result<()> {
        let (segments, name) = split(path);
        let at = path.to_string();
        let Some(directory) = self.descend(&segments, false)? else {
            return Ok(());
        };
        if size_of(directory.as_fd(), &name, &at)?.is_none() {
            return Ok(());
        }
        match rustix::fs::unlinkat(&directory, name.as_str(), AtFlags::empty()) {
            Ok(()) => sync(directory.as_fd(), &at),
            Err(Errno::NOENT) => Ok(()),
            Err(errno) => Err(refuse(&at, errno)),
        }
    }
}
