// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! A store directory on Windows.
//!
//! Every component below the root is checked before it is used, and links
//! and junctions are refused. A check and the use that follows it are two
//! calls on a path, so somebody who swaps a directory for a junction right
//! between them wins; the version for Unix has no such gap. The
//! placeholders of cloud drives are no links and pass.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use pasejo_protocol::filestore::names::FilePath;

use super::access::{Area, Created, StoreFiles};
use super::directory::{Held, is_epoch, is_leftover, judge, sound, split, temporary_name};
use super::limits::size_limit;
use super::refusal::Refusal;
use crate::error::Result;

/// A store kept as a directory.
#[derive(Debug)]
pub struct Directory {
    path: PathBuf,
    /// The directories searched for leftovers since this one was opened.
    swept: BTreeSet<String>,
}

/// What stands at a path, which is no link.
enum Found {
    Nothing,
    File(u64),
    Directory,
}

fn look(path: &Path, at: &str) -> Result<Found> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Found::File(metadata.len())),
        Ok(metadata) if metadata.is_dir() => Ok(Found::Directory),
        Ok(_) => Err(Refusal::Unsafe(at.to_owned()).into()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(Found::Nothing),
        Err(error) => Err(Refusal::io(at, &error)),
    }
}

/// The size of the regular file at `path`; `None` when it is gone.
fn size_of(path: &Path, at: &str) -> Result<Option<u64>> {
    match look(path, at)? {
        Found::Nothing => Ok(None),
        Found::File(size) => Ok(Some(size)),
        Found::Directory => Err(Refusal::Unsafe(at.to_owned()).into()),
    }
}

fn names(directory: &Path, at: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory).map_err(|error| Refusal::io(at, &error))? {
        let entry = entry.map_err(|error| Refusal::io(at, &error))?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
}

fn hold(file: &Path, path: &FilePath) -> Result<Held> {
    let at = path.to_string();
    let limit = size_limit(path);
    match size_of(file, &at)? {
        None => return Ok(Held::Absent),
        Some(size) if size > limit => return Ok(Held::Damaged),
        Some(_) => {}
    }
    let mut bytes = Vec::new();
    File::open(file)
        .and_then(|file| file.take(limit + 1).read_to_end(&mut bytes))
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
    /// Fails when there is no directory or it cannot be read.
    pub fn open(root: &Path) -> Result<Self> {
        match fs::metadata(root) {
            Ok(metadata) if metadata.is_dir() => Ok(Self {
                path: root.to_owned(),
                swept: BTreeSet::new(),
            }),
            Ok(_) => Err(Refusal::NotAStore.into()),
            Err(error) if error.kind() == ErrorKind::NotFound => Err(Refusal::NotAStore.into()),
            Err(error) => Err(Refusal::io(root.display(), &error)),
        }
    }

    /// Where the directory is.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The directory `segments` lead to, and makes those that are missing
    /// when `make` says so.
    fn descend(&self, segments: &[String], make: bool) -> Result<Option<PathBuf>> {
        let mut directory = self.path.clone();
        for (depth, segment) in segments.iter().enumerate() {
            let at = segments[..=depth].join("/");
            directory.push(segment);
            match look(&directory, &at)? {
                Found::Directory => {}
                Found::File(_) => return Err(Refusal::Unsafe(at).into()),
                Found::Nothing if make => {
                    fs::create_dir(&directory).map_err(|error| Refusal::io(&at, &error))?;
                }
                Found::Nothing => return Ok(None),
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
        for name in names(&directory, &prefix)? {
            let at = format!("{prefix}/{name}");
            if let Some(path) = FilePath::parse(&at)
                && let Some(size) = size_of(&directory.join(&name), &at)?
            {
                each(path, size);
            }
        }
        Ok(())
    }

    /// Removes what earlier writes left in the directory.
    fn sweep(&mut self, directory: &Path, at: &str) -> Result<()> {
        if !self.swept.insert(at.to_owned()) {
            return Ok(());
        }
        let now = SystemTime::now();
        for name in names(directory, at)? {
            let file = directory.join(&name);
            let modified = fs::symlink_metadata(&file)
                .ok()
                .filter(fs::Metadata::is_file)
                .and_then(|metadata| metadata.modified().ok());
            if modified.is_some_and(|modified| is_leftover(&name, modified, now)) {
                // The next write finds it again.
                let _ = fs::remove_file(&file);
            }
        }
        Ok(())
    }
}

/// Writes `bytes` to a temporary file beside `name` and renames it there.
fn replace(directory: &Path, name: &str, bytes: &[u8], at: &str) -> Result<()> {
    let temporary = directory.join(temporary_name());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| Refusal::io(at, &error))?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| fs::rename(&temporary, directory.join(name)))
        .map_err(|error| {
            let _ = fs::remove_file(&temporary);
            Refusal::io(at, &error)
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
        for epoch in names(&directory, &top)? {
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
        Ok(match hold(&directory.join(name), path)? {
            Held::Whole(bytes) => Some(bytes),
            Held::Absent | Held::Damaged => None,
        })
    }

    fn create(&mut self, path: &FilePath, bytes: &[u8]) -> Result<Created> {
        judge(path, bytes, &Held::Absent)?;
        let (segments, name) = split(path);
        let at = path.to_string();
        let Some(directory) = self.descend(&segments, true)? else {
            return Err(Refusal::io(&at, &ErrorKind::NotFound.into()));
        };
        let held = hold(&directory.join(&name), path)?;
        let created = judge(path, bytes, &held)?;
        if created != Created::Held {
            self.sweep(&directory, &segments.join("/"))?;
            replace(&directory, &name, bytes, &at)?;
        }
        Ok(created)
    }

    fn remove(&mut self, path: &FilePath) -> Result<()> {
        let (segments, name) = split(path);
        let at = path.to_string();
        let Some(directory) = self.descend(&segments, false)? else {
            return Ok(());
        };
        let file = directory.join(name);
        if size_of(&file, &at)?.is_none() {
            return Ok(());
        }
        match fs::remove_file(&file) {
            Err(error) if error.kind() != ErrorKind::NotFound => Err(Refusal::io(&at, &error)),
            _ => Ok(()),
        }
    }
}
