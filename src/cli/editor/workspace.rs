// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The private directory and file an editor works in.
//!
//! Every edit gets a fresh directory, mode `0700` on Unix, holding one file,
//! `secret.txt`, mode `0600`. The editor starts in that directory, so it
//! finds no project-local configuration there, and the swap, backup and
//! temporary files it writes next to the file land there too. Dropping the
//! workspace overwrites every regular file in the directory with zeros,
//! removes everything and then the directory itself.
//!
//! On Unix the workspace keeps the file it created open. An editor that saves
//! by writing a new file and renaming it over the original, or one that
//! deletes the file, leaves the original content in an inode no path reaches
//! any more; the open handle still does, so that content is overwritten too.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::Context;
use zeroize::Zeroizing;

use super::location::Location;
use super::outcome::Refusal;
use crate::cli::i18n;

const FILE_NAME: &str = "secret.txt";

pub struct Workspace {
    directory: PathBuf,
    file: PathBuf,
    location: Location,
    /// The file as created, kept open on Unix. Windows refuses to rename over
    /// or recreate a file that another handle keeps open on some versions,
    /// so there the handle is closed once the initial text is written.
    original: Option<File>,
}

/// Why the edited file could not be read.
#[derive(Debug)]
pub enum ReadFailure {
    Refused(Refusal),
    Io(io::Error),
}

impl Workspace {
    /// Creates the workspace in the first candidate that accepts it and
    /// writes `initial` to its file.
    pub fn create(candidates: &[Location], initial: &str) -> anyhow::Result<Self> {
        let mut failure = None;
        for location in candidates {
            match Self::create_in(location, initial) {
                Ok(workspace) => return Ok(workspace),
                Err(error) => failure = Some((location.path(), error)),
            }
        }
        let (directory, error) =
            failure.unwrap_or_else(|| (Path::new(""), io::Error::from(io::ErrorKind::NotFound)));
        Err(error).with_context(|| i18n::error_editor_file_create_failed(directory))
    }

    fn create_in(location: &Location, initial: &str) -> io::Result<Self> {
        let directory = location
            .path()
            .join(format!("pasejo-{}", uuid::Uuid::now_v7().simple()));
        #[cfg(unix)]
        let builder = {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = DirBuilder::new();
            builder.mode(0o700);
            builder
        };
        #[cfg(not(unix))]
        let builder = DirBuilder::new();
        builder.create(&directory)?;
        let mut workspace = Self {
            file: directory.join(FILE_NAME),
            directory,
            location: location.clone(),
            original: None,
        };
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&workspace.file)?;
        // Kept before writing, so a failed write still has its partial
        // content overwritten when the workspace drops.
        let written = file
            .write_all(initial.as_bytes())
            .and_then(|()| file.flush());
        if cfg!(unix) {
            workspace.original = Some(file);
        }
        written?;
        Ok(workspace)
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn file(&self) -> &Path {
        &self.file
    }

    pub const fn is_temporary(&self) -> bool {
        matches!(self.location, Location::Temporary(_))
    }

    /// Reads what the editor saved. The path must still name a regular file:
    /// a symlink is never followed, so an editor, or anybody else, that
    /// replaces the file with a link cannot make pasejo read another file.
    pub fn read(&self) -> Result<Zeroizing<Vec<u8>>, ReadFailure> {
        let link = match fs::symlink_metadata(&self.file) {
            Ok(link) => link,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(ReadFailure::Refused(Refusal::FileMissing));
            }
            Err(error) => return Err(ReadFailure::Io(error)),
        };
        if !link.file_type().is_file() {
            return Err(ReadFailure::Refused(Refusal::FileReplaced));
        }
        let mut file = File::open(&self.file).map_err(ReadFailure::Io)?;
        let opened = file.metadata().map_err(ReadFailure::Io)?;
        if !same_file(&link, &opened) {
            return Err(ReadFailure::Refused(Refusal::FileReplaced));
        }
        // Sized up front, so reading does not reallocate and leave a partial
        // copy of the secret in a freed block.
        let capacity = usize::try_from(opened.len()).unwrap_or(0).saturating_add(1);
        let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
        file.read_to_end(&mut bytes).map_err(ReadFailure::Io)?;
        Ok(bytes)
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if let Some(original) = &mut self.original {
            report(scrub(original), &self.file);
        }
        match fs::read_dir(&self.directory) {
            Ok(entries) => {
                for entry in entries {
                    match entry {
                        Ok(entry) => wipe(&entry.path()),
                        Err(error) => report(Err(error), &self.directory),
                    }
                }
            }
            Err(error) => report(Err(error), &self.directory),
        }
        report(fs::remove_dir(&self.directory), &self.directory);
    }
}

/// Overwrites and removes the entry at `path` without following a symlink.
/// The removal is attempted even when the overwrite fails.
fn wipe(path: &Path) {
    match fs::symlink_metadata(path) {
        Ok(link) if link.file_type().is_file() => {
            report(scrub_path(path, &link), path);
            report(fs::remove_file(path), path);
        }
        Ok(link) if link.file_type().is_dir() => report(fs::remove_dir_all(path), path),
        Ok(_) => report(fs::remove_file(path), path),
        Err(error) => report(Err(error), path),
    }
}

/// Overwrites the regular file at `path`, which `link` describes. A file
/// swapped in between the two looks is left alone.
fn scrub_path(path: &Path, link: &Metadata) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    if !same_file(link, &file.metadata()?) {
        return Ok(());
    }
    scrub(&mut file)
}

/// Overwrites the whole content of `file` with zeros.
fn scrub(file: &mut File) -> io::Result<()> {
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(0))?;
    io::copy(&mut io::repeat(0).take(length), file)?;
    file.sync_all()
}

/// Whether two metadata describe the same file. Windows has no stable
/// identifier in `Metadata`, so there only the kind is compared.
fn same_file(left: &Metadata, right: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(not(unix))]
    {
        left.file_type().is_file() == right.file_type().is_file()
    }
}

fn report(result: io::Result<()>, path: &Path) {
    if let Err(error) = result
        && error.kind() != io::ErrorKind::NotFound
    {
        i18n::editor_file_cleanup_failed(path, &error);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// A directory under the system temp directory, removed on drop.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("pasejo-ws-{}", uuid::Uuid::now_v7()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn private(&self) -> Location {
            Location::Private(self.0.clone())
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn entries(directory: &Path) -> usize {
        fs::read_dir(directory).unwrap().count()
    }

    #[test]
    fn the_file_holds_the_initial_text_inside_a_fresh_directory() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "secret\n")?;
        assert_eq!(workspace.directory().parent(), Some(scratch.0.as_path()));
        assert_eq!(workspace.file().parent(), Some(workspace.directory()));
        assert_eq!(fs::read(workspace.file())?, b"secret\n");
        assert_eq!(entries(workspace.directory()), 1);
        assert!(!workspace.is_temporary());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn the_directory_and_file_are_owner_only() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        assert_eq!(
            fs::metadata(workspace.directory())?.permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(workspace.file())?.permissions().mode() & 0o777,
            0o600
        );
        Ok(())
    }

    #[test]
    fn two_workspaces_in_one_directory_never_share_a_file() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let first = Workspace::create(&[scratch.private()], "a")?;
        let second = Workspace::create(&[scratch.private()], "b")?;
        assert_ne!(first.file(), second.file());
        assert_eq!(fs::read(first.file())?, b"a");
        assert_eq!(fs::read(second.file())?, b"b");
        Ok(())
    }

    #[test]
    fn a_missing_candidate_falls_through_to_the_next() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let missing = Location::Private(scratch.0.join("missing"));
        let temporary = Location::Temporary(scratch.0.clone());
        let workspace = Workspace::create(&[missing, temporary], "x")?;
        assert!(workspace.is_temporary());
        assert_eq!(workspace.directory().parent(), Some(scratch.0.as_path()));
        Ok(())
    }

    #[test]
    fn a_candidate_that_is_a_file_falls_through_to_the_next() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let file = scratch.0.join("file");
        fs::write(&file, "")?;
        let workspace = Workspace::create(&[Location::Private(file), scratch.private()], "x")?;
        assert_eq!(workspace.directory().parent(), Some(scratch.0.as_path()));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn an_unwritable_candidate_falls_through_to_the_next() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let locked = scratch.0.join("locked");
        fs::create_dir(&locked)?;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
        if fs::write(locked.join("probe"), "").is_ok() {
            // Running as root, which ignores the mode.
            return Ok(());
        }
        let workspace =
            Workspace::create(&[Location::Private(locked.clone()), scratch.private()], "x")?;
        assert_eq!(workspace.directory().parent(), Some(scratch.0.as_path()));
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }

    #[test]
    fn no_usable_candidate_is_an_error_naming_the_last_one() {
        crate::cli::i18n::init_for_tests();
        let scratch = Scratch::new();
        let last = scratch.0.join("also-missing");
        let error = Workspace::create(
            &[
                Location::Private(scratch.0.join("missing")),
                Location::Temporary(last.clone()),
            ],
            "x",
        )
        .err()
        .unwrap();
        assert!(
            error.to_string().contains(&last.display().to_string()),
            "{error}"
        );
        assert_eq!(entries(&scratch.0), 0);
    }

    #[test]
    fn dropping_removes_the_directory_and_everything_in_it() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        let directory = workspace.directory().to_path_buf();
        fs::write(directory.join(".secret.txt.swp"), "swap")?;
        fs::write(directory.join("secret.txt~"), "backup")?;
        fs::create_dir(directory.join("nested"))?;
        fs::write(directory.join("nested/file"), "x")?;
        drop(workspace);
        assert!(!directory.exists());
        assert_eq!(entries(&scratch.0), 0);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dropping_overwrites_every_regular_file_before_removing_it() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let keep = scratch.0.join("keep");
        fs::create_dir(&keep)?;
        let workspace = Workspace::create(&[scratch.private()], "secret\n")?;
        let swap = workspace.directory().join(".secret.txt.swp");
        fs::write(&swap, "swapped secret")?;
        fs::hard_link(workspace.file(), keep.join("file"))?;
        fs::hard_link(&swap, keep.join("swap"))?;
        drop(workspace);
        assert_eq!(fs::read(keep.join("file"))?, vec![0; 7]);
        assert_eq!(fs::read(keep.join("swap"))?, vec![0; 14]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dropping_overwrites_the_original_after_a_rename_save() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let keep = scratch.0.join("keep");
        fs::create_dir(&keep)?;
        let workspace = Workspace::create(&[scratch.private()], "original\n")?;
        fs::hard_link(workspace.file(), keep.join("original"))?;
        let replacement = workspace.directory().join("secret.txt.new");
        fs::write(&replacement, "edited")?;
        fs::rename(&replacement, workspace.file())?;
        fs::hard_link(workspace.file(), keep.join("edited"))?;
        assert_eq!(
            workspace
                .read()
                .map_err(|e| anyhow::anyhow!("{e:?}"))?
                .as_slice(),
            b"edited"
        );
        drop(workspace);
        assert_eq!(fs::read(keep.join("original"))?, vec![0; 9]);
        assert_eq!(fs::read(keep.join("edited"))?, vec![0; 6]);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn dropping_overwrites_the_original_after_the_file_was_deleted() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let keep = scratch.0.join("keep");
        fs::create_dir(&keep)?;
        let workspace = Workspace::create(&[scratch.private()], "original")?;
        fs::hard_link(workspace.file(), keep.join("original"))?;
        fs::remove_file(workspace.file())?;
        let directory = workspace.directory().to_path_buf();
        drop(workspace);
        assert_eq!(fs::read(keep.join("original"))?, vec![0; 8]);
        assert!(!directory.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_in_place_of_the_file_is_neither_read_nor_followed() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let target = scratch.0.join("target");
        fs::write(&target, "do not touch")?;
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        fs::remove_file(workspace.file())?;
        std::os::unix::fs::symlink(&target, workspace.file())?;
        assert!(matches!(
            workspace.read(),
            Err(ReadFailure::Refused(Refusal::FileReplaced))
        ));
        let directory = workspace.directory().to_path_buf();
        drop(workspace);
        assert_eq!(fs::read(&target)?, b"do not touch");
        assert!(!directory.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_directory_in_the_workspace_is_removed_without_following() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let outside = scratch.0.join("outside");
        fs::create_dir(&outside)?;
        fs::write(outside.join("file"), "keep")?;
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        std::os::unix::fs::symlink(&outside, workspace.directory().join("link"))?;
        drop(workspace);
        assert_eq!(fs::read(outside.join("file"))?, b"keep");
        Ok(())
    }

    #[test]
    fn a_directory_in_place_of_the_file_is_refused_and_removed() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        fs::remove_file(workspace.file())?;
        fs::create_dir(workspace.file())?;
        assert!(matches!(
            workspace.read(),
            Err(ReadFailure::Refused(Refusal::FileReplaced))
        ));
        let directory = workspace.directory().to_path_buf();
        drop(workspace);
        assert!(!directory.exists());
        Ok(())
    }

    #[test]
    fn a_deleted_file_is_reported_missing() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        fs::remove_file(workspace.file())?;
        assert!(matches!(
            workspace.read(),
            Err(ReadFailure::Refused(Refusal::FileMissing))
        ));
        Ok(())
    }

    #[test]
    fn reading_returns_the_bytes_as_saved() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        fs::write(workspace.file(), [0xff, b'\r', b'\n', 0])?;
        let bytes = workspace.read().map_err(|e| anyhow::anyhow!("{e:?}"))?;
        assert_eq!(bytes.as_slice(), [0xff, b'\r', b'\n', 0]);
        Ok(())
    }

    #[test]
    fn reading_a_large_file_works() -> anyhow::Result<()> {
        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "")?;
        let large = vec![b'a'; 1 << 20];
        fs::write(workspace.file(), &large)?;
        let bytes = workspace.read().map_err(|e| anyhow::anyhow!("{e:?}"))?;
        assert_eq!(bytes.len(), large.len());
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn a_read_only_file_left_by_the_editor_is_still_removed() -> anyhow::Result<()> {
        use std::os::unix::fs::PermissionsExt;

        let scratch = Scratch::new();
        let workspace = Workspace::create(&[scratch.private()], "x")?;
        let other = workspace.directory().join("readonly");
        fs::write(&other, "secret copy")?;
        fs::set_permissions(&other, fs::Permissions::from_mode(0o400))?;
        fs::set_permissions(workspace.file(), fs::Permissions::from_mode(0o400))?;
        let directory = workspace.directory().to_path_buf();
        drop(workspace);
        assert!(!directory.exists());
        Ok(())
    }
}
