// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};

use crate::cli::i18n;

/// Write `contents` to `path` atomically. On Unix the resulting file is
/// created with mode `0600` so secrets and configuration material are
/// readable only by the current user.
///
/// The implementation writes to a sibling temp file in the same directory,
/// fsyncs, then renames over the destination. A crash before the rename
/// leaves the original file untouched. If anything fails after the temp
/// file is created, the temp file is removed best-effort.
///
/// A symlink at `path` is followed and its final target is replaced, so a
/// store or configuration file managed as a link keeps being a link.
pub fn write(path: &Path, contents: &[u8]) -> Result<()> {
    write_with_mode(path, contents, 0o600)
}

/// [`write`] with the Unix file mode the replaced file ends up with; the mode
/// is ignored on other platforms.
pub fn write_with_mode(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    write_with(path, mode, |file, tmp_display| {
        file.write_all(contents)
            .with_context(|| i18n::error_failed_to_write_file(tmp_display))
    })
}

/// [`write`] with the contents produced by `write_into`, which writes them
/// into the temporary file it receives along with that file's displayable
/// path. The file is open for reading too, so `write_into` can check what it
/// wrote. The destination is replaced only when `write_into` succeeds, so
/// contents streamed from elsewhere never leave a partial file behind.
pub fn write_streamed(
    path: &Path,
    write_into: impl FnOnce(&mut fs::File, &str) -> Result<()>,
) -> Result<()> {
    write_with(path, 0o600, write_into)
}

fn write_with(
    path: &Path,
    mode: u32,
    write_into: impl FnOnce(&mut fs::File, &str) -> Result<()>,
) -> Result<()> {
    let resolved = resolve_symlinks(path);
    let path = resolved.as_path();
    let path_display = path.display().to_string();
    let parent = path
        .parent()
        .with_context(|| i18n::error_cannot_determine_parent_directory(&path_display))?;

    if !parent.as_os_str().is_empty() {
        let parent_display = parent.display().to_string();
        fs::create_dir_all(parent)
            .with_context(|| i18n::error_failed_to_create_directory(&parent_display))?;
    }

    let tmp = temp_path(path);
    let tmp_display = tmp.display().to_string();
    let result = (|| -> Result<()> {
        let mut file = open_temp(&tmp, mode)?;
        write_into(&mut file, &tmp_display)?;
        file.sync_all()
            .with_context(|| i18n::error_failed_to_fsync_file(&tmp_display))?;
        drop(file);
        fs::rename(&tmp, path)
            .with_context(|| i18n::error_failed_to_rename_file(&tmp_display, &path_display))
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

fn resolve_symlinks(path: &Path) -> PathBuf {
    const MAX_SYMLINK_HOPS: usize = 40;
    let mut current = path.to_path_buf();
    for _ in 0..MAX_SYMLINK_HOPS {
        let Ok(target) = fs::read_link(&current) else {
            break;
        };
        current = match current.parent() {
            Some(parent) => parent.join(target),
            None => target,
        };
    }
    current
}

fn temp_path(path: &Path) -> PathBuf {
    // Uniqueness comes from three independent sources, layered defensively:
    //   * `process::id()` disambiguates concurrent pasejo invocations writing to
    //     the same directory.
    //   * `SystemTime::now()` (nanos since the epoch) disambiguates sequential
    //     calls in different moments. Falls back to 0 if the clock is before the
    //     epoch — implausible on a real system, but the counter below still keeps
    //     things unique if it happens.
    //   * An atomic counter disambiguates rapid calls within a single process where
    //     the clock hasn't ticked.
    // `OpenOptions::create_new(true)` in `open_temp` is the actual
    // safety net: if the temp path *did* collide, the open fails rather
    // than overwriting. The pieces above just keep that path unlikely.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);

    let mut name = path
        .file_name()
        .map_or_else(OsString::new, std::ffi::OsStr::to_os_string);
    name.push(format!(".tmp.{pid}.{nanos}.{counter}"));
    let mut tmp = path.to_path_buf();
    tmp.set_file_name(name);
    tmp
}

#[cfg(unix)]
fn open_temp(tmp: &Path, mode: u32) -> Result<fs::File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(tmp)
        .with_context(|| i18n::error_failed_to_create_file(&tmp.display().to_string()))
}

#[cfg(not(unix))]
fn open_temp(tmp: &Path, _mode: u32) -> Result<fs::File> {
    use std::fs::OpenOptions;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(tmp)
        .with_context(|| i18n::error_failed_to_create_file(&tmp.display().to_string()))
}

#[cfg(test)]
mod tests {
    use assert_fs::TempDir;

    use super::*;

    #[test]
    fn write_creates_file_with_contents() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        write(&path, b"hello").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"hello");
    }

    #[test]
    fn write_replaces_existing_file() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        fs::write(&path, b"old").unwrap();
        write(&path, b"new").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"new");
    }

    #[test]
    fn write_streamed_can_read_back_what_it_wrote() {
        use std::io::{Read, Seek, SeekFrom};
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        write_streamed(&path, |file, _| {
            file.write_all(b"streamed")?;
            file.seek(SeekFrom::Start(0))?;
            let mut back = String::new();
            file.read_to_string(&mut back)?;
            assert_eq!(back, "streamed");
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"streamed");
    }

    #[test]
    fn write_streamed_keeps_the_old_file_when_writing_fails() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        fs::write(&path, b"old").unwrap();
        let result = write_streamed(&path, |file, _| {
            file.write_all(b"partial")?;
            anyhow::bail!("broken off")
        });
        assert!(result.is_err());
        assert_eq!(fs::read(&path).unwrap(), b"old");
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 1);
    }

    #[test]
    fn write_creates_missing_parent_directory() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("nested/sub/data.bin");
        write(&path, b"hello").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"hello");
    }

    #[cfg(unix)]
    #[test]
    fn write_sets_file_mode_to_0600_on_unix() {
        use std::os::unix::fs::PermissionsExt;
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        write(&path, b"secret").unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn write_through_a_symlink_updates_the_target_and_keeps_the_link() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("target.bin");
        let link = temp.path().join("link.bin");
        fs::write(&target, b"old").unwrap();
        std::os::unix::fs::symlink("target.bin", &link).unwrap();

        write(&link, b"new").unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[cfg(unix)]
    #[test]
    fn write_follows_a_chain_of_symlinks_across_directories() {
        let temp = TempDir::new().unwrap();
        let target = temp.path().join("real/target.bin");
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"old").unwrap();
        let middle = temp.path().join("middle.bin");
        let link = temp.path().join("links/link.bin");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &middle).unwrap();
        std::os::unix::fs::symlink("../middle.bin", &link).unwrap();

        write(&link, b"new").unwrap();

        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(
            fs::symlink_metadata(&middle)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn write_does_not_leave_temp_file_on_success() {
        let temp = TempDir::new().unwrap();
        let path = temp.path().join("data.bin");
        write(&path, b"hello").unwrap();
        let leftovers: Vec<_> = fs::read_dir(temp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
    }
}
