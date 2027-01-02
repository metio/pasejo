// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The directory against files somebody else put there.

use std::path::Path;

use pasejo_protocol::filestore::names::FilePath;

use super::*;

fn object(byte: u8) -> (FilePath, Vec<u8>) {
    let bytes = vec![byte; 40];
    let path = FilePath::Object {
        id: Id([byte; 16]),
        version: 1,
        file: Hash::of(&bytes),
    };
    (path, bytes)
}

fn chain(byte: u8) -> (FilePath, Vec<u8>) {
    let bytes = vec![byte; 40];
    let file = Hash::of(&bytes);
    (FilePath::Chain { epoch: 1, file }, bytes)
}

fn on_disk(root: &Path, path: &FilePath) -> std::path::PathBuf {
    root.join(path.to_string())
}

fn list(files: &impl StoreFiles, area: Area) -> Result<Vec<(FilePath, u64)>> {
    let mut listed = Vec::new();
    files.list(area, &mut |path, size| listed.push((path, size)))?;
    listed.sort_unstable();
    Ok(listed)
}

fn open() -> (tempfile::TempDir, Directory) {
    let root = tempfile::tempdir().unwrap();
    let directory = Directory::open(root.path()).unwrap();
    (root, directory)
}

#[test]
fn a_file_is_written_once_and_read_back() {
    let (root, mut files) = open();
    for (path, bytes) in [object(1), chain(2)] {
        assert_eq!(files.read(&path).unwrap(), None);
        assert_eq!(files.create(&path, &bytes).unwrap(), Created::New);
        assert_eq!(files.create(&path, &bytes).unwrap(), Created::Held);
        assert_eq!(files.read(&path).unwrap(), Some(bytes));
    }
    let (path, bytes) = chain(2);
    let listed = list(&files, Area::Chain).unwrap();
    assert_eq!(listed, [(path, bytes.len() as u64)]);
    let chains = std::fs::read_dir(root.path().join("chain")).unwrap();
    assert_eq!(chains.count(), 1, "no temporary file stays");
    files.remove(&path).unwrap();
    files.remove(&path).unwrap();
    assert_eq!(files.read(&path).unwrap(), None);
    assert!(list(&files, Area::Log).unwrap().is_empty());
}

#[test]
fn a_damaged_file_reads_as_absent_and_the_next_write_repairs_it() {
    let (root, mut files) = open();
    let (path, bytes) = object(1);
    files.create(&path, &bytes).unwrap();
    std::fs::write(on_disk(root.path(), &path), b"half").unwrap();
    assert_eq!(files.read(&path).unwrap(), None);
    assert_eq!(files.create(&path, &bytes).unwrap(), Created::Repaired);
    assert_eq!(files.read(&path).unwrap(), Some(bytes));
}

#[test]
fn a_file_takes_only_the_bytes_it_names() {
    let (_root, mut files) = open();
    let (path, _) = object(1);
    assert!(matches!(
        files.create(&path, b"others"),
        Err(Error::Verification(_))
    ));
    let ids = |byte| StoreIds {
        org: Id([byte; 16]),
        store: Id([9; 16]),
    };
    let format = FilePath::Format;
    files.create(&format, &ids(1).format_file()).unwrap();
    let error = files.create(&format, &ids(2).format_file()).unwrap_err();
    assert!(matches!(refusal(&error), Refusal::Occupied(_)), "{error}");
}

#[test]
fn an_oversized_file_reads_as_absent() {
    let (root, files) = open();
    let (path, _) = chain(1);
    let file = on_disk(root.path(), &path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(&file, vec![0; 4097]).unwrap();
    assert_eq!(files.read(&path).unwrap(), None);
    assert_eq!(list(&files, Area::Chain).unwrap(), [(path, 4097)]);
}

#[test]
fn a_write_removes_the_old_temporary_files_beside_it() {
    let (root, mut files) = open();
    let (path, bytes) = chain(1);
    let directory = root.path().join("chain");
    std::fs::create_dir_all(&directory).unwrap();
    let old = directory.join(format!(".pasejo-{}.tmp", Id::random()));
    let young = directory.join(format!(".pasejo-{}.tmp", Id::random()));
    for file in [&old, &young] {
        std::fs::write(file, b"half").unwrap();
    }
    let yesterday = std::time::SystemTime::now() - std::time::Duration::from_hours(30);
    std::fs::File::options()
        .write(true)
        .open(&old)
        .unwrap()
        .set_modified(yesterday)
        .unwrap();
    files.create(&path, &bytes).unwrap();
    assert!(!old.exists());
    assert!(young.exists());
    assert_eq!(list(&files, Area::Chain).unwrap().len(), 1);
}

#[test]
fn there_is_no_store_where_there_is_no_directory() {
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join("file"), b"").unwrap();
    for name in ["absent", "file"] {
        let error = Directory::open(&root.path().join(name)).unwrap_err();
        assert_eq!(refusal(&error), &Refusal::NotAStore);
    }
}

/// Every call on `path` refuses, and what the link leads to stays as it is.
fn refuses_everything(files: &mut Directory, path: &FilePath, bytes: &[u8], outside: &Path) {
    let before = std::fs::read_dir(outside).unwrap().count();
    for (call, result) in [
        ("read", files.read(path).map(|_| ())),
        ("create", files.create(path, bytes).map(|_| ())),
        ("remove", files.remove(path)),
    ] {
        let error = result.expect_err(call);
        assert!(
            matches!(refusal(&error), Refusal::Unsafe(_)),
            "{call}: {error}"
        );
    }
    assert_eq!(std::fs::read_dir(outside).unwrap().count(), before);
}

/// Plants a link to a directory with `plant` at every directory that leads
/// to an object or a chain link.
fn a_linked_directory_is_never_entered(plant: impl Fn(&Path, &Path)) {
    for (path, bytes) in [object(1), chain(1)] {
        let text = path.to_string();
        let parents: Vec<&str> = text.match_indices('/').map(|(at, _)| &text[..at]).collect();
        for parent in parents {
            let (root, mut files) = open();
            let outside = tempfile::tempdir().unwrap();
            // The file the link would lead to, whole, so that following it
            // would show.
            let inside = outside.path().join(&text[parent.len() + 1..]);
            std::fs::create_dir_all(inside.parent().unwrap()).unwrap();
            std::fs::write(&inside, &bytes).unwrap();
            let link = root.path().join(parent);
            std::fs::create_dir_all(link.parent().unwrap()).unwrap();
            plant(outside.path(), &link);
            refuses_everything(&mut files, &path, &bytes, outside.path());
            assert_eq!(std::fs::read(&inside).unwrap(), bytes, "{parent}");
            if parent == "chain" {
                let error = list(&files, Area::Chain).unwrap_err();
                assert!(matches!(refusal(&error), Refusal::Unsafe(_)), "{error}");
            }
        }
    }
}

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    #[test]
    fn directories_behind_links_are_never_entered() {
        a_linked_directory_is_never_entered(|to, link| symlink(to, link).unwrap());
    }

    #[test]
    fn a_link_in_place_of_a_file_is_never_followed() {
        let (root, mut files) = open();
        let outside = tempfile::tempdir().unwrap();
        let (path, bytes) = chain(1);
        let target = outside.path().join("target");
        std::fs::write(&target, &bytes).unwrap();
        std::fs::create_dir(root.path().join("chain")).unwrap();
        symlink(&target, on_disk(root.path(), &path)).unwrap();
        refuses_everything(&mut files, &path, &bytes, outside.path());
        assert_eq!(std::fs::read(&target).unwrap(), bytes);
        let error = list(&files, Area::Chain).unwrap_err();
        assert!(matches!(refusal(&error), Refusal::Unsafe(_)), "{error}");
    }

    #[test]
    fn a_fifo_in_place_of_a_file_refuses_and_does_not_wait() {
        let (root, mut files) = open();
        let outside = tempfile::tempdir().unwrap();
        let (path, bytes) = chain(1);
        std::fs::create_dir(root.path().join("chain")).unwrap();
        let made = std::process::Command::new("mkfifo")
            .arg(on_disk(root.path(), &path))
            .status()
            .unwrap();
        assert!(made.success());
        refuses_everything(&mut files, &path, &bytes, outside.path());
    }

    #[test]
    fn the_root_may_be_a_link_and_stays_the_directory_it_was() {
        let parent = tempfile::tempdir().unwrap();
        let (first, second) = (parent.path().join("first"), parent.path().join("second"));
        std::fs::create_dir(&first).unwrap();
        std::fs::create_dir(&second).unwrap();
        let link = parent.path().join("store");
        symlink(&first, &link).unwrap();
        let mut files = Directory::open(&link).unwrap();
        std::fs::remove_file(&link).unwrap();
        symlink(&second, &link).unwrap();
        let (path, bytes) = chain(1);
        files.create(&path, &bytes).unwrap();
        assert!(on_disk(&first, &path).exists());
        assert!(!on_disk(&second, &path).exists());
    }

    #[test]
    fn files_and_directories_are_private() {
        let (root, mut files) = open();
        let (path, bytes) = object(1);
        files.create(&path, &bytes).unwrap();
        let mode = |path: &Path| path.metadata().unwrap().permissions().mode() & 0o777;
        let file = on_disk(root.path(), &path);
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().unwrap()), 0o700);
    }
}

#[cfg(windows)]
#[test]
fn directories_behind_junctions_are_never_entered() {
    a_linked_directory_is_never_entered(|to, link| {
        // mklink takes a forward slash for the start of an option.
        let link: std::path::PathBuf = link.components().collect();
        let made = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(to)
            .status()
            .unwrap();
        assert!(made.success());
    });
}
