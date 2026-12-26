// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! An organization's archive on its way from the server to a file or a
//! document of an app: the check of its header against the pinned server
//! key while it streams, and the key its import needs.

use std::io::{self, ErrorKind, Read, Write};

use pasejo_protocol::archive::FORMAT;
use pasejo_protocol::encoding::b64;
use pasejo_protocol::envelope::PublicKey;
use serde_json::Value;

/// The largest archive an export takes. The archive streams to its sink,
/// so the limit bounds the storage it takes, not the memory.
pub const LIMIT: u64 = 4 * 1024 * 1024 * 1024;

/// How much of the archive's start is held back until its format and key
/// are read; both fit many times over.
const HEADER_LIMIT: usize = 64 * 1024;

const CHUNK: usize = 64 * 1024;

/// Why an archive was not copied.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// The server answered something other than an archive of the format
    /// this release knows. Nothing reached the sink.
    #[error("the server did not answer an archive this release knows")]
    NotAnArchive,
    /// The archive names another server key than the pinned one. Nothing
    /// reached the sink.
    #[error("the archive names another server key than the pinned one")]
    OtherKey,
    #[error("the download broke off")]
    Download(#[source] io::Error),
    #[error("the archive could not be written")]
    Write(#[source] io::Error),
}

/// `key` as `pasejo-server import --source-key` takes it: its bytes in
/// unpadded base64url.
///
/// The algorithm is the only one servers accept.
#[must_use]
pub fn import_key(key: &PublicKey) -> String {
    b64(key.bytes())
}

/// Copies an archive from `source` to `sink` as it arrives and returns its
/// length in bytes.
///
/// Nothing reaches `sink` before the archive's format is
/// known and its key equals `pinned`; an archive naming another key would
/// not import under the pinned one. The signature and the content are
/// checked by the import.
///
/// # Errors
///
/// Fails for anything but an archive naming `pinned`, when `source` breaks
/// off and when `sink` refuses a write. After the last two `sink` may hold
/// a part of the archive.
pub fn copy_checked(
    mut source: impl Read,
    sink: &mut impl Write,
    pinned: &PublicKey,
) -> Result<u64, ExportError> {
    let mut buffer = vec![0; CHUNK];
    let mut start = Vec::new();
    let key = loop {
        if let Some(key) = header_key(&start)? {
            break key;
        }
        let room = HEADER_LIMIT - start.len();
        let read = read_some(&mut source, &mut buffer[..room.min(CHUNK)])?;
        // Also reached with a full header buffer, whose empty rest reads
        // nothing.
        if read == 0 {
            return Err(ExportError::NotAnArchive);
        }
        start.extend_from_slice(&buffer[..read]);
    };
    if key != *pinned {
        return Err(ExportError::OtherKey);
    }
    sink.write_all(&start).map_err(ExportError::Write)?;
    let mut copied = start.len() as u64;
    loop {
        let read = read_some(&mut source, &mut buffer)?;
        if read == 0 {
            sink.flush().map_err(ExportError::Write)?;
            return Ok(copied);
        }
        sink.write_all(&buffer[..read])
            .map_err(ExportError::Write)?;
        copied += read as u64;
    }
}

fn read_some(source: &mut impl Read, buffer: &mut [u8]) -> Result<usize, ExportError> {
    loop {
        match source.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            other => return other.map_err(ExportError::Download),
        }
    }
}

/// The server key named by an archive that starts with `start`, or `None`
/// while `start` ends before it. `format` and `key` are the first two
/// members the server writes, in that order.
fn header_key(start: &[u8]) -> Result<Option<PublicKey>, ExportError> {
    let mut rest = start;
    if !punctuation(&mut rest, b'{')? {
        return Ok(None);
    }
    let Some(format) = member(&mut rest, "format")? else {
        return Ok(None);
    };
    if format != FORMAT {
        return Err(ExportError::NotAnArchive);
    }
    if !punctuation(&mut rest, b',')? {
        return Ok(None);
    }
    let Some(key) = member(&mut rest, "key")? else {
        return Ok(None);
    };
    serde_json::from_value(key)
        .map(Some)
        .map_err(|_| ExportError::NotAnArchive)
}

/// Takes `expected` off `rest`; `false` when `rest` ends before it.
const fn punctuation(rest: &mut &[u8], expected: u8) -> Result<bool, ExportError> {
    *rest = rest.trim_ascii_start();
    match rest.split_first() {
        None => Ok(false),
        Some((first, after)) if *first == expected => {
            *rest = after;
            Ok(true)
        }
        Some(_) => Err(ExportError::NotAnArchive),
    }
}

/// Takes the member `name` off `rest` and returns its value; `None` when
/// `rest` ends before the value does.
fn member(rest: &mut &[u8], name: &str) -> Result<Option<Value>, ExportError> {
    match value(rest)? {
        None => return Ok(None),
        Some(found) if found == name => {}
        Some(_) => return Err(ExportError::NotAnArchive),
    }
    if !punctuation(rest, b':')? {
        return Ok(None);
    }
    value(rest)
}

/// Takes one JSON value off `rest`; `None` when `rest` ends inside it.
fn value(rest: &mut &[u8]) -> Result<Option<Value>, ExportError> {
    let mut values = serde_json::Deserializer::from_slice(rest).into_iter::<Value>();
    match values.next() {
        None => Ok(None),
        Some(Ok(value)) => {
            let taken = values.byte_offset();
            *rest = &rest[taken..];
            Ok(Some(value))
        }
        Some(Err(error)) if error.is_eof() => Ok(None),
        Some(Err(_)) => Err(ExportError::NotAnArchive),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use pasejo_protocol::encoding::Bytes;

    use super::*;

    fn key(byte: u8) -> PublicKey {
        PublicKey::MlDsa87P384(Bytes(vec![byte; 2689]))
    }

    fn archive(format: &str, key: &PublicKey) -> String {
        format!(
            r#"{{"format":"{format}","key":{},"signature":"S","archive":{{"org":"{}"}}}}"#,
            serde_json::to_string(key).unwrap(),
            "o".repeat(3 * CHUNK)
        )
    }

    /// A source that hands out `step` bytes at a time and then fails with
    /// `end`, if set.
    struct Slow<'a> {
        bytes: &'a [u8],
        step: usize,
        end: Option<&'static str>,
    }

    impl Read for Slow<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.bytes.is_empty()
                && let Some(reason) = self.end
            {
                return Err(io::Error::other(reason));
            }
            let taken = self.step.min(buffer.len()).min(self.bytes.len());
            buffer[..taken].copy_from_slice(&self.bytes[..taken]);
            self.bytes = &self.bytes[taken..];
            Ok(taken)
        }
    }

    /// A sink that takes `room` bytes and then fails.
    struct Full {
        room: usize,
    }

    impl Write for Full {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.room == 0 {
                return Err(io::Error::other("disk full"));
            }
            let taken = self.room.min(bytes.len());
            self.room -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn refused(contents: &[u8]) -> ExportError {
        let mut sink = Vec::new();
        let error = copy_checked(contents, &mut sink, &key(1)).unwrap_err();
        assert!(sink.is_empty(), "a refused archive reached the sink");
        error
    }

    #[test]
    fn an_archive_naming_the_pinned_key_arrives_unchanged() {
        let archive = archive(FORMAT, &key(1));
        for step in [1, 7, CHUNK, usize::MAX] {
            let source = Slow {
                bytes: archive.as_bytes(),
                step,
                end: None,
            };
            let mut sink = Vec::new();
            let copied = copy_checked(source, &mut sink, &key(1)).unwrap();
            assert_eq!(copied, archive.len() as u64, "{step}");
            assert!(sink == archive.as_bytes(), "{step}");
        }
    }

    #[test]
    fn white_space_between_the_members_is_accepted() {
        let archive = format!(
            " {{ \"format\" : \"{FORMAT}\" ,\n \"key\" : {} }}",
            serde_json::to_string(&key(1)).unwrap()
        );
        assert!(copy_checked(archive.as_bytes(), &mut Vec::new(), &key(1)).is_ok());
    }

    #[test]
    fn an_archive_naming_another_key_is_refused() {
        assert!(matches!(
            refused(archive(FORMAT, &key(2)).as_bytes()),
            ExportError::OtherKey
        ));
    }

    #[test]
    fn other_answers_are_refused() {
        let key_first = format!(
            r#"{{"key":{},"format":"{FORMAT}"}}"#,
            serde_json::to_string(&key(1)).unwrap()
        );
        let too_long = format!(r#"{{"format":"{}"}}"#, "x".repeat(HEADER_LIMIT));
        for contents in [
            archive("pasejo-org-export/v2", &key(1)),
            // An Ed25519 key as base64 text.
            format!(
                r#"{{"format":"{FORMAT}","key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","signature":"S","archive":{{}}}}"#
            ),
            format!(r#"{{"format":"{FORMAT}"}}"#),
            format!(r#"{{"format":"{FORMAT}","key":"#),
            key_first,
            too_long,
            r#"{"error":"nope"}"#.into(),
            "[]".into(),
            "{}".into(),
            "<html>".into(),
            " ".repeat(2 * HEADER_LIMIT),
            String::new(),
        ] {
            let error = refused(contents.as_bytes());
            assert!(
                matches!(error, ExportError::NotAnArchive),
                "{error:?}: {contents:.80}"
            );
        }
        assert!(matches!(refused(b"{\"\xff\""), ExportError::NotAnArchive));
    }

    #[test]
    fn a_broken_download_is_told_apart_from_a_failed_write() {
        let archive = archive(FORMAT, &key(1));
        for end in [10, archive.len() - 1] {
            let source = Slow {
                bytes: &archive.as_bytes()[..end],
                step: CHUNK,
                end: Some("connection reset"),
            };
            let error = copy_checked(source, &mut Vec::new(), &key(1)).unwrap_err();
            assert!(
                matches!(&error, ExportError::Download(cause) if cause.to_string() == "connection reset"),
                "{error:?}"
            );
        }
        for room in [0, 2 * CHUNK] {
            let error = copy_checked(archive.as_bytes(), &mut Full { room }, &key(1)).unwrap_err();
            assert!(
                matches!(&error, ExportError::Write(cause) if cause.to_string() == "disk full"),
                "{error:?}"
            );
        }
    }

    #[test]
    fn the_import_key_is_the_keys_bytes_in_base64url() {
        let text = import_key(&key(9));
        assert_eq!(
            pasejo_protocol::encoding::unb64(&text).unwrap(),
            key(9).bytes()
        );
        assert!(!text.contains('='));
    }
}
