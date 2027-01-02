// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Exporting the organization's archive into a document the app opened.

use std::io::{self, Write};
use std::sync::Arc;

use pasejo_client::archive::{self, ExportError};

use crate::device::Device;
use crate::error::{ExportRefusal, MobileError};

/// How much of the archive one [`ArchiveSink::write`] carries at most.
const CHUNK: usize = 64 * 1024;

/// Where an archive goes, which the app implements over a document's
/// output stream.
#[uniffi::export(with_foreign)]
pub trait ArchiveSink: Send + Sync {
    /// Appends `chunk` to the document.
    ///
    /// # Errors
    ///
    /// Any error ends the export with [`ExportRefusal::Write`].
    fn write(&self, chunk: Vec<u8>) -> Result<(), MobileError>;
}

/// A finished export.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ArchiveExport {
    /// The archive's length.
    pub bytes: u64,
    /// The key `pasejo-server import --source-key` takes.
    pub source_key: String,
}

/// Hands an [`ArchiveSink`] chunks of [`CHUNK`] bytes, the last one
/// shorter.
struct Chunks {
    sink: Arc<dyn ArchiveSink>,
    pending: Vec<u8>,
}

impl Chunks {
    fn new(sink: Arc<dyn ArchiveSink>) -> Self {
        Self {
            sink,
            pending: Vec::with_capacity(CHUNK),
        }
    }

    fn send(&mut self) -> io::Result<()> {
        let chunk = std::mem::replace(&mut self.pending, Vec::with_capacity(CHUNK));
        self.sink.write(chunk).map_err(|error| {
            io::Error::other(match error {
                // What a foreign exception other than a `MobileError`
                // arrives as.
                MobileError::Key { reason } => reason,
                error => error.to_string(),
            })
        })
    }
}

impl Write for Chunks {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let taken = bytes.len().min(CHUNK - self.pending.len());
        self.pending.extend_from_slice(&bytes[..taken]);
        if self.pending.len() == CHUNK {
            self.send()?;
        }
        Ok(taken)
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            Ok(())
        } else {
            self.send()
        }
    }
}

impl From<ExportError> for MobileError {
    fn from(error: ExportError) -> Self {
        Self::Export {
            refusal: match error {
                ExportError::NotAnArchive => ExportRefusal::NotAnArchive,
                ExportError::OtherKey => ExportRefusal::OtherKey,
                ExportError::Download(cause) => ExportRefusal::Download {
                    reason: cause.to_string(),
                },
                ExportError::Write(cause) => ExportRefusal::Write {
                    reason: cause.to_string(),
                },
            },
        }
    }
}

#[uniffi::export]
impl Device {
    /// Writes the organization's archive, signed by its server, into
    /// `sink` for `pasejo-server import` on another server. It holds the
    /// log, the encrypted stores and the audit chain, and the server
    /// records the export. Other calls of this device keep working during
    /// the whole export, also while the server builds the archive. The
    /// export takes as long as bytes keep arriving and ends once the
    /// connection stays silent for 30 seconds.
    ///
    /// # Errors
    ///
    /// `Refused` for anyone but an admin, and `Export` when the answer is
    /// no archive of the pinned server, the download breaks off or `sink`
    /// fails. `sink` received nothing when the answer was refused; after a
    /// broken download or a failed write the app deletes the partial
    /// document.
    pub fn export_org(&self, sink: Arc<dyn ArchiveSink>) -> Result<ArchiveExport, MobileError> {
        let pinned = self.checkpoint_key()?;
        let source = self.archive_reader(archive::LIMIT)?;
        let bytes = archive::copy_checked(source, &mut Chunks::new(sink), &pinned)?;
        Ok(ArchiveExport {
            bytes,
            source_key: archive::import_key(&pinned),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// Records the chunks it receives and fails with `failure` once it
    /// holds `room` of them.
    struct Recorder {
        chunks: Mutex<Vec<Vec<u8>>>,
        room: usize,
        failure: MobileError,
    }

    impl Recorder {
        fn new(room: usize, failure: MobileError) -> Arc<Self> {
            Arc::new(Self {
                chunks: Mutex::default(),
                room,
                failure,
            })
        }

        fn lengths(&self) -> Vec<usize> {
            self.chunks.lock().unwrap().iter().map(Vec::len).collect()
        }
    }

    impl ArchiveSink for Recorder {
        fn write(&self, chunk: Vec<u8>) -> Result<(), MobileError> {
            let mut chunks = self.chunks.lock().unwrap();
            if chunks.len() == self.room {
                return Err(self.failure.clone());
            }
            chunks.push(chunk);
            drop(chunks);
            Ok(())
        }
    }

    fn write_through(recorder: &Arc<Recorder>, parts: &[&[u8]]) -> io::Result<()> {
        let mut chunks = Chunks::new(Arc::clone(recorder) as Arc<dyn ArchiveSink>);
        for part in parts {
            chunks.write_all(part)?;
        }
        chunks.flush()
    }

    #[test]
    fn the_sink_receives_full_chunks_and_one_rest() {
        let bytes: Vec<u8> = (0..=u8::MAX).cycle().take(2 * CHUNK + 5).collect();
        let (first, rest) = bytes.split_at(100);
        let recorder = Recorder::new(usize::MAX, MobileError::NotFound);
        write_through(&recorder, &[first, rest]).unwrap();
        assert_eq!(recorder.lengths(), [CHUNK, CHUNK, 5]);
        assert!(recorder.chunks.lock().unwrap().concat() == bytes);

        let even = Recorder::new(usize::MAX, MobileError::NotFound);
        write_through(&even, &[&bytes[..CHUNK]]).unwrap();
        assert_eq!(even.lengths(), [CHUNK]);
    }

    #[test]
    fn a_failing_sink_is_a_failed_write_and_never_a_key_error() {
        let thrown = MobileError::from(uniffi::UnexpectedUniFFICallbackError::new("disk full"));
        assert!(matches!(thrown, MobileError::Key { .. }));
        let recorder = Recorder::new(1, thrown);
        let error = write_through(&recorder, &[&vec![0; 2 * CHUNK]]).unwrap_err();
        assert_eq!(
            MobileError::from(ExportError::Write(error)),
            MobileError::Export {
                refusal: ExportRefusal::Write {
                    reason: "disk full".into()
                }
            }
        );
        assert_eq!(recorder.lengths(), [CHUNK]);
    }
}
