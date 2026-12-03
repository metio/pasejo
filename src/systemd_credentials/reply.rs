// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What a connection receives: the secret, or a refusal systemd cannot
//! store as a credential.
//!
//! systemd stores whatever it reads from the connection until end of file,
//! zero bytes included: a connection closed without data gives the unit an
//! empty credential, and the unit starts (systemd 259). A refusal therefore
//! sends more than systemd reads for any credential. `read_full_file_full`
//! reads `LoadCredential=` with `READ_FULL_FILE_FAIL_WHEN_LARGER` and a
//! limit of `CREDENTIAL_SIZE_MAX` (1 MiB), and `LoadCredentialEncrypted=`
//! with three times `CREDENTIAL_ENCRYPTED_SIZE_MAX` (1 MiB + 128 KiB) of
//! base64, so the read fails with `E2BIG`, the unit fails at its
//! `CREDENTIALS` step with exit status 243, and it never starts.

use std::io::{self, ErrorKind, Write};

/// How many bytes a refusal sends: more than either limit above.
pub const REFUSAL_LEN: usize = 4 * 1024 * 1024;

/// The byte a refusal repeats. It is not part of the base64 alphabet, so
/// an encrypted credential fails to decode even below the size limit.
pub const REFUSAL_BYTE: u8 = b'!';

static CHUNK: [u8; 64 * 1024] = [REFUSAL_BYTE; 64 * 1024];

/// The answer to a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply<'a> {
    /// The allowlisted secret, sent whole.
    Secret(&'a [u8]),
    /// More bytes than systemd accepts, so the unit fails to start.
    Refusal,
}

/// The reply for the outcome of a request: the secret when one was
/// released, otherwise a refusal. An empty secret is refused as well,
/// because systemd would hand it to the unit as an empty credential, which
/// a unit cannot tell apart from a missing one.
pub const fn reply(secret: Option<&[u8]>) -> Reply<'_> {
    match secret {
        Some(bytes) if !bytes.is_empty() => Reply::Secret(bytes),
        _ => Reply::Refusal,
    }
}

/// Writes `reply` to `writer`. A peer that stops reading a refusal and
/// closes its end has received more than it accepts, so a broken pipe or
/// reset while refusing counts as delivered; the same while sending a
/// secret is an error.
pub fn send(writer: &mut impl Write, reply: Reply<'_>) -> io::Result<()> {
    match reply {
        Reply::Secret(bytes) => writer.write_all(bytes).and_then(|()| writer.flush()),
        Reply::Refusal => match write_refusal(writer) {
            Err(error) if peer_stopped_reading(&error) => Ok(()),
            result => result,
        },
    }
}

fn write_refusal(writer: &mut impl Write) -> io::Result<()> {
    let mut left = REFUSAL_LEN;
    while left > 0 {
        let length = left.min(CHUNK.len());
        writer.write_all(&CHUNK[..length])?;
        left -= length;
    }
    writer.flush()
}

fn peer_stopped_reading(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The largest plain credential systemd 259 reads (`CREDENTIAL_SIZE_MAX`).
    const CREDENTIAL_SIZE_MAX: usize = 1024 * 1024;

    /// The most base64 systemd 259 reads for an encrypted credential:
    /// `CREDENTIAL_ENCRYPTED_SIZE_MAX` times the decoding amplification.
    const ENCRYPTED_READ_MAX: usize = 3 * (CREDENTIAL_SIZE_MAX + 128 * 1024);

    /// A writer that accepts `capacity` bytes and then fails as a closed
    /// peer does.
    struct Closing {
        capacity: usize,
        written: usize,
        kind: ErrorKind,
    }

    impl Write for Closing {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.written >= self.capacity {
                return Err(io::Error::from(self.kind));
            }
            let length = buf.len().min(self.capacity - self.written);
            self.written += length;
            Ok(length)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn closing(capacity: usize, kind: ErrorKind) -> Closing {
        Closing {
            capacity,
            written: 0,
            kind,
        }
    }

    #[test]
    fn a_released_secret_is_sent() {
        assert_eq!(reply(Some(b"key")), Reply::Secret(b"key"));
    }

    #[test]
    fn no_secret_is_refused() {
        assert_eq!(reply(None), Reply::Refusal);
    }

    #[test]
    fn an_empty_secret_is_refused() {
        assert_eq!(reply(Some(b"")), Reply::Refusal);
    }

    #[test]
    fn a_secret_of_one_newline_is_sent() {
        assert_eq!(reply(Some(b"\n")), Reply::Secret(b"\n"));
    }

    #[test]
    fn a_refusal_exceeds_the_plain_credential_limit() {
        const { assert!(REFUSAL_LEN > CREDENTIAL_SIZE_MAX) };
    }

    #[test]
    fn a_refusal_exceeds_the_encrypted_credential_read_limit() {
        const { assert!(REFUSAL_LEN > ENCRYPTED_READ_MAX) };
    }

    #[test]
    fn the_refusal_byte_is_neither_base64_nor_whitespace() {
        assert!(!REFUSAL_BYTE.is_ascii_alphanumeric());
        assert!(!b"+/=-_".contains(&REFUSAL_BYTE));
        assert!(!REFUSAL_BYTE.is_ascii_whitespace());
        assert_ne!(REFUSAL_BYTE, 0);
    }

    #[test]
    fn sending_a_secret_writes_exactly_its_bytes() {
        let mut written = Vec::new();
        send(&mut written, Reply::Secret(b"line one\nline two\n")).unwrap();
        assert_eq!(written, b"line one\nline two\n");
    }

    #[test]
    fn sending_a_refusal_writes_the_whole_refusal() {
        let mut written = Vec::new();
        send(&mut written, Reply::Refusal).unwrap();
        assert_eq!(written.len(), REFUSAL_LEN);
        assert!(written.iter().all(|byte| *byte == REFUSAL_BYTE));
    }

    #[test]
    fn a_peer_closing_during_a_refusal_has_received_it() {
        let mut writer = closing(CREDENTIAL_SIZE_MAX + 1, ErrorKind::BrokenPipe);
        send(&mut writer, Reply::Refusal).unwrap();
        assert_eq!(writer.written, CREDENTIAL_SIZE_MAX + 1);
    }

    #[test]
    fn a_peer_resetting_during_a_refusal_has_received_it() {
        let mut writer = closing(CREDENTIAL_SIZE_MAX + 1, ErrorKind::ConnectionReset);
        send(&mut writer, Reply::Refusal).unwrap();
    }

    #[test]
    fn another_error_during_a_refusal_is_reported() {
        let mut writer = closing(10, ErrorKind::PermissionDenied);
        let error = send(&mut writer, Reply::Refusal).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
    }

    #[test]
    fn a_peer_closing_during_a_secret_is_an_error() {
        let mut writer = closing(2, ErrorKind::BrokenPipe);
        let error = send(&mut writer, Reply::Secret(b"secret")).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::BrokenPipe);
    }
}
