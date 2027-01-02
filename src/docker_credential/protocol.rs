// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The protocol of docker-credential-helpers: a server URL on standard
//! input, and JSON or a one-line message on standard output.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};

use serde::Serialize;
use zeroize::Zeroizing;

/// The most a server URL may hold. Clients stay far below it.
const MAX_REQUEST_LEN: usize = 64 * 1024;

/// The message clients compare with to go on anonymously. Any other one
/// fails their operation, pulls of public images included.
pub const NOT_FOUND: &str = "credentials not found in native keychain";

/// The message for a `get` without a server URL.
pub const NO_SERVER_URL: &str = "no credentials server URL";

/// The message for a login without a username.
pub const NO_USERNAME: &str = "no credentials username";

/// Reads the server URL of a request without the whitespace around it, and
/// drains `input`, so a client never writes into a closed pipe. `None` for
/// a request that is too long or not UTF-8, which names no registry.
///
/// # Errors
///
/// Fails when `input` cannot be read.
pub fn read_server_url(mut input: impl Read) -> io::Result<Option<String>> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(MAX_REQUEST_LEN as u64 + 1)
        .read_to_end(&mut bytes)?;
    drain(input)?;
    if bytes.len() > MAX_REQUEST_LEN {
        return Ok(None);
    }
    Ok(String::from_utf8(bytes)
        .ok()
        .map(|url| url.trim().to_owned()))
}

/// Reads `input` to its end and forgets it.
///
/// # Errors
///
/// Fails when `input` cannot be read.
pub fn drain(mut input: impl Read) -> io::Result<()> {
    io::copy(&mut input, &mut io::sink()).map(|_| ())
}

/// The login handed to a client.
#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct Answer<'a> {
    #[serde(rename = "ServerURL")]
    pub server_url: &'a str,
    pub username: &'a str,
    pub secret: &'a str,
}

/// What a request ends with.
#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    /// The line for standard output, with exit status 0.
    Answer(Zeroizing<Vec<u8>>),
    /// The message for standard output, with exit status 1. Clients copy it
    /// into their own errors and logs, so it names no secret and no path.
    Refusal(String),
}

impl Reply {
    /// The answer to `get`.
    ///
    /// # Errors
    ///
    /// Fails when the answer cannot be serialized.
    pub fn login(answer: &Answer<'_>) -> io::Result<Self> {
        // Reserved up front, because a growing buffer leaves unwiped copies
        // of the password behind. JSON escapes one byte with at most six.
        let values = answer.server_url.len() + answer.username.len() + answer.secret.len();
        let mut line = Zeroizing::new(Vec::with_capacity(values * 6 + 64));
        serde_json::to_writer(&mut *line, answer)?;
        line.push(b'\n');
        Ok(Self::Answer(line))
    }

    /// The answer to `list`: usernames by server URL.
    ///
    /// # Errors
    ///
    /// Fails when the answer cannot be serialized.
    pub fn logins(usernames: &BTreeMap<String, String>) -> io::Result<Self> {
        let mut line = Zeroizing::new(serde_json::to_vec(usernames)?);
        line.push(b'\n');
        Ok(Self::Answer(line))
    }

    /// Writes the reply.
    ///
    /// # Errors
    ///
    /// Fails when `output` cannot be written.
    pub fn write(&self, mut output: impl Write) -> io::Result<()> {
        match self {
            Self::Answer(line) => output.write_all(line)?,
            Self::Refusal(message) => writeln!(output, "{message}")?,
        }
        output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &[u8]) -> Option<String> {
        read_server_url(input).unwrap()
    }

    fn written(reply: &Reply) -> String {
        let mut output = Vec::new();
        reply.write(&mut output).unwrap();
        String::from_utf8(output).unwrap()
    }

    #[test]
    fn a_request_is_trimmed() {
        assert_eq!(
            read(b" registry.example.com:5000\r\n").as_deref(),
            Some("registry.example.com:5000")
        );
    }

    #[test]
    fn an_empty_request_names_nothing() {
        assert_eq!(read(b"").as_deref(), Some(""));
        assert_eq!(read(b" \n").as_deref(), Some(""));
    }

    #[test]
    fn a_request_that_is_not_utf_8_is_no_server_url() {
        assert_eq!(read(b"registry\xff"), None);
    }

    #[test]
    fn a_request_up_to_the_limit_is_read_and_a_longer_one_is_drained() {
        assert_eq!(
            read("a".repeat(MAX_REQUEST_LEN).as_bytes()).map(|url| url.len()),
            Some(MAX_REQUEST_LEN)
        );
        let long = "a".repeat(MAX_REQUEST_LEN * 2);
        let mut input = long.as_bytes();
        assert_eq!(read_server_url(&mut input).unwrap(), None);
        assert!(input.is_empty());
    }

    #[test]
    fn a_login_is_one_line_of_json_with_the_names_clients_read() {
        let reply = Reply::login(&Answer {
            server_url: "registry.example.com",
            username: "alice",
            secret: "hunter2",
        })
        .unwrap();
        assert_eq!(
            written(&reply),
            "{\"ServerURL\":\"registry.example.com\",\"Username\":\"alice\",\"Secret\":\"hunter2\"}\n"
        );
    }

    #[test]
    fn quotes_and_control_characters_are_escaped_without_growing_the_buffer() {
        let secret = "a\"b\\c\nd\u{1}".repeat(50) + &"\u{1}".repeat(500);
        let reply = Reply::login(&Answer {
            server_url: "r",
            username: "\"",
            secret: &secret,
        })
        .unwrap();
        let text = written(&reply);
        assert_eq!(text.lines().count(), 1);
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(value["Secret"], secret);
        assert_eq!(value["Username"], "\"");
        assert!(text.len() <= (secret.len() + 2) * 6 + 64);
    }

    #[test]
    fn logins_are_an_object_even_when_there_are_none() {
        assert_eq!(written(&Reply::logins(&BTreeMap::new()).unwrap()), "{}\n");
        let one = BTreeMap::from([("ghcr.io".to_owned(), "alice".to_owned())]);
        assert_eq!(
            written(&Reply::logins(&one).unwrap()),
            "{\"ghcr.io\":\"alice\"}\n"
        );
    }

    #[test]
    fn a_refusal_is_its_message() {
        assert_eq!(
            written(&Reply::Refusal(NOT_FOUND.to_owned())),
            "credentials not found in native keychain\n"
        );
    }
}
