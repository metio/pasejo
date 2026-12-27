// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The `key=value` lines git exchanges with a credential helper, described
//! in gitcredentials(7) and git-credential(1).

use std::io::{self, Read, Write};

use zeroize::Zeroizing;

/// The most a request may hold. Git's own requests stay far below it.
const MAX_REQUEST_LEN: usize = 64 * 1024;

/// What git asks a credential for. Keys without a meaning for the lookup,
/// such as `path`, `capability[]` and `wwwauth[]`, are left out.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub username: Option<String>,
}

impl Request {
    /// Reads a request and drains `input`, so git never writes into a
    /// closed pipe. `None` when the request is malformed or too long.
    ///
    /// # Errors
    ///
    /// Fails when `input` cannot be read.
    pub fn read(mut input: impl Read) -> io::Result<Option<Self>> {
        let mut bytes = Zeroizing::new(Vec::new());
        input
            .by_ref()
            .take(MAX_REQUEST_LEN as u64 + 1)
            .read_to_end(&mut bytes)?;
        drain(input)?;
        if bytes.len() > MAX_REQUEST_LEN {
            return Ok(None);
        }
        Ok(Self::parse(&bytes))
    }

    fn parse(bytes: &[u8]) -> Option<Self> {
        let mut request = Self::default();
        for line in bytes.split(|byte| *byte == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                break;
            }
            let separator = line.iter().position(|byte| *byte == b'=')?;
            let (key, value) = (&line[..separator], &line[separator + 1..]);
            let field = match key {
                b"protocol" => &mut request.protocol,
                b"host" => &mut request.host,
                b"username" => &mut request.username,
                _ => continue,
            };
            *field = Some(std::str::from_utf8(value).ok()?.to_owned());
        }
        Some(request)
    }
}

/// Reads `input` to its end and forgets it.
///
/// # Errors
///
/// Fails when `input` cannot be read.
pub fn drain(mut input: impl Read) -> io::Result<()> {
    io::copy(&mut input, &mut io::sink()).map(|_| ())
}

/// The credential handed to git.
pub struct Answer<'a> {
    pub username: &'a str,
    pub password: &'a str,
}

impl Answer<'_> {
    /// Whether both values fit on one line of the protocol. A line break
    /// inside a value would let a secret add lines of its own, such as
    /// another host.
    #[must_use]
    pub fn is_safe(&self) -> bool {
        [self.username, self.password]
            .iter()
            .all(|value| !value.contains(['\n', '\0']))
    }

    /// Writes the answer, leaving out an empty username so git keeps the
    /// one it asked with.
    ///
    /// # Errors
    ///
    /// Fails for an answer that is not [safe](Self::is_safe), before
    /// anything is written, and when `output` cannot be written.
    pub fn write(&self, mut output: impl Write) -> io::Result<()> {
        if !self.is_safe() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Reserved up front, because a growing buffer leaves unwiped copies
        // of the password behind.
        let mut lines = Zeroizing::new(Vec::with_capacity(
            self.username.len() + self.password.len() + 32,
        ));
        if !self.username.is_empty() {
            writeln!(lines, "username={}", self.username)?;
        }
        writeln!(lines, "password={}\n", self.password)?;
        output.write_all(&lines)?;
        output.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(input: &str) -> Option<Request> {
        Request::read(input.as_bytes()).unwrap()
    }

    fn written(username: &str, password: &str) -> io::Result<String> {
        let mut output = Vec::new();
        Answer { username, password }
            .write(&mut output)
            .map(|()| String::from_utf8(output).unwrap())
    }

    #[test]
    fn a_request_ends_at_the_end_of_input() {
        assert_eq!(
            read("protocol=https\nhost=example.com:8443\nusername=alice"),
            Some(Request {
                protocol: Some("https".into()),
                host: Some("example.com:8443".into()),
                username: Some("alice".into()),
            })
        );
    }

    #[test]
    fn a_request_ends_at_a_blank_line_and_the_rest_is_drained() {
        let mut input = "protocol=https\n\nhost=example.com\n".as_bytes();
        let request = Request::read(&mut input).unwrap().unwrap();
        assert_eq!(request.protocol.as_deref(), Some("https"));
        assert_eq!(request.host, None);
        assert!(input.is_empty());
    }

    #[test]
    fn other_keys_are_ignored() {
        let request = read(
            "capability[]=authtype\nprotocol=https\nhost=example.com\npath=a/b.git\n\
             wwwauth[]=Basic realm=\"x\"\nstate[]=y\n",
        )
        .unwrap();
        assert_eq!(request.host.as_deref(), Some("example.com"));
        assert_eq!(request.username, None);
    }

    #[test]
    fn a_value_keeps_its_equals_signs() {
        assert_eq!(read("username=a=b").unwrap().username.unwrap(), "a=b");
    }

    #[test]
    fn a_line_without_equals_sign_is_malformed() {
        assert_eq!(read("protocol=https\nhost\n"), None);
    }

    #[test]
    fn a_host_that_is_not_utf_8_is_malformed() {
        assert_eq!(Request::read(&b"host=\xff\n"[..]).unwrap(), None);
    }

    #[test]
    fn an_oversize_request_is_malformed_and_drained() {
        let text = format!("host=example.com\npath={}\n", "a".repeat(MAX_REQUEST_LEN));
        let mut input = text.as_bytes();
        assert_eq!(Request::read(&mut input).unwrap(), None);
        assert!(input.is_empty());
    }

    #[test]
    fn an_answer_ends_with_a_blank_line() {
        assert_eq!(
            written("alice", "hunter2").unwrap(),
            "username=alice\npassword=hunter2\n\n"
        );
    }

    #[test]
    fn an_answer_leaves_out_an_empty_username() {
        assert_eq!(written("", "hunter2").unwrap(), "password=hunter2\n\n");
    }

    #[test]
    fn an_answer_with_a_line_break_or_nul_is_refused() {
        for (username, password) in [("a\nhost=evil", "b"), ("a", "b\nquit=1"), ("a", "b\0")] {
            let mut output = Vec::new();
            assert!(
                Answer { username, password }.write(&mut output).is_err(),
                "{username:?} {password:?}"
            );
            assert!(output.is_empty());
        }
    }
}
