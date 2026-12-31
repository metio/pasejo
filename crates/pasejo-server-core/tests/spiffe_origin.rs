// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `pasejo_protocol` reads origins without the `url` crate, whose
//! serialization of the server's `public_url` it has to equal.

use pasejo_protocol::spiffe::audience::Origin;
use url::Url;

const SCHEMES: &[&str] = &["https://", "http://", "HTTPS://", "ftp://", "https:/", ""];

const HOSTS: &[&str] = &[
    "pasejo.example",
    "Pasejo.EXAMPLE",
    "pasejo.example.",
    "localhost",
    "a_b.example",
    "-a-.example",
    "xn--mller-kva.example",
    "müller.example",
    "pasejo%2eexample",
    "user@pasejo.example",
    "user:@pasejo.example",
    "127.0.0.1",
    "127.0.0.1.",
    "127.1",
    "0x7f.1",
    "2130706433",
    "1.2.3.256",
    "pasejo.1",
    "pasejo.0x",
    "pasejo.0xg",
    "1.example",
    "[::1]",
    "[::]",
    "[2001:DB8:0:0:0:0:0:1]",
    "[2001:db8:0:0:1:0:0:1]",
    "[2001:db8:0:1:1:1:1:1]",
    "[1:0:0:2:0:0:0:3]",
    "[::1.2.3.4]",
    "[64:ff9b::1.2.3.4]",
    "[::ffff:1.2.3.4]",
    "[::1",
    "",
];

const PORTS: &[&str] = &[
    "", ":", ":80", ":443", ":0443", ":8443", ":0", ":65535", ":65536", ":+80", ":a",
];

const TAILS: &[&str] = &[
    "", "/", "/a/b:1@c", "?q=/#", "#f", "/a\\b", "\\a", " ", "/ü",
];

#[test]
fn origins_equal_those_of_the_url_crate() {
    let mut agreed = 0;
    for scheme in SCHEMES {
        for host in HOSTS {
            for port in PORTS {
                for tail in TAILS {
                    let text = format!("{scheme}{host}{port}{tail}");
                    let Ok(origin) = Origin::of_url(&text) else {
                        continue;
                    };
                    let url = Url::parse(&text)
                        .unwrap_or_else(|error| panic!("only we accept {text}: {error}"));
                    assert_eq!(
                        origin.as_str(),
                        url.origin().ascii_serialization(),
                        "{text}"
                    );
                    agreed += 1;
                }
            }
        }
    }
    // Every combination that is refused by both compares nothing.
    assert!(agreed > 1_000, "{agreed}");
}
