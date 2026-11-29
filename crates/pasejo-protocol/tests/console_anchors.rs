// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! The browser console verifies attestations against the same anchors as
//! this crate: `crates/pasejo-server/web/js/anchors.js` is rendered from
//! `attestation::roots` and `attestation::revoked`, and this test fails
//! when the committed file differs. `PASEJO_WRITE_VECTORS=1` rewrites it.

#![allow(clippy::unwrap_used)]

use std::fmt::Write as _;

use pasejo_protocol::attestation::{revoked, roots};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../pasejo-server/web/js/anchors.js"
);

fn list(name: &str, doc: &str, items: &[&str]) -> String {
    let mut text = format!("/** {doc} */\nexport const {name} = [\n");
    for item in items {
        writeln!(text, "  \"{item}\",").unwrap();
    }
    text.push_str("];\n");
    text
}

fn render() -> String {
    [
        // The rendered file's own license header, kept out of this file's.
        // REUSE-IgnoreStart
        "// SPDX-FileCopyrightText: The pasejo Authors\n\
         // SPDX-License-Identifier: AGPL-3.0-or-later\n\n\
         // Rendered from crates/pasejo-protocol/src/attestation/roots.rs and\n\
         // revoked.rs by crates/pasejo-protocol/tests/console_anchors.rs, which\n\
         // fails when this file differs; PASEJO_WRITE_VECTORS=1 rewrites it.\n"
            .to_owned(),
        // REUSE-IgnoreEnd
        list(
            "GOOGLE",
            "The roots of Android Key Attestation, base64 DER.",
            &roots::GOOGLE,
        ),
        list(
            "YUBICO_PIV",
            "The anchors of YubiKey PIV attestation, base64 DER.",
            &roots::YUBICO_PIV,
        ),
        list(
            "REVOKED",
            "Serial numbers of revoked attestation certificates, as Google's list writes them.",
            &revoked::GOOGLE,
        ),
    ]
    .join("\n")
}

#[test]
fn the_console_carries_the_bundled_anchors() {
    if std::env::var_os("PASEJO_WRITE_VECTORS").is_some() {
        std::fs::write(PATH, render()).unwrap();
    }
    // Git checks the file out with CRLF line endings on Windows, because
    // .gitattributes marks JavaScript as text.
    assert!(
        std::fs::read_to_string(PATH).unwrap().replace("\r\n", "\n") == render(),
        "{PATH} differs from the bundled anchors; rerun with PASEJO_WRITE_VECTORS=1"
    );
}
