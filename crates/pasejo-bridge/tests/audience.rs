// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! What an operator copies from `pasejo-bridge` before the bridge can sign
//! in by a SPIFFE ID: the audience of its tokens and the device's digest.

#![allow(clippy::unwrap_used)]

use std::path::Path;
use std::process::{Command, Output};

use pasejo_bridge::device::Device;
use pasejo_protocol::Id;
use pasejo_protocol::spiffe::audience::{Origin, audience};

fn run(dir: &Path, args: &[&str]) -> Output {
    // Read at run time, because a `rustc` behind a dash script never sees a
    // variable with a hyphen in its name, and `env!` would not compile there.
    let bridge = std::env::var_os("CARGO_BIN_EXE_pasejo-bridge").unwrap();
    Command::new(bridge)
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn the_audience_names_the_server_and_the_written_key() {
    let dir = tempfile::tempdir().unwrap();
    let keygen = run(dir.path(), &["keygen"]);
    assert!(keygen.status.success(), "{keygen:?}");
    let device = Device::load(&dir.path().join("device.json")).unwrap();

    let record = device.identity("").record(Id::random());
    let digest = pasejo_protocol::device::digest_text(&record.digest());
    let printed = String::from_utf8(keygen.stderr).unwrap();
    assert!(
        printed
            .lines()
            .any(|line| line == format!("Digest: {digest}")),
        "{printed}"
    );

    let origin = Origin::of_url("https://pasejo.example").unwrap();
    let expected = format!("{}\n", audience(&origin, &device.signer().public_key()));
    for server in [
        "https://pasejo.example",
        "HTTPS://Pasejo.Example:443/some/path?query",
    ] {
        let output = run(dir.path(), &["audience", "--server", server]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
    }

    std::fs::rename(
        dir.path().join("device.json"),
        dir.path().join("other.json"),
    )
    .unwrap();
    let args = [
        "audience",
        "--server",
        "https://pasejo.example",
        "--device",
        "other.json",
    ];
    assert_eq!(run(dir.path(), &args).stdout, expected.as_bytes());

    for server in ["https://user@pasejo.example", "pasejo.example", "ftp://x"] {
        let args = ["audience", "--server", server, "--device", "other.json"];
        let output = run(dir.path(), &args);
        assert!(!output.status.success(), "{server}");
        assert!(output.stdout.is_empty(), "{server}");
    }
}
