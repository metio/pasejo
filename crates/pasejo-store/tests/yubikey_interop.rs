// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Checks the native `piv-p256` wrapping against a real token. The test
//! encrypts a known text to the recipient in `PASEJO_YUBIKEY_RECIPIENT` and
//! writes it to `PASEJO_YUBIKEY_OUT`; decrypting that file with
//! age-plugin-yubikey and the token must print the text:
//!
//! ```sh
//! PASEJO_YUBIKEY_RECIPIENT=age1yubikey1… PASEJO_YUBIKEY_OUT=interop.age \
//!   cargo test -p pasejo-store --test yubikey_interop -- --ignored
//! age -d -i <(age-plugin-yubikey --identity) interop.age
//! ```

#![allow(clippy::unwrap_used, clippy::expect_used)]

use pasejo_store::recipient::{ParsedRecipient, parse_recipient};

const TEXT: &str = "pasejo wrote this for a YubiKey without age-plugin-yubikey\n";

#[test]
#[ignore = "needs a YubiKey's recipient and decrypting by hand"]
fn writes_a_file_a_real_yubikey_opens() {
    let recipient = std::env::var("PASEJO_YUBIKEY_RECIPIENT").expect("PASEJO_YUBIKEY_RECIPIENT");
    let out = std::env::var("PASEJO_YUBIKEY_OUT").expect("PASEJO_YUBIKEY_OUT");
    assert!(
        recipient.starts_with("age1yubikey1"),
        "not a YubiKey recipient: {recipient}"
    );
    let ParsedRecipient::Supported(recipient) = parse_recipient(&recipient).unwrap() else {
        panic!("the YubiKey recipient is not supported natively");
    };
    let encrypted = pasejo_store::encrypt(TEXT, &[recipient]).unwrap();
    std::fs::write(&out, encrypted).unwrap();
    println!("wrote {out}; decrypting it must print: {TEXT}");
}
