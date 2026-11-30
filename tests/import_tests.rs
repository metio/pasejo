// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! `import google-csv -` reads standard input, which trycmd cannot feed.

mod common;

use common::{StoreScaffold, pasejo};
use predicates::prelude::*;

#[test]
fn import_google_csv_reads_standard_input() {
    let scaffold = StoreScaffold::new().store("primary").identity().recipient();
    pasejo(&scaffold.config)
        .args(["import", "google-csv", "-"])
        .write_stdin("name,url,username,password,note\nexample.com,https://example.com/,alice,hunter2,a note\n")
        .assert()
        .success();
    pasejo(&scaffold.config)
        .args(["secret", "show", "example.com"])
        .assert()
        .success()
        .stdout(predicate::eq(
            "hunter2\nlogin: alice\nuri: https://example.com/\na note\n",
        ));
}
