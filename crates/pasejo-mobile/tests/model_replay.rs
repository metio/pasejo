// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: 0BSD

//! Replays traces of the Quint model in `model/files.qnt` against
//! [`FileStores`]. Each step of a trace is one call into the core, a write by
//! the app or a write by another device; the replay makes the same call,
//! checks the answer against the model's outcome, and compares the open store
//! with the model's after every step.
//!
//! The traces come from `model/traces.sh files`: `model/traces/` holds one per
//! witness, and `PASEJO_MODEL_TRACES` names another directory to replay
//! instead, such as fresh random runs.

// Classic keys stay supported next to post-quantum ones.
#![allow(deprecated)]

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use pasejo_mobile::{
    DecryptionIdentity, FileRefusal, FileStores, MobileError, SaveOutcome, generate_secret,
    software_xwing,
};
use pasejo_store::recipient::encryption_recipients;
use pasejo_store::{
    OneTimePassword, OneTimePasswordAlgorithm, OneTimePasswordType, PasswordStore, Recipient,
};
use serde_json::Value;

const STORE: &str = "f";
const HOTP: &str = "h";
const NAMES: [&str; 2] = ["a", "b"];

fn int(value: &Value) -> i64 {
    value["#bigint"]
        .as_str()
        .and_then(|digits| digits.parse().ok())
        .unwrap_or_else(|| panic!("{value} is not an ITF integer"))
}

fn set(value: &Value) -> &[Value] {
    value["#set"]
        .as_array()
        .unwrap_or_else(|| panic!("{value} is not an ITF set"))
}

fn text<'a>(value: &'a Value, field: &str) -> &'a str {
    value[field]
        .as_str()
        .unwrap_or_else(|| panic!("{field} of {value} is not a string"))
}

/// The secrets of a model store; an empty value is a secret it does not
/// hold.
fn secrets(content: &Value) -> BTreeMap<String, String> {
    content["secrets"]["#map"]
        .as_array()
        .unwrap_or_else(|| panic!("{content} has no secrets"))
        .iter()
        .filter_map(|pair| {
            let name = pair[0].as_str()?;
            let value = pair[1].as_str()?;
            (!value.is_empty()).then(|| (name.to_owned(), value.to_owned()))
        })
        .collect()
}

fn hotp(counter: i64) -> OneTimePassword {
    OneTimePassword {
        secret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into(),
        otp_type: OneTimePasswordType::Hotp,
        algorithm: OneTimePasswordAlgorithm::Sha1,
        digits: 6,
        period: 30,
        counter: u64::try_from(counter).unwrap_or_else(|_| panic!("counter {counter}")),
        skew: 0,
    }
}

/// The code HOTP entry `h` shows at `counter`.
fn code(counter: i64) -> String {
    let code = hotp(counter)
        .generate()
        .unwrap_or_else(|error| panic!("no code at {counter}: {error}"));
    format!("{code:06}")
}

const fn refused(refusal: FileRefusal) -> Result<(), MobileError> {
    Err(MobileError::File { refusal })
}

struct Replay {
    trace: String,
    files: Arc<FileStores>,
    phone: Arc<DecryptionIdentity>,
    recipients: Vec<Recipient>,
    /// Every store is encrypted to this identity too, so the replay can read
    /// the bytes the core writes.
    reader: age::pq::Identity,
    /// The bytes of every file version, by the model's `ver`.
    bytes: HashMap<i64, Vec<u8>>,
}

impl Replay {
    fn new(trace: String) -> Self {
        let phone = DecryptionIdentity::post_quantum(
            software_xwing(generate_secret()).expect("a software key"),
        )
        .expect("an X-Wing key");
        let reader = age::pq::Identity::generate();
        let recipients = vec![
            Recipient {
                name: "phone".into(),
                public_key: phone.recipient(),
            },
            Recipient {
                name: "replay".into(),
                public_key: reader.to_public().to_string(),
            },
        ];
        Self {
            trace,
            files: FileStores::new(),
            phone,
            recipients,
            reader,
            bytes: HashMap::new(),
        }
    }

    fn store(&self, content: &Value) -> PasswordStore {
        PasswordStore {
            recipients: self.recipients.clone(),
            secrets: secrets(content),
            otp: BTreeMap::from([(HOTP.to_owned(), hotp(int(&content["counter"])))]),
            passkeys: BTreeMap::new(),
            secret_service: BTreeMap::new(),
            settings: pasejo_store::StoreSettings::default(),
            store_key: None,
            generation: 0,
        }
    }

    fn encrypt(&self, content: &Value) -> Vec<u8> {
        let store = self.store(content);
        let recipients = encryption_recipients(&store.recipients).expect("supported recipients");
        pasejo_store::encrypt_store(&store, &recipients).expect("an encrypted store")
    }

    fn decrypt(&self, bytes: &[u8]) -> PasswordStore {
        let identities: Vec<Box<dyn age::Identity>> = vec![Box::new(self.reader.clone())];
        pasejo_store::decrypt_store(bytes, &identities).expect("a store the replay can read")
    }

    fn version(&self, ver: i64) -> Vec<u8> {
        self.bytes
            .get(&ver)
            .unwrap_or_else(|| panic!("{}: no bytes for version {ver}", self.trace))
            .clone()
    }

    fn open(&self, ver: i64) {
        self.files
            .open(
                STORE.into(),
                "model".into(),
                self.version(ver),
                Arc::clone(&self.phone),
            )
            .unwrap_or_else(|error| panic!("{}: open failed: {error:?}", self.trace));
    }

    fn expect(&self, index: usize, outcome: &str, answer: &Result<(), MobileError>) {
        let expected = match outcome {
            "ok" => Ok(()),
            "NotFound" => Err(MobileError::NotFound),
            "SaveNotWritten" => refused(FileRefusal::SaveNotWritten),
            "NotLastSave" => refused(FileRefusal::NotLastSave),
            other => panic!("{}: state {index}: unexpected outcome {other}", self.trace),
        };
        assert_eq!(*answer, expected, "{}: state {index}", self.trace);
    }

    fn save(&mut self, index: usize, state: &Value, ver: i64, identity: bool) {
        let identity = identity.then(|| Arc::clone(&self.phone));
        let answer = self
            .files
            .save(STORE.into(), self.version(ver), identity)
            .unwrap_or_else(|error| panic!("{}: state {index}: {error:?}", self.trace));
        match (text(state, "outcome"), answer) {
            ("Write", SaveOutcome::Write { bytes }) => {
                let pending = &set(&state["pending"])[0];
                let expected = self.store(&pending["content"]);
                let written = self.decrypt(&bytes);
                assert_eq!(
                    written.secrets, expected.secrets,
                    "{}: state {index}",
                    self.trace
                );
                assert_eq!(
                    written.otp[HOTP].counter, expected.otp[HOTP].counter,
                    "{}: state {index}",
                    self.trace
                );
                self.bytes.insert(int(&pending["ver"]), bytes);
            }
            ("Unchanged", SaveOutcome::Unchanged)
            | ("NeedsIdentity", SaveOutcome::NeedsIdentity)
            | ("Conflicts", SaveOutcome::Conflicts { .. }) => {}
            (outcome, answer) => panic!(
                "{}: state {index}: the model answered {outcome}, the core {answer:?}",
                self.trace
            ),
        }
    }

    fn apply(&mut self, index: usize, state: &Value) {
        let step = &state["lastStep"];
        let ver = int(&step["ver"]);
        let name = text(step, "name").to_owned();
        let outcome = text(state, "outcome");
        match text(step, "kind") {
            "setSecret" => {
                let value = text(step, "value").to_owned();
                let answer = self.files.set_secret(STORE.into(), name, value);
                self.expect(index, outcome, &answer);
            }
            "removeSecret" => {
                let answer = self.files.remove_secret(STORE.into(), name);
                self.expect(index, outcome, &answer);
            }
            "advanceHotp" => {
                let answer = self.files.advance_hotp(STORE.into(), HOTP.into());
                self.expect(index, outcome, &answer);
            }
            // Asking for the code changes nothing, and `compare` asks after
            // every step. The app's write moves the file, whose bytes are
            // known by version; the core is not called.
            "hotpCode" | "write" | "drop" => {}
            "save" => self.save(index, state, ver, text(step, "value") == "identity"),
            "committed" => {
                let answer = self.files.committed(STORE.into(), self.version(ver));
                self.expect(index, outcome, &answer);
            }
            "refresh" => {
                self.files
                    .refresh(STORE.into(), self.version(ver), Arc::clone(&self.phone))
                    .unwrap_or_else(|error| panic!("{}: state {index}: {error:?}", self.trace));
            }
            "reopen" => {
                self.files.lock();
                self.open(ver);
            }
            "otherSet" | "otherAdvance" => {
                let bytes = self.encrypt(&state["file"]["content"]);
                self.bytes.insert(ver, bytes);
            }
            other => panic!("{}: state {index}: unknown step {other}", self.trace),
        }
    }

    fn compare(&self, index: usize, state: &Value) {
        let at = format!("{}: state {index}", self.trace);
        let files = &self.files;
        assert_eq!(
            files.edited(STORE.into()),
            Ok(state["edited"].as_bool().expect("edited is a boolean")),
            "{at}: edited"
        );
        let pending = set(&state["pending"])
            .first()
            .map(|bytes| self.version(int(&bytes["ver"])));
        assert_eq!(files.pending(STORE.into()), Ok(pending), "{at}: pending");
        let store = secrets(&state["store"]);
        for name in NAMES {
            let expected = store
                .get(name)
                .map(|secret| secret.as_bytes().to_vec())
                .ok_or(MobileError::NotFound);
            assert_eq!(
                files.reveal(STORE.into(), name.into()),
                expected,
                "{at}: secret {name}"
            );
        }
        let released = int(&state["released"]);
        let expected = if released >= 0 {
            Ok(code(released).into_bytes())
        } else if int(&state["held"]) >= 0 {
            Err(MobileError::File {
                refusal: FileRefusal::HotpNotWritten,
            })
        } else {
            Err(MobileError::File {
                refusal: FileRefusal::HotpNotAdvanced,
            })
        };
        assert_eq!(
            files.hotp_code(STORE.into(), HOTP.into()),
            expected,
            "{at}: hotp code"
        );
    }
}

fn replay(path: &PathBuf) {
    let trace: Value = serde_json::from_slice(
        &std::fs::read(path).unwrap_or_else(|error| panic!("{}: {error}", path.display())),
    )
    .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let states = trace["states"]
        .as_array()
        .unwrap_or_else(|| panic!("{} has no states", path.display()));
    let mut run = Replay::new(path.display().to_string());
    let first = &states[0];
    let start = run.encrypt(&first["file"]["content"]);
    run.bytes.insert(int(&first["file"]["ver"]), start);
    run.open(int(&first["file"]["ver"]));
    run.compare(0, first);
    for (index, state) in states.iter().enumerate().skip(1) {
        run.apply(index, state);
        run.compare(index, state);
    }
}

#[test]
fn the_core_follows_every_model_trace() {
    let dir = std::env::var_os("PASEJO_MODEL_TRACES").map_or_else(
        || PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("model/traces"),
        PathBuf::from,
    );
    let mut traces: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.to_string_lossy().ends_with(".itf.json"))
        .collect();
    traces.sort();
    assert!(!traces.is_empty(), "no traces in {}", dir.display());
    for trace in &traces {
        replay(trace);
    }
}
