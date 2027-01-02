// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A scratch SPIFFE issuer and the agent workloads ask for their tokens.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use p256::ecdsa::SigningKey;
use p256::ecdsa::signature::Signer as _;
use pasejo_protocol::encoding::b64;
use serde_json::{Value, json};
use tempfile::TempDir;

/// An issuer with one P-256 key.
#[derive(Clone)]
pub struct Issuer {
    key: SigningKey,
    kid: &'static str,
}

impl Issuer {
    pub fn new(kid: &'static str) -> Self {
        let key = SigningKey::random(&mut rand_core::OsRng);
        Self { key, kid }
    }

    pub fn jwk(&self, usage: &str) -> Value {
        let point = self.key.verifying_key().to_encoded_point(false);
        json!({
            "kty": "EC", "crv": "P-256", "kid": self.kid, "use": usage,
            "x": b64(point.x().unwrap()), "y": b64(point.y().unwrap()),
        })
    }

    /// A JWT-SVID for `subject`; `exp` counts seconds.
    pub fn token(&self, subject: &str, audience: &str, exp: u64) -> String {
        let header = json!({"alg": "ES256", "kid": self.kid, "typ": "JWT"}).to_string();
        let claims = json!({"sub": subject, "aud": [audience], "exp": exp}).to_string();
        let signed = format!("{}.{}", b64(header.as_bytes()), b64(claims.as_bytes()));
        let signature: p256::ecdsa::Signature = self.key.sign(signed.as_bytes());
        format!("{signed}.{}", b64(&signature.to_bytes()))
    }
}

/// The configuration of a server that reads the bundle of each of `domains`
/// from the file named like it in `files`.
pub fn bundle_config(files: &Path, domains: &[&str]) -> String {
    domains
        .iter()
        .map(|domain| {
            format!(
                "\n[[spiffe]]\ntrust_domain = \"{domain}\"\nbundle_file = \"{}\"\n",
                files.join(domain).display()
            )
        })
        .collect()
}

/// What an agent hands out from now on.
#[derive(Clone)]
pub struct Issue {
    pub subject: String,
    /// How many seconds a token lasts.
    pub lifetime: u64,
    /// The audience of every token, in place of the one asked for.
    pub audience: Option<String>,
}

/// Answers the token command of one workload, as a SPIRE agent does: the
/// command hands over the audience in its environment and prints the token.
pub struct Agent {
    dir: TempDir,
    issue: Arc<Mutex<Issue>>,
    issued: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

const SCRIPT: &str = r#"cd "$(dirname "$0")" || exit 1
printf %s "$PASEJO_WORKLOAD_AUDIENCE" > "$$.part" && mv "$$.part" "$$.ask"
while [ ! -e "$$.token" ]; do sleep 0.02; done
cat "$$.token" && rm "$$.token"
"#;

impl Agent {
    pub fn start(issuer: &Issuer, subject: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("fetch.sh"), SCRIPT).unwrap();
        let issue = Arc::new(Mutex::new(Issue {
            subject: subject.into(),
            lifetime: 300,
            audience: None,
        }));
        let issued = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (path, issuer) = (dir.path().to_path_buf(), issuer.clone());
            let (issue, issued, stop) =
                (Arc::clone(&issue), Arc::clone(&issued), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::Relaxed) {
                    for ask in requests(&path) {
                        let audience = std::fs::read_to_string(&ask).unwrap();
                        std::fs::remove_file(&ask).unwrap();
                        let Issue {
                            subject,
                            lifetime,
                            audience: other,
                        } = issue.lock().unwrap().clone();
                        let token = issuer.token(
                            &subject,
                            &other.unwrap_or(audience),
                            super::system_seconds() + lifetime,
                        );
                        issued.lock().unwrap().push(token.clone());
                        let part = ask.with_extension("answer");
                        std::fs::write(&part, token).unwrap();
                        std::fs::rename(&part, ask.with_extension("token")).unwrap();
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });
        Self {
            dir,
            issue,
            issued,
            stop,
            thread: Some(thread),
        }
    }

    /// The command line that prints a token.
    pub fn command(&self) -> String {
        format!("sh '{}'", self.dir.path().join("fetch.sh").display())
    }

    pub fn change(&self, change: impl FnOnce(&mut Issue)) {
        change(&mut self.issue.lock().unwrap());
    }

    /// The tokens handed out since the last call.
    pub fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.issued.lock().unwrap())
    }
}

fn requests(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "ask"))
        .collect()
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
