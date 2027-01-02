// SPDX-FileCopyrightText: The pasejo Authors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The schemas of the organization and account objects.
//!
//! Tables keep the self-hosted server's names and columns, so the
//! statements of both backends read alike. An organization object holds
//! one organization's rows and an account object one account's, but the
//! `org` and `user_id` columns stay: the storage traits name them, and a
//! row keyed like its self-hosted twin can be exported as it is.
//!
//! Each schema is a list of versions, and each version a list of single
//! statements. [`apply`] records the versions it ran in `schema_migrations`
//! and runs the missing ones in one transaction each, so an object that
//! wakes up on a newer build migrates itself before its first request.

use crate::params;
use crate::sql::{Connection, Database};

/// A schema version: its number and its statements.
pub type Version = (u64, &'static [&'static str]);

/// The schedule of an object's alarm work, one row of JSON
/// (`pasejo_server_core::maintenance::Schedule`).
const MAINTENANCE: &str =
    "CREATE TABLE maintenance (id INTEGER PRIMARY KEY CHECK (id = 1), schedule TEXT NOT NULL)";

/// The schema of the device grant object: one grant, deleted with the
/// object by its alarm.
pub const GRANT: &[Version] = &[(
    1,
    &[
        "CREATE TABLE device_grants (code_hash BLOB PRIMARY KEY, user_code TEXT NOT NULL UNIQUE, signing_key BLOB NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, user_id TEXT, status TEXT NOT NULL, last_poll INTEGER NOT NULL)",
    ],
)];

/// The schema of the organization object.
///
/// It holds the membership log and proposals, enrollments and join
/// requests, stores, objects, wrappings and chain links, the organization's
/// audit chain and webhook, reviews and SCIM provisioning, the users who
/// act in the organization as the account objects describe them, the
/// calls to account objects still to be delivered, and the plan record its
/// subscription gives it.
pub const ORGANIZATION: &[Version] = &[
    (
        1,
        &[
            "CREATE TABLE users (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL, name TEXT NOT NULL, machine INTEGER NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL)",
            "CREATE INDEX users_email ON users (email)",
            "CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL, created INTEGER NOT NULL)",
            "CREATE TABLE log_entries (org TEXT NOT NULL, seq INTEGER NOT NULL, envelope TEXT NOT NULL, hash BLOB NOT NULL, time INTEGER NOT NULL, PRIMARY KEY (org, seq))",
            "CREATE TABLE proposals (id TEXT PRIMARY KEY, org TEXT NOT NULL, envelope TEXT NOT NULL, created INTEGER NOT NULL)",
            "CREATE TABLE join_requests (org TEXT NOT NULL, user_id TEXT NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (org, user_id))",
            "CREATE TABLE enrollments (org TEXT NOT NULL, device TEXT NOT NULL, user_id TEXT NOT NULL, kind TEXT NOT NULL, recipient TEXT NOT NULL, signing_key BLOB NOT NULL, label TEXT NOT NULL, requested INTEGER NOT NULL, protection TEXT, attestation TEXT, PRIMARY KEY (org, device))",
            "CREATE TABLE stores (id TEXT PRIMARY KEY, org TEXT NOT NULL, version INTEGER NOT NULL, index_hash BLOB, lookup BLOB, created INTEGER NOT NULL)",
            "CREATE TABLE index_versions (store TEXT NOT NULL, version INTEGER NOT NULL, envelope TEXT NOT NULL, time INTEGER NOT NULL, author TEXT NOT NULL, PRIMARY KEY (store, version))",
            "CREATE TABLE objects (store TEXT NOT NULL, id TEXT NOT NULL, version INTEGER NOT NULL, epoch INTEGER NOT NULL, ciphertext BLOB NOT NULL, created INTEGER NOT NULL, PRIMARY KEY (store, id, version))",
            "CREATE TABLE wrappings (store TEXT NOT NULL, epoch INTEGER NOT NULL, device TEXT NOT NULL, full_keys INTEGER NOT NULL, ciphertext BLOB NOT NULL, uploaded_by TEXT NOT NULL, PRIMARY KEY (store, epoch, device))",
            "CREATE TABLE chain_links (store TEXT NOT NULL, epoch INTEGER NOT NULL, prev_names BLOB NOT NULL, prev_data BLOB NOT NULL, PRIMARY KEY (store, epoch))",
            "CREATE TABLE audit_events (chain TEXT NOT NULL, seq INTEGER NOT NULL, event TEXT NOT NULL, time INTEGER NOT NULL, actor_user TEXT, store TEXT, object TEXT, action TEXT NOT NULL, PRIMARY KEY (chain, seq))",
            "CREATE INDEX audit_user_store ON audit_events (chain, actor_user, store)",
            "CREATE TABLE audit_heads (chain TEXT PRIMARY KEY, seq INTEGER NOT NULL, hash BLOB NOT NULL, checkpoint_seq INTEGER NOT NULL, checkpoint_time INTEGER NOT NULL)",
            "CREATE TABLE checkpoints (chain TEXT NOT NULL, seq INTEGER NOT NULL, payload BLOB NOT NULL, signature BLOB NOT NULL, cosignatures TEXT NOT NULL, time INTEGER NOT NULL, PRIMARY KEY (chain, seq))",
            "CREATE TABLE sink_positions (sink TEXT NOT NULL, chain TEXT NOT NULL, seq INTEGER NOT NULL, PRIMARY KEY (sink, chain))",
            "CREATE TABLE reviews (id TEXT PRIMARY KEY, org TEXT NOT NULL, store TEXT NOT NULL, reviewers TEXT NOT NULL, due INTEGER NOT NULL, created INTEGER NOT NULL, created_by TEXT NOT NULL, items TEXT NOT NULL)",
            "CREATE TABLE scim_tokens (id TEXT PRIMARY KEY, org TEXT NOT NULL, hash BLOB NOT NULL UNIQUE, created INTEGER NOT NULL, revoked INTEGER NOT NULL)",
            "CREATE TABLE scim_users (org TEXT NOT NULL, user_id TEXT NOT NULL, external_id TEXT, user_name TEXT NOT NULL, active INTEGER NOT NULL, deleted INTEGER NOT NULL, resource TEXT NOT NULL, created INTEGER NOT NULL, modified INTEGER NOT NULL, PRIMARY KEY (org, user_id))",
            "CREATE TABLE scim_groups (org TEXT NOT NULL, id TEXT NOT NULL, display_name TEXT NOT NULL, external_id TEXT, members TEXT NOT NULL, deleted INTEGER NOT NULL, created INTEGER NOT NULL, modified INTEGER NOT NULL, PRIMARY KEY (org, id))",
        ],
    ),
    (2, &[MAINTENANCE]),
    (
        3,
        &[
            "CREATE TABLE org_webhooks (org TEXT PRIMARY KEY, url TEXT NOT NULL, sealed_secret BLOB NOT NULL, created INTEGER NOT NULL, rotated INTEGER NOT NULL)",
        ],
    ),
    (
        4,
        &[
            "CREATE TABLE account_effects (id INTEGER PRIMARY KEY, account TEXT NOT NULL, path TEXT NOT NULL, body BLOB NOT NULL, priority INTEGER NOT NULL, created INTEGER NOT NULL, attempts INTEGER NOT NULL, next_attempt INTEGER NOT NULL)",
            "CREATE INDEX account_effects_due ON account_effects (priority, id)",
        ],
    ),
    (
        5,
        &[
            "CREATE TABLE audit_trees (seq INTEGER PRIMARY KEY, payload BLOB NOT NULL, signature BLOB NOT NULL, time INTEGER NOT NULL)",
            "CREATE TABLE audit_tree_leaves (tree INTEGER NOT NULL, position INTEGER NOT NULL, chain TEXT NOT NULL, seq INTEGER NOT NULL, hash BLOB NOT NULL, PRIMARY KEY (tree, position))",
        ],
    ),
    (
        6,
        &[
            "CREATE TABLE daily_allowances (org TEXT NOT NULL, day INTEGER NOT NULL, used INTEGER NOT NULL, PRIMARY KEY (org, day))",
        ],
    ),
    // Columns for the ML-DSA-65 halves of the hybrid keys and signatures
    // of earlier builds, which version 11 drops again.
    (
        10,
        &[
            "ALTER TABLE enrollments ADD COLUMN ml_dsa_key BLOB",
            "ALTER TABLE checkpoints ADD COLUMN ml_dsa_signature BLOB",
        ],
    ),
    // Signing keys and checkpoint signatures are composite
    // ML-DSA-87 + ECDSA P-384 values held whole in `signing_key` and
    // `signature`, so the separate ML-DSA-65 columns go.
    (
        11,
        &[
            "ALTER TABLE enrollments DROP COLUMN ml_dsa_key",
            "ALTER TABLE checkpoints DROP COLUMN ml_dsa_signature",
        ],
    ),
    // The plan record the directory pushes (`crate::billing`), as JSON.
    (
        12,
        &[
            "CREATE TABLE plan_records (org TEXT PRIMARY KEY, record TEXT NOT NULL, updated INTEGER NOT NULL)",
        ],
    ),
];

/// The account object: the person, their sessions and request nonces
/// (spent WebAuthn challenges among them), the sign-ins in progress,
/// passkeys, recovery codes and the account's own chain.
pub const ACCOUNT: &[Version] = &[
    (
        1,
        &[
            "CREATE TABLE users (id TEXT PRIMARY KEY, issuer TEXT NOT NULL, subject TEXT NOT NULL, email TEXT NOT NULL, name TEXT NOT NULL, machine INTEGER NOT NULL, active INTEGER NOT NULL, created INTEGER NOT NULL, UNIQUE (issuer, subject))",
            "CREATE INDEX users_email ON users (email)",
            "CREATE TABLE sessions (token_hash BLOB PRIMARY KEY, user_id TEXT, signing_key BLOB NOT NULL, kind TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, revoked INTEGER NOT NULL)",
            "CREATE INDEX sessions_user ON sessions (user_id)",
            "CREATE TABLE nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)",
            "CREATE TABLE device_grants (code_hash BLOB PRIMARY KEY, user_code TEXT NOT NULL UNIQUE, signing_key BLOB NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, user_id TEXT, status TEXT NOT NULL, last_poll INTEGER NOT NULL)",
            "CREATE TABLE oidc_flows (state TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, purpose TEXT NOT NULL, user_code TEXT, created INTEGER NOT NULL, user_id TEXT, approval TEXT, app_challenge TEXT, app_redirect TEXT, app_state TEXT)",
            "CREATE TABLE web_logins (cookie_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL)",
            "CREATE TABLE app_logins (code_hash BLOB PRIMARY KEY, challenge TEXT NOT NULL, user_id TEXT NOT NULL, expires INTEGER NOT NULL)",
            "CREATE TABLE passkeys (credential_id BLOB PRIMARY KEY, user_id TEXT NOT NULL, static_state BLOB NOT NULL, dynamic_state BLOB NOT NULL, transports INTEGER NOT NULL, label TEXT NOT NULL, created INTEGER NOT NULL, last_used INTEGER)",
            "CREATE INDEX passkeys_user ON passkeys (user_id)",
            "CREATE TABLE recovery_codes (code_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL, created INTEGER NOT NULL, spent INTEGER)",
            "CREATE INDEX recovery_codes_user ON recovery_codes (user_id)",
            "CREATE TABLE account_events (user_id TEXT NOT NULL, seq INTEGER NOT NULL, event TEXT NOT NULL, PRIMARY KEY (user_id, seq))",
        ],
    ),
    (2, &[MAINTENANCE]),
    (
        3,
        &[
            "CREATE TABLE memberships (org TEXT PRIMARY KEY, name TEXT NOT NULL, member INTEGER NOT NULL, since INTEGER NOT NULL)",
        ],
    ),
    // A column for the ML-DSA-65 half of a hybrid session key of earlier
    // builds, which version 11 drops again.
    (10, &["ALTER TABLE sessions ADD COLUMN ml_dsa_key BLOB"]),
    // Session keys are composite public keys held whole in `signing_key`.
    (11, &["ALTER TABLE sessions DROP COLUMN ml_dsa_key"]),
    // Whether the account refuses sign-ins with its classic passkeys.
    (
        12,
        &["ALTER TABLE users ADD COLUMN refuse_classic INTEGER NOT NULL DEFAULT 0"],
    ),
    // When a session last made a request, and the sign-in route that
    // created it.
    (
        13,
        &[
            "ALTER TABLE sessions ADD COLUMN last_used INTEGER",
            "ALTER TABLE sessions ADD COLUMN source TEXT",
        ],
    ),
];

/// Applies the versions of `schema` the database has not run yet, each in
/// one transaction.
///
/// # Errors
///
/// Fails when a statement fails; the failing version is rolled back.
pub fn apply<C: Connection>(database: &Database<C>, schema: &[Version]) -> anyhow::Result<()> {
    database.run(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied INTEGER NOT NULL)",
        &[],
    )?;
    for (version, statements) in schema {
        if database.exists(
            "SELECT 1 AS present FROM schema_migrations WHERE version = $1",
            params![*version],
        )? {
            continue;
        }
        database
            .transaction(|| {
                for statement in *statements {
                    database.run(statement, &[])?;
                }
                database.run(
                    "INSERT INTO schema_migrations (version, applied) VALUES ($1, 0)",
                    params![*version],
                )?;
                Ok::<_, pasejo_server_core::storage::StorageError>(())
            })
            .map_err(|error| anyhow::anyhow!(error))?;
    }
    Ok(())
}
