<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# pasejo hosted server design

Status: draft, 2026-11-29; nothing is implemented. Cloudflare facts carry a reference such as [F3] into [Platform facts](#platform-facts), which names the page each was read from on 2026-11-29; facts marked unverified need checking before an implementation relies on them.

## Summary

metio runs `pasejo-server` as a paid service for people and organizations that do not run their own server. People register themselves with a passkey, organizations pay a subscription per seat, and the service runs first on Cloudflare Workers and later inside metio.cloud. The server stays AGPL-3.0-or-later, and the hosted build is published from this repository like the self-hosted one.

Seven decisions shape the design:

1. **One Durable Object per organization.** Each organization's membership log, stores, objects, wrappings, audit chain and pending-action inputs live in the SQLite database of one Durable Object, which runs the organization half of the API next to its data. Appends and commits stay one synchronous transaction, the replayed log stays in that object's memory, and `conflict` keeps its meaning. D1 holds only a small global directory, and R2 holds backups and exports.
2. **One Durable Object per account.** A person's passkeys, sessions, request nonces, recovery codes and sign-in flows live in an account object, so no global table takes a write per request.
3. **A storage trait with two backends.** The self-hosted server keeps axum and sqlx. The protocol rules move into a crate without I/O that compiles to `wasm32-unknown-unknown`, and storage moves behind traits with a sqlx backend and a Durable Object backend.
4. **Passkeys replace the identity provider's step only.** The three browser flows that exist today (device grant, app PKCE, console cookie) keep their wire protocol; a WebAuthn ceremony on the server's own page stands where the OIDC redirect stood. Clients, the Android app and the console's protocol code do not change.
5. **Signing in never restores keys.** Account recovery (a second passkey or a recovery code) gives back a session. Decrypting needs a device the organization approved, so the operator, who controls sign-in completely, still cannot read stores.
6. **Signing up is buying, and a lapsed subscription winds down in stages.** There is no free tier and no trial. A lapsed organization is read-only for seven days, then disabled except for its data export, and deleted after thirty days.
7. **Passkeys and plans land in the self-hosted server first.** The same server with passkeys and plans is what metio.cloud runs later on PostgreSQL. The Workers backend is the only Cloudflare-specific part.

## Platform facts

Read on 2026-11-29. "dateModified" is the date in the page's metadata.

| # | Fact | Source |
|---|---|---|
| F1 | Workers CPU time per request: 10 ms on Free; 30 s by default on Paid, configurable to 5 min. Memory: 128 MB per isolate on both plans. | <https://developers.cloudflare.com/workers/platform/limits/> (dateModified 2026-11-25) |
| F2 | Request body size depends on the zone's plan: 100 MB on Free and Pro, 200 MB on Business, up to 5 GB on Enterprise. | same page |
| F3 | Subrequests per invocation: 50 on Free, 10,000 on Paid. Six simultaneous outgoing connections per request. | same page |
| F4 | Cron Triggers per account: 5 on Free, 1,000 on Paid. Cron Triggers and Durable Object alarms have a 15-minute wall-time limit. Cron CPU on Paid: 30 s by default up to 5 min for intervals under an hour, 15 min for an hour or more. | same page |
| F5 | Cron Triggers use five-field expressions in UTC, down to every minute. Changes take up to 15 minutes to propagate, and runs can be missed until then. The page says nothing about at-least-once delivery or overlapping runs (unverified). | <https://developers.cloudflare.com/workers/configuration/cron-triggers/> (dateModified 2026-11-18) |
| F6 | Rust runs as `wasm32-unknown-unknown` through `workers-rs` and `worker-build`; async works through `spawn_local`. Tokio and other threaded runtimes are unsupported. The `http` feature uses `http` crate types so that axum can be used directly. A panic aborts the instance unless `worker-build --panic-unwind` (nightly) is used. | <https://developers.cloudflare.com/workers/languages/rust/> (dateModified 2026-11-27); <https://github.com/cloudflare/workers-rs> README |
| F7 | `worker` 0.9.0 (source read locally): `SqlStorage::exec` is synchronous; `Storage::transaction` takes an async closure and there is no `transactionSync` wrapper; `Storage::set_alarm` and `DurableObject::alarm` exist; R2 puts take `only_if(Conditional)`; D1 has `batch`; `RateLimiter`, `AnalyticsEngineDataset`, `send::SendFuture` and TCP `Socket` exist; the crate requires Rust 1.91. | crates.io `worker-0.9.0/src/{sql,durable,d1/mod,r2/builder,send}.rs` |
| F8 | Workers open outbound TCP with `connect()`; Cloudflare IP ranges, private addresses and port 25 are blocked. That page does not mention Rust. | <https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/> (dateModified 2026-11-19) |
| F9 | D1: 10 GB per database on Paid, 500 MB on Free; 1,000,000 databases per Paid account; 1,000 queries per invocation on Paid, 50 on Free; 2 MB per row or BLOB; 100 bound parameters; each database is single-threaded and runs queries one at a time, about 1,000 queries per second at 1 ms each. | <https://developers.cloudflare.com/d1/platform/limits/> (dateModified 2026-11-20) |
| F10 | D1 runs in auto-commit; a `batch()` is one SQL transaction and rolls back as a whole when a statement fails. The current pages do not say whether `BEGIN TRANSACTION` works; a Cloudflare blog post of 2022-09-27 says it returns an error (unverified for today). | <https://developers.cloudflare.com/d1/worker-api/d1-database/> (dateModified 2026-06-22); <https://blog.cloudflare.com/whats-new-with-d1/> |
| F11 | D1 read replicas receive changes asynchronously; the Sessions API gives sequential consistency within a session through bookmarks; writes always go to the primary. | <https://developers.cloudflare.com/d1/best-practices/read-replication/> (dateModified 2026-08-10) |
| F12 | SQLite-backed Durable Objects: 10 GB per object on Paid (the Free figure is given as both 5 GB and 1 GB on the same page, unverified); 8 MB per row or BLOB; 100 KB per statement; CPU 30 s per request by default, up to 5 min; soft limit of 1,000 requests per second per object. | <https://developers.cloudflare.com/durable-objects/platform/limits/> (dateModified 2026-11-13) |
| F13 | Durable Objects are single-threaded and cooperatively multitasked; each has a globally unique identity. | <https://developers.cloudflare.com/durable-objects/concepts/what-are-durable-objects/> (dateModified 2026-11-21) |
| F14 | Writes with no intervening `await` are submitted atomically; `transactionSync` rolls back when its callback throws; point-in-time recovery reaches 30 days back. | <https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/> (dateModified 2026-09-21) |
| F15 | Input gates block new events during synchronous execution; `fetch()` or an R2 write lets other requests interleave. `blockConcurrencyWhile` is meant for initialization. | <https://developers.cloudflare.com/durable-objects/best-practices/rules-of-durable-objects/> (dateModified 2026-11-28) |
| F16 | One alarm per object at a time, executed at least once, retried with exponential backoff from 2 s, at most 6 retries. | <https://developers.cloudflare.com/durable-objects/api/alarms/> (dateModified 2026-11-18) |
| F17 | Durable Objects can be restricted to the jurisdictions `eu`, `us` or `fedramp`; location hints are best effort. | <https://developers.cloudflare.com/durable-objects/reference/data-location/> (dateModified 2026-06-26) |
| F18 | SQLite storage pricing on Paid: 5 GB-month included, then $0.20 per GB-month; 50 million rows written included, then $1.00 per million; 1 million requests included, then $0.15 per million. | <https://developers.cloudflare.com/durable-objects/platform/pricing/> (dateModified 2026-11-13) |
| F19 | Serialized Workers RPC arguments and results are capped at 32 MiB. The page does not say whether a stub's `fetch` with a streaming body escapes that cap (unverified). | <https://developers.cloudflare.com/workers/runtime-apis/rpc/> (dateModified 2026-10-12) |
| F20 | R2: objects up to about 5 TiB, single-part uploads up to 5 GiB; one write per second to the same key, more returns 429; writes are strongly consistent; a put with `onlyIf` (`etagMatches`, `etagDoesNotMatch`, `uploadedBefore`, `uploadedAfter`) returns `null` when the condition fails. Create-only puts with `If-None-Match: *` are not confirmed (unverified). | <https://developers.cloudflare.com/r2/platform/limits/> (dateModified 2026-10-30); <https://developers.cloudflare.com/r2/api/workers/workers-api-reference/> (dateModified 2026-11-04) |
| F21 | Static assets are uploaded from a directory and served through a binding; `run_worker_first` runs the Worker first for all or for listed routes. That page names no per-file size or file count limits and no `_headers` file (unverified). | <https://developers.cloudflare.com/workers/static-assets/> (dateModified 2026-11-28) |
| F22 | The Rate Limiting binding counts per Cloudflare location over 10 or 60 seconds; counts are eventually consistent and approximate. Cloudflare advises keys such as user or tenant identifiers over IP addresses. | <https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/> (dateModified 2026-11-12) |
| F23 | Turnstile has a Free plan (up to 20 widgets); tokens are validated at `https://challenges.cloudflare.com/turnstile/v0/siteverify`, are single-use and valid for 300 s. | <https://developers.cloudflare.com/turnstile/plans/> (dateModified 2026-08-14); <https://developers.cloudflare.com/turnstile/get-started/server-side-validation/> (dateModified 2026-11-16) |
| F24 | Workers Analytics Engine writes data points from Workers and queries them with SQL. Retention and per-invocation limits are not on that page (unverified). | <https://developers.cloudflare.com/analytics/analytics-engine/> (dateModified 2026-04-23) |
| F25 | Worker secrets are set with `wrangler secret put`, read through `env`, and hidden in Wrangler and the dashboard once set. | <https://developers.cloudflare.com/workers/configuration/secrets/> (dateModified 2026-11-21) |

Compile checks, run on 2026-11-29 with rustc 1.100.0 and `cargo build --target wasm32-unknown-unknown`. They build libraries only; nothing was linked into a Worker or run in workerd.

| Crate | Result |
|---|---|
| `pasejo-protocol` with `default-features = false` (as the server uses it) | builds once `getrandom` 0.2 gets its `js` feature; fails without it |
| `webauthn-rs-core` 0.6.2 | builds with `getrandom` 0.4 `wasm_js`, the `getrandom_backend="wasm_js"` cfg and `uuid`'s `js` feature; no OpenSSL or ring in its tree |
| `webauthn_rp` 0.3.0 | builds with `getrandom` 0.3 `wasm_js` and the same cfg |
| `axum` 0.8 without default features (`json`, `query`) | builds |
| `rust-embed` 8.7, `argon2` 0.5 | build |
| `reqwest` 0.12 with `rustls-tls` | builds (its wasm backend); whether it works inside workerd is unverified |
| `tokio` with `rt-multi-thread` and `net` | fails in mio |
| `sqlx` 0.8 with `any`, `sqlite`, `runtime-tokio` | fails in mio |
| `jsonwebtoken` 9 | fails in ring's build script |

## Storage mapping

### Recommendation

Each organization gets one SQLite-backed Durable Object, named by the organization identifier, in the `eu` jurisdiction [F17]. It holds every row the self-hosted schema keys by organization or store, objects included, and it runs the handlers of `/v1/orgs/{org}/…` itself. Each account gets one Durable Object for sign-in state. D1 holds a global directory, and R2 holds backups and exports.

| Data (self-hosted table) | Hosted home | Why |
|---|---|---|
| `log_entries`, `proposals` | organization object | an append replays against the in-memory log and inserts in one synchronous section |
| `stores`, `index_versions`, `objects`, `wrappings`, `chain_links` | organization object | a commit moves the version and writes its objects in one synchronous section; objects are at most 1 MiB, under the 8 MB row limit [F12] |
| `enrollments`, `join_requests`, `reviews`, `scim_*`, `sink_positions` | organization object | inputs of pending actions and reviews, read with the log |
| `audit_events`, `audit_heads`, `checkpoints` for an organization's chain | organization object | the chain is already per organization (`audit::chain(Some(org))`), so its head never leaves the object |
| `users` (the person), passkey credentials, recovery codes | account object | read and written only when that person signs in or manages the account |
| `sessions`, `nonces`, `device_grants`, `oidc_flows`, `web_logins`, `app_logins` | account object | every authenticated request checks a session and stores a nonce; spreading that over account objects keeps it off any shared database |
| sign-in and refusal events of the server chain | account object (one chain per account) and an operator object | see [Server audit chain](#server-audit-chain) |
| organization → name and creator, subscriptions, invites by token hash, sign-up counters | D1 | global lookups at low write rates |
| nightly snapshots, customer exports | R2 | large, written once, read rarely |

### Durable Objects compared with D1

**Atomic appends.** `LogCache::append` today replays the entry against the cached log and inserts it, and the primary key `(org, seq)` turns a race into `conflict`. Inside an organization object the replayed `OrgLog` is held in memory by the only instance there is [F13], the replay and the insert run without an `await`, and the input gate keeps other requests out [F14, F15]. No other process can have appended first, so the "refresh when the stored head moves" logic becomes unnecessary, and a client that sends a stale `seq` still gets `409 conflict` because the in-memory log rejects it with `WrongSequence`. With D1, each Worker isolate would have to read the log tail on every request to know the head, and the replay would run in an isolate that cannot hold the database's write lock: D1 offers `batch()` as its unit of atomicity and no interactive transaction [F10].

**The commit's compare-and-set.** A commit checks the version, writes objects, prunes old versions and moves `stores.version`. Inside the object that is one synchronous sequence of `exec` calls [F7], atomic under [F14]. In D1 the same commit would be one `batch()` whose later statements cannot depend on whether the `UPDATE … WHERE version = $5` matched, so every insert would need its own guard subquery.

**Reads.** An organization object serializes its requests. The soft limit of 1,000 requests per second per object [F12] lies far above what one organization's people, CI jobs and bridges send; the busiest expected client is a bridge serving external-secrets-operator on refresh intervals. A single D1 database for all organizations runs one query at a time [F9], and its read replicas are only sequentially consistent within a session carrying bookmarks [F11]. Clients pin index versions and treat an older index as a rollback, so a lagging replica would raise false alarms unless the hosted server threaded bookmarks through every client.

**Size.** An organization object holds up to 10 GB on Paid [F12]. A secret object is padded to 1 KiB and the server keeps ten versions, so 10,000 secrets with full history take roughly 110 MB plus index versions and audit events. Audit retention is the largest consumer and is a plan limit.

**Costs of the choice.** Listing across organizations needs the D1 directory, because no query spans objects. `orgs_of` in `api/orgs.rs` iterates every organization today and has to read the account's organization list instead. An object lives near where it was first requested [F17], so members on another continent pay the round trip. Each organization request crosses two objects (account, then organization), which needs measuring in phase 4.

**Objects in R2.** Keeping secret objects in R2 might cut storage cost (SQLite storage costs $0.20 per GB-month [F18]; R2's price was not read here), but an R2 write opens the input gate [F15], so a commit would no longer be one synchronous section; objects would have to be written to content-addressed keys before the transaction and garbage-collected after a lost race. At the sizes above the saving is small, so objects stay in SQLite, and R2 for objects is an optimization to revisit if organizations grow past a few hundred megabytes.

### Server audit chain

The self-hosted server keeps one server chain for events outside any organization: sign-ins, refusals for unknown organizations, break-glass use. A single object holding it would take a write for every sign-in of every customer and every refused request on the internet. The hosted server splits it: sign-in events go to a chain per account, held in the account object with its own checkpoints, and refusals that name no account or organization are counted in metrics and sampled into an operator chain. This changes `design/server.md`'s server chain for the hosted deployment and is an open question.

## Code structure

### Crates

| Crate | License | Contents |
|---|---|---|
| `pasejo-server-core` (new) | AGPL-3.0-or-later | the server's rules without I/O: request validation, commit and wrapping checks, enrollment rules, pending-action computation, audit hashing and checkpoint payloads, request-proof verification, plan enforcement, error mapping; the storage traits; compiles to `wasm32-unknown-unknown` in CI |
| `pasejo-server` | AGPL-3.0-or-later | axum handlers, the sqlx backend, OIDC, SCIM, break-glass, the binary |
| `pasejo-server-workers` (new, `publish = false`) | AGPL-3.0-or-later | the front Worker, the account and organization Durable Objects, the D1 directory, alarms and the cron handler, built with `worker-build` |

`pasejo-protocol` stays 0BSD and needs only `getrandom`'s `js` feature enabled by the Workers crate; it builds for wasm32 with that feature (compile checks above).

### Storage traits

Storage is shaped by the atomic units the server needs, so each backend can make each call one transaction:

- `OrgStorage`: `log_since`, `append_log` (fails with `Conflict` when the sequence number is taken), proposals, enrollments and join requests, `store`, `index`, `lookup`, `objects`, `commit(CommitPlan)` (fails with `Conflict` on a moved version), wrappings and chain links, `record_audit`, checkpoints, reviews, SCIM resources, sink positions, `size`.
- `AccountStorage`: the user record, passkey credentials, recovery codes, sessions, nonces, device grants, browser flows and logins.
- `Directory`: organizations, the organizations of an account, subscriptions, invites.

The traits use `async fn` without a `Send` bound on their futures, because futures over JavaScript values are not `Send`; the self-hosted backend's futures are `Send` anyway, and workers-rs offers `send::SendFuture` where axum asks for `Send` [F7]. The Durable Object backend answers from synchronous `exec` calls and returns ready futures, which is what keeps a commit free of `await` points [F14].

### HTTP layer

The handlers stay axum handlers, which compile for wasm32 and run under workers-rs's `http` feature [F6]. The router splits in two:

- The **front router** runs in the stateless Worker: `/v1/server`, `/v1/auth/*`, `/v1/me`, `/v1/account/*`, the sign-in pages under `/auth/*` and the console. For `/v1/orgs/{org}/…` it asks the account object to check session, nonce and proof, then forwards the request with the resolved actor (user, device key, session kind) to the organization object. The forwarded actor is trusted because a Durable Object is reachable only through its binding, which the pages read here do not state outright (unverified).
- The **organization router** runs inside the organization object over its local storage.

The self-hosted binary mounts both routers in one process over the sqlx backend, as today. Client addresses come from `ConnectInfo` and `net.rs`'s trusted proxies there, and from the `CF-Connecting-IP` header in the Worker (header name unverified).

### Modules that move

From `crates/pasejo-server/src`:

| Module | Moves to core | Stays behind or is replaced |
|---|---|---|
| `error.rs`, `time.rs`, `clock.rs` | all | none |
| `actions.rs` | the computation of pending actions over log, enrollments, join requests and SCIM state | its four queries become `OrgStorage` calls |
| `audit.rs` | `AuditEvent`, hashing, checkpoint payloads and verification, retention cut | its 20 queries; `webhook_loop` (tokio) becomes an alarm task |
| `api/stores.rs` | commit, wrapping, epoch and offline-read validation, rotation lists | its 24 queries |
| `api/orgs.rs` | genesis and enrollment rules, proposal co-signing | its 19 queries; `orgs_of` reads the directory |
| `api/reviews.rs` | decision rules | its 4 queries |
| `auth/mod.rs` | `SessionKind`, the proof string, `check_claim` | session and nonce queries |
| `auth/flows.rs` | user codes, PKCE checks, `unreserved`, approval rules | its 24 queries; OIDC redirects stay self-hosted |
| `state.rs` | `ServerKeys::derive`, the replay half of `LogCache` | `RateLimiter` and `Metrics` (in-memory) become the Rate Limiting binding and Analytics Engine in the Worker [F22, F24]; `LogCache` disappears inside the object |
| `html.rs` | page rendering | none |
| `scim.rs`, `oidc.rs`, `jwt.rs`, `auth/break_glass.rs`, `totp.rs`, `config.rs`, `main.rs`, `db.rs`, `console.rs`, `net.rs` | none in the first steps | self-hosted only; the Workers build reads its settings from bindings and secrets [F25] |

### What blocks wasm32 today

| Dependency | Used in | wasm32 |
|---|---|---|
| `tokio` (`rt-multi-thread`, `net`, `signal`, `fs`, `time`) | `main.rs` (serve, signals), `app.rs` (`spawn_background`), `audit.rs` (webhook loop), `state.rs` (`tokio::sync` locks) | fails with `net` (compile check); workers-rs runs futures with `spawn_local` [F6] |
| `sqlx` with `runtime-tokio` | `db.rs` and the 146 `sqlx::query` calls across 13 modules | fails (compile check); Workers have TCP sockets [F8], but sqlx's runtime needs tokio |
| `axum-server` with `tls-rustls` | `main.rs` | depends on tokio's network stack (inferred, not compiled); the Worker receives requests with TLS already removed |
| `reqwest` | `oidc.rs`, `jwt.rs`, `state.rs`, the audit webhook | builds for wasm32, untested in workerd; the Workers build uses `worker::Fetch` |
| `jsonwebtoken` 9 | `jwt.rs`, `oidc.rs` | fails in ring (compile check); the hosted service has no OIDC and no workload JWTs in its first phases |
| `rust-embed` | `console.rs` | builds; the Workers build serves the console as static assets instead |
| `argon2` | `auth/break_glass.rs` | builds; break-glass has no hosted equivalent |
| `tracing-subscriber`, `clap`, `toml` | `main.rs`, `config.rs` | not checked; self-hosted only |
| `getrandom` 0.2 | `pasejo-protocol`, `pasejo-server-core` (through `rand`) | builds once its `js` feature is enabled for `wasm32-unknown-unknown` only |
| `std::time::SystemTime` | `clock.rs` (`Clock::now`) | compiles, but panics at runtime on `wasm32-unknown-unknown`; the Workers backend supplies the time through the clock instead (`Date.now()` in workerd) |

## Passkey sign-up and sign-in

### Accounts and organizations

An account is a person: one `users` row with the issuer `urn:pasejo:passkey` and the account identifier as subject, a display name and one or more passkeys. The service collects no email address. Using the existing `(issuer, subject)` pair lets `users::sign_in` and everything downstream treat passkey accounts like OIDC users. An organization is what a subscription pays for, created by an account through the existing `POST /v1/orgs` with a genesis envelope; a person using pasejo alone creates an organization of one. Machine users stay organization-scoped as today.

### Registration

1. The sign-up page (`/auth/signup`) asks for a display name and runs a Turnstile challenge, which the Worker validates at `siteverify` [F23].
2. The server creates a fresh account identifier and returns WebAuthn creation options: relying party identifier the service's domain, `user.id` the 16 identifier bytes, a 32-byte challenge, `residentKey: required`, `userVerification: required`, algorithms ES256, EdDSA and RS256, `attestation: none`.
3. The page calls `navigator.credentials.create` from a same-origin module, so the console's CSP holds.
4. The account object verifies the response (origin, relying party hash, challenge, UV and UP flags) with a WebAuthn crate that builds for wasm32 (`webauthn-rs-core` and `webauthn_rp` both build; compile checks above), stores the credential identifier, COSE public key, sign count, backup flags, transports and a label, and records `account.create` in the account's chain.
5. The page shows ten recovery codes once and asks the person to add a second passkey.

Recovery codes carry 128 random bits each, so a SHA-256 hash is a safe stored form and no memory-hard hash has to run inside a 128 MB isolate [F1].

### Sign-in

Sign-in uses discoverable credentials, so the page asks for no user name. The challenge is an HMAC over a random value and an expiry under a key derived from the master key, so issuing one writes nothing. The assertion's `userHandle` names the account, the account object verifies the signature against the stored credential, requires UV, records the challenge as spent for its lifetime and updates the sign count when the authenticator keeps one (synced passkeys report 0).

### From passkey to session

A successful passkey ceremony ends where `finish_callback` in `auth/flows.rs` ends today: a browser that is authenticated as a user. The three flows continue unchanged from there:

- **CLI.** `pasejo server login` registers its keys at `POST /v1/auth/device` and prints the verification URL. The page at `/auth/verify` runs the passkey ceremony, then shows the device label and fingerprint for approval, and `POST /v1/auth/token` returns the session bound to the device key.
- **Apps.** `/auth/app/start` runs the passkey ceremony in the system browser and redirects with the single-use code; `POST /v1/auth/app` is unchanged. Passkeys inside an Android Custom Tab depend on the browser and the person's passkey provider (unverified).
- **Console.** The passkey ceremony sets the single-purpose cookie that `POST /v1/auth/web` exchanges for a session bound to the browser's device key.

`GET /v1/server` gains `passkeys: true` beside `oidc`, so the CLI and the console can name the sign-in method. Sessions, request proofs and lifetimes stay as `design/server.md` describes them.

### Device enrollment and invitations

Enrollment is unchanged: a signed-in device is pending until an admin, an approver or another device of the same person signs `device.add`, with fingerprint comparison in `manual` mode. The founder's first device is in the genesis entry.

Without SCIM, people join through invitations. An organization admin creates an invitation in the console or with `pasejo org invite`, and the server stores its hash in the organization object and the directory, with an expiry of seven days and one use. The invitation link carries the server URL, the organization identifier and the genesis fingerprint, so `pasejo org join URL ORG --fingerprint F` can be pasted from it. Redeeming it after sign-in creates a join request, which surfaces as the existing `join-member` action. The seat check runs at redemption and again at the `member.role` append.

### Account recovery

Recovery restores sign-in and nothing more:

- **Second passkey.** The sign-up page and the account page ask for one; a synced passkey plus a hardware key covers the loss of a phone and the loss of a provider account.
- **Recovery code.** A recovery code signs the person in once, is spent, forces registration of a new passkey and records `account.recover` in the account's chain.
- **No email reset.** Whoever controls the mailbox, and the operator who sends the mail, could otherwise take over sign-in.

Keys need their own recovery, because a recovered account still has to get a device approved. Two mechanisms exist in the protocol already:

- the organization's **recovery recipient** (`recovery.set`), whose offline identity `pasejo org recover` uses to export every store as a file store;
- a **paper device**: a device key pair generated offline, enrolled as a device of the founder and printed. After an account recovery it signs in with its key file and approves the person's new device, since a device of the same user may add another.

The sign-up flow for an organization of one walks through both. When the only admin loses every device and has neither, the organization's stores stay unreadable to everyone, the operator included.

### Coexistence with OIDC

Passkeys become a sign-in method of `pasejo-server` with a `[passkeys]` section: `enabled`, `rp_id`, `origins`, and `registration` (`anyone`, `invited` or `nobody`, default `nobody`). A self-hosted server may enable OIDC, passkeys or both; each user row belongs to one issuer, and linking an OIDC identity to a passkey account is left out. Organizations that need their identity provider keep it on a self-hosted server. Per-organization OIDC and SCIM on the hosted service are open questions.

## Subscriptions

An organization has a plan record in the directory: plan name, status (`active`, `past_due`, `lapsed`, `disabled`), seat limit, device limit per person, store limit, storage quota, audit retention days, period end, and the payment provider's customer and subscription identifiers. The provider's webhook updates the directory and pushes the record to the organization object, which enforces it without another hop and re-reads it from an alarm. The operator stores no payment data.

Seats are members with a role other than `none` who are not machine users, counted from the replayed log. Limits are checked where the server already decides:

| Request | Refused when |
|---|---|
| `POST /v1/orgs` | the account reached its organization limit, or no paid plan is available for it |
| invitation create and redeem, `member.role` granting membership | seats are full, or the subscription lapsed |
| `store.create` | the store limit is reached, or the subscription lapsed |
| `device.add` | the person's device limit is reached |
| commit | it adds identifiers that the store does not hold yet while the subscription is lapsed, or it would push the organization past its storage quota |

A refusal answers `402` with a new error code `plan_limit` in `pasejo-protocol`'s `ErrorCode`, which the CLI, the apps and the console translate into their eight languages.

An organization is created only after a completed checkout; there is no free tier and no trial. Its subscription moves through these states:

| State | Entered when | What works |
|---|---|---|
| `active` | the checkout completes or a payment succeeds | everything within the plan's limits |
| `past_due` | a renewal payment fails and the payment provider is still retrying | everything, so an expired card does not lock a team out on the first failed charge |
| `lapsed` | the provider cancels the subscription, or its retries run out | reads and protective writes only (below) |
| `disabled` | seven days after `lapsed` | sign-in and the data export only |
| deleted | thirty days after `lapsed` | nothing: the organization object, its directory rows and its R2 snapshots are removed |

A `lapsed` organization is read-only, except for writes that protect what it has:

- every read: log, keys, index, lookup, objects, audit, rotation lists, the recovery export and the data export;
- sign-in and `device.revoke`, so a lost phone can be locked out;
- member removal, `store.grant none`, epoch rotation and wrapping uploads, so revocation completes;
- checkpoint co-signatures and pending actions that need only these.

New members, devices, stores and secrets are refused, and so are commits that change a secret. HOTP codes need a commit that advances the counter, so they stop with the rest. A `disabled` organization refuses every request except sign-in and the data export, which still needs an approved device to decrypt. A payment in either state returns the organization to `active`; after deletion nothing can be restored.

## Operations

### Background tasks

`app::maintain` runs every 60 seconds in the self-hosted server: checkpoints, expiry pruning and audit retention, plus the webhook sink loop. In the hosted service:

- **Organization alarm.** Each organization object keeps one alarm [F16] set to its earliest due task: the hourly checkpoint when events occurred (the every-1,000-events checkpoint stays inline in `record_audit`), retention pruning, expiry of invitations and proposals, the audit webhook sink with backoff, the nightly snapshot to R2, and re-reading the plan. Alarms retry at most six times [F16], so the handler catches its own errors and sets the next alarm itself.
- **Account alarm.** Prunes sessions, nonces, grants and browser flows.
- **Cron trigger.** A daily trigger [F4, F5] reconciles subscriptions with the payment provider, deletes abandoned sign-ups from the directory, and touches organization objects in batches below the subrequest limit [F3] so that an object whose alarm chain broke is rescheduled.

### Console

The console's files are served as Workers static assets [F21], with `run_worker_first` on `/console/*` so the Worker sets the CSP, `Cross-Origin-Opener-Policy` and `Referrer-Policy` headers itself, since `_headers` support was not confirmed. The files are the same ES modules the self-hosted server embeds. The break-glass page is left out.

### Metrics and logs

The in-memory Prometheus counters become Analytics Engine data points [F24] written by the Worker and the objects: requests by status, refusals by code, commits, object reads, audit events and plan refusals, keyed by organization identifier. The rule that logs never contain tokens, ciphertexts or proofs carries over to Workers logs.

### Abuse limits

- Turnstile on sign-up and on recovery-code sign-in [F23].
- The Rate Limiting binding on sign-up, sign-in and invitation redemption [F22]. Unauthenticated endpoints have only the address to key on, and the binding's counts are approximate and per location, so these limits slow abuse and guarantee nothing.
- A small organization limit per account, and no organization without a completed checkout. An account without an organization holds only its passkeys and sessions.
- Storage quotas from the object's database size (`SqlStorage::database_size` [F7]) and a hosted commit body limit of 16 MiB, below the 32 MiB RPC cap the forwarded request has to fit [F19]. Clients do not split commits today, so `store migrate --to-remote` of a large store would need splitting.

### Backups and export

- **Point-in-time recovery.** Durable Objects restore up to 30 days back [F14]. Restoring an organization backwards makes clients refuse its index as a rollback, so a restore is an incident that the organization has to hear about.
- **Snapshots.** The organization alarm writes a nightly snapshot of the organization's rows to R2 under a key per organization and day, kept for 30 days. Snapshots hold what the object holds: ciphertext and metadata. R2 jurisdiction restrictions were not read here (unverified).
- **Customer export.** `GET /v1/orgs/{org}/export`, for organization admins, returns the same bundle: log entries, proposals, stores, index versions, objects, wrappings, chain links, audit events, checkpoints with the server's public key, and reviews. `pasejo-server import FILE` loads it into a self-hosted server, which serves the organization with the same genesis, so devices keep their keys and pins and only re-register the new server URL and its checkpoint key. `pasejo org recover` and `pasejo store decrypt` remain the exits to file stores. Both work in every subscription state.

### Source

The AGPL requires offering the source to users of the hosted server. `GET /v1/server` and the console footer name the commit the deployment was built from, and the Workers crate lives in this repository.

## Threat model compared with self-hosting

The operator still holds no key that decrypts a secret, a secret name or a store label. The table in `design/server.md` ([What the server learns](server.md#what-the-server-learns)) applies unchanged; the hosted service adds:

| Data | Seen by the operator |
|---|---|
| Display names | yes, as an identity provider would hold them |
| Passkey credential identifiers, public keys, sign counts, backup flags | yes |
| Sign-in times, client addresses, user agents | yes; the self-hosted audit records them too |
| Plan, seat counts, storage use | yes |
| Payment details | at the payment provider, linked to the organization identifier |

The Worker reads request bodies in the clear, so Cloudflare, which runs it, sees what the operator sees: tokens (useless without the device key that signs each request), request proofs, ciphertexts and metadata.

The difference that matters is sign-in. A self-hosted organization trusts its own identity provider; a hosted organization trusts the operator for sign-in, because the operator runs the passkey verification and can create sessions for anyone. A session alone reads nothing: manual device approval with fingerprint comparison stops a device the operator enrolls, as it stops one a compromised identity provider enrolls today. Under `automatic` approval an admin machine approves pending devices of members, which would hand the operator a full device; the CLI already warns about that setting, and whether the hosted service should refuse it is an open question.

The other server attacks keep their defenses: a forged log entry fails signature replay, keys the operator chose fail the commitments in the log, an index rollback fails the client's pin, a split view surfaces at the next interaction, and rewritten audit events contradict co-signed checkpoints. Denial of service, including a lapsed subscription, is answered by reads and exports that stay open.

## Phases

Each phase ships on its own and is tested before the next starts.

1. **Storage traits in the self-hosted server.** Create `pasejo-server-core`, move the pure rules, and put the sqlx code behind the traits. Tests: the existing integration suites pass unchanged on SQLite and PostgreSQL; unit tests for the moved rules; a CI step builds `pasejo-server-core` and `pasejo-protocol` for `wasm32-unknown-unknown`.
2. **Passkeys in the self-hosted server.** The `[passkeys]` section, registration, discoverable sign-in on the three browser pages, recovery codes, a second passkey, account chains. Tests: a software authenticator in `tests/common` that produces ES256 and EdDSA attestations and assertions, driving the device grant, the app flow and the console exchange; refusals for a wrong origin or relying party, missing UV, a replayed challenge, a spent recovery code and a foreign `userHandle`; `tests/cli.rs` signing the CLI in through passkeys; the console's Node suite for the page module.
3. **Plans and invitations in the self-hosted server.** Plan records set by configuration or an admin command, `plan_limit`, the lapsed rules, invitations. Tests: an integration test per row of the refusal table and per allowed lapsed operation, including an epoch rotation and a member removal in a lapsed organization, and the move from `lapsed` to `disabled` and to deletion against a test clock; language-suite gates for `plan_limit` in the CLI.
4. **Workers backend.** `pasejo-server-workers` with the front Worker, account and organization objects and the directory, run locally under `wrangler dev`. Tests: the client-against-server suites (`crates/pasejo-server/tests/client.rs`, `cli.rs`, `mobile.rs`) parameterized by base URL and run against the local Worker; concurrent appends and commits to one organization answering exactly one success and `conflict` for the rest; latency of the two-object hop measured on a staging deployment.
5. **Export and import.** The export endpoint and `pasejo-server import`. Tests: a round trip from the self-hosted server and from the local Worker into SQLite, after which a client with the old pins reads every store and verifies the audit chain.
6. **Operations.** Alarms, the cron watchdog, R2 snapshots, Analytics Engine, Turnstile and rate limits, a staging deployment, and a restore drill from PITR and from a snapshot. Tests: alarm tasks against a test clock in the core crate; a staging restore exercise written down as a runbook.
7. **Billing and private beta.** Paddle's checkout, customer portal and webhooks, sign-up open to invited testers. Tests: webhook signature verification and state transitions against the provider's recorded fixtures; an end-to-end sign-up on staging.
8. **Later.** Machine users and the bridge on the hosted service, per-organization OIDC and SCIM, and the move into metio.cloud, where the self-hosted server with passkeys and plans runs on PostgreSQL and organizations move over through export and import.

## Decisions

Taken by the maintainer on 2026-11-29 and 2026-11-30.

- **Cloudflare first.** The hosted service starts on Workers, which is the cheaper and quicker start. metio.cloud is where people are pointed when they want to run their own server, and the hosted service moves onto metio.cloud later so that everything runs in one place.
- **pasejo.org, with the service at app.pasejo.org.** metio owns pasejo.org (bought 2026-11-29). The project site, with the open-source documentation, lives at pasejo.org and links to the hosted service and to metio.cloud for people who run their own server. The hosted service runs at app.pasejo.org, which is also the relying party identifier from the first passkey on; a page on pasejo.org therefore cannot request or use the service's passkeys. Session cookies are host-only on app.pasejo.org. Moving the service into metio.cloud then changes where app.pasejo.org points and nothing else, so passkeys and sign-ins carry over.
- **No free tier, no trial, no email.** Decided 2026-11-30. Signing up means buying a subscription, because metio cannot give the service away. The service collects no email address: invitations are links an admin passes on, and Paddle keeps the billing contacts.
- **Lapse in stages.** Decided 2026-11-30. A subscription lapses when Paddle cancels it or its payment retries run out; the organization is then read-only with protective writes, disabled except for the export after seven days, and deleted after thirty days (see [Subscriptions](#subscriptions)).
- **Invitations as designed, SSO self-hosted.** Decided 2026-11-30. Organizations that want their own identity provider run the self-hosted server; per-organization OIDC and SCIM on the hosted service stay a later phase.
- **Paddle as merchant of record.** Paddle sells the subscription, so VAT and sales tax worldwide, invoices, refunds and cancellations are its responsibility. The same choice covers metio.cloud and klimpi. The server keeps only the plan record above and reconciles it against Paddle's subscription state through webhooks and the daily trigger. Paddle's acceptable use policy (read 2026-11-29 at https://paddle.com/support/aup/, updated 2026-04-13) names neither password managers nor hosting; its item on software that improves a device's security is a restricted category, so Paddle's onboarding review has to confirm the hosted service.

## Open questions

1. **Sole-admin loss.** Whether losing every device without a recovery recipient or paper device is acceptable data loss, or whether the log should gain a recovery authority that can add a device, which is a protocol change.
2. **Automatic approval.** Whether the hosted service refuses `org.settings` with `device_approval: automatic`.
3. **Server audit chain.** Whether per-account chains plus a sampled operator chain may replace the single server chain on the hosted service, and how `pasejo audit verify` and the break-glass page treat that.
4. **Machines and the bridge.** Hosted organizations will want CI and Kubernetes access. That needs workload issuers per organization and JWT verification without ring, or a machine credential of its own.
5. **Per-organization OIDC and SCIM** for business plans.
6. **Jurisdiction.** Whether every object goes into the `eu` jurisdiction, and whether non-EU customers get a choice.
7. **Commit size.** Whether the hosted 16 MiB commit limit is acceptable, or clients learn to split commits.
8. **HOTP in lapsed organizations.** Whether a commit that only advances an HOTP counter counts as a protective write, so HOTP codes keep working while read-only.
