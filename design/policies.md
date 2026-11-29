<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# pasejo organization policies design

Status: draft, 2026-11-29; nothing is implemented. Statements about the current code name the file they were read from on 2026-11-29 at `aa9c11f` on `main`, and statements about the Android app name files in metio/pasejo-android read the same day.

## Summary

An organization's admins set policies in the membership log, and every client of the organization reads them from the log it has already verified and follows them. Policies cover how long a device stays unlocked, how a device's keys must be protected, the clipboard, export, offline reads, device approval and the oldest client allowed. Device management (MDM) can add a per-device layer, and the strictest value of all layers applies. Export controls, device posture and network restrictions later become further policy keys of the same mechanism.

Six decisions shape the design:

1. **A new log entry kind, `org.policy`.** Policies do not extend `org.settings`, because clients that predate them would silently drop them. An `org.policy` entry is a patch that sets and unsets named keys, signed and authorized like `org.settings`, including the second admin when `two_admin` is on.
2. **Replay never depends on a policy value.** Replay checks an `org.policy` entry's structure and its signers only. Whether a client understands a key, or whether a value parses, never changes whether an entry is accepted, so the Rust and JavaScript replays and every client version keep reaching the same verdict on the same log.
3. **Unknown keys fail closed.** Every key carries a scope. A client that meets a key of scope `client` it does not understand, or a value it cannot parse, refuses every action that releases a secret value and keeps working for names, administration and audit, telling the person which key needs a newer pasejo. Keys of scope `server` are enforced by the server alone, and clients that do not know them only display them.
4. **One pure `Policy` type and one merge function in `pasejo-protocol`.** `Policy::from_log` derives the organization's policy from a verified `OrgLog`, `Policy::merge` combines it with device and operator layers by taking the strictest value per key, and `Policy::decide` answers whether an action is allowed and, if not, which key and which layer forbid it. The CLI, the browser host, `pasejo-client`, `pasejo-mobile`, the bridge and the server call these functions; the console ports them to JavaScript and checks the port against shared vectors.
5. **Policies bind honest clients.** A client that decrypts a value can be modified to ignore any policy, and enforcing anything after decryption is a non-goal of [the server design](server.md#goals-and-non-goals). Each policy below states where the server can enforce it too and what a modified client can still do. The log makes every policy and every change visible to auditors.
6. **The server refuses what it cannot enforce or does not know.** The server, which replays with the same code, refuses to append an `org.policy` entry that sets a key it does not know or a value it cannot parse. An admin therefore cannot set a policy newer than the organization's server, and a server-scoped key is never left unenforced.

## Goals and non-goals

**Goals:**

- one place, the membership log, that says which policies an organization holds and since when;
- the same verdict on every client, derived by the same code from the same verified log;
- predictable behavior of clients that are older than a policy;
- per-device layers from device management that can only tighten the organization's policy;
- a denial that names the policy and who set it, in the person's language;
- an extension point that takes export controls, device posture and network restrictions without a new mechanism.

**Non-goals:**

- enforcement on a client that a person has modified or replaced;
- policies for file stores, which belong to no organization and have no log;
- per-store or per-team policies in the first set (an open question below);
- policies that change who may decrypt; grants and epochs keep deciding that.

## Current state

- **Settings.** `pasejo_protocol::log::Settings` holds `device_approval`, `two_admin`, `auto_join` and `offline_reads` (`crates/pasejo-protocol/src/log.rs`). Its serde derive carries no `deny_unknown_fields`, so a field added later is ignored by an older client. The console's port builds the settings object field by field (`settings()` in `crates/pasejo-server/web/js/log.js`) and drops unknown fields too.
- **Replacing settings.** `pasejo org settings` builds a complete `Settings` from the replayed state and the flags given, and appends it as `org.settings` (`settings()` in `src/commands/org.rs`). An older CLI that changed one flag would therefore write an entry without any field it does not know.
- **Unknown kinds.** `Body` is an internally tagged enum, so an entry of an unknown kind fails to deserialize and replay stops with `Rejection::Malformed`. The console's `BODIES` table answers the same `Malformed`.
- **Offline reads.** `OrgLog::offline_read_periods` derives the periods in which `offline_reads` held from the times of the genesis and `org.settings` entries; the server refuses offline-read reports outside them, `pasejo-mobile` clears the offline copy when the verified log turns the setting off (`crates/pasejo-mobile/src/device.rs`), and the console and `pasejo audit log` name the periods. This is the model the design generalizes.
- **Managed configuration on Android.** `app_restrictions.xml` declares `max_unlock_seconds` (integer, default 300) and `allow_copy` (bool, default true) next to four set-up keys; `ManagedConfig` (`app/src/main/kotlin/wtf/metio/pasejo/Managed.kt`) caps the unlock period to between 10 and 3600 seconds and hides the copy buttons when copying is forbidden. The clipboard is cleared after a fixed 45 seconds (`Clipboard.CLEAR_SECONDS` in `Ui.kt`).
- **CLI clipboard.** `clipboard_timeout` in the configuration defaults to 45 seconds (`DEFAULT_CLIPBOARD_TIMEOUT_SECONDS` in `src/models/configuration.rs`).
- **Audit.** The server records every append as `log.append` with the entry's kind as the detail (`append_entry` in `crates/pasejo-server/src/api/orgs.rs`), and proposals as `log.propose`.

## Policies in the log

### Rejected: extending `org.settings`

Adding fields to `Settings` would fail open twice. A client that predates a field ignores it, so it neither enforces the policy nor warns that it cannot; and an older CLI that changes any setting writes a complete `Settings` without the field, which erases the policy for every client. Both failures are silent. The existing fields stay in `org.settings`, because every released client understands them.

### The `org.policy` entry

```json
{"org": "<id>", "seq": 41, "prev": "<hash>", "time": 1764979200000, "author": "<device id>",
 "kind": "org.policy",
 "body": {"set": {"clipboard_allowed": {"scope": "client", "value": false},
                  "clipboard_clear_seconds": {"scope": "client", "value": 20}},
          "unset": ["export_allowed"]}}
```

- **Body.** `set` maps keys to a scope and a JSON value; `unset` lists keys that return to their default. A key appears at most once across both. An entry changes at least one key.
- **Keys.** 1 to 64 characters of `a-z`, `0-9` and `_`, starting with a letter. At most 64 keys per entry, and the encoded body stays under 16 KiB, so the entry stays far below the 16 KiB that KeyMint signs even with a co-signature (the envelope signs the payload's hash anyway, see [Signed envelopes](server.md#signed-envelopes)).
- **Scope.** `client` or `server`; defaults to `client` when left out. The scope is part of the signed entry, so a server cannot downgrade a client key to a server key.
- **Authors.** An admin; plus a second admin when `two_admin` holds before or after the entry, exactly as for `org.settings`. Two-admin entries go through the existing proposal flow (`POST /orgs/{org}/log/proposals`).
- **Replay.** `apply` in `log.rs` checks the body's structure, the key grammar, the limits and the signers, and folds the patch into `OrgState::policy`, a map from key to scope and raw JSON value. It never parses a value. A body that breaks the structure is `Rejection::Malformed`; an author without rights is `Unauthorized` or `SecondAdminRequired` as today.
- **Replay invariant.** No policy value changes the verdict on any entry. A policy that should keep a device out acts through the server's admission checks, the pending actions and the clients' own refusals (see [Key protection](#key-protection)), never through a replay rule, because a rule tied to a value would let two client versions disagree about the same log.

### Clients that predate `org.policy`

A release without `org.policy` stops replay at the first such entry with `Malformed` and shows its generic log error, so it fails closed for the whole organization: it reads nothing until it is upgraded. That is the correct direction, but the message does not tell the person what to do. The first phase therefore ships, before any client can write a policy, a distinct `Rejection::UnknownKind` that every client translates as "this organization uses a newer pasejo; upgrade", so releases from that phase on explain the failure.

### Clients that know `org.policy` but not a key

`Policy::from_log` sorts every key of `OrgState::policy` into one of three outcomes:

| Outcome | When | Effect |
|---|---|---|
| known | the client knows the key and its value parses | the value takes part in decisions |
| unsupported | scope `client`, and the key is unknown or its value does not parse | every action that releases a value is refused with this key named |
| server-only | scope `server`, and the key is unknown to the client | displayed in the policy views; no client effect |

Actions that release a value are reveal, copy, fill, export, `secret resolve`, `exec`, offline-copy writes and offline-copy reads. Listing names, administration, pending actions, audit, sign-out and reporting offline reads keep working, so admins and auditors on an older client can still see and fix the organization, and a person can still hand in their journal. A mobile device whose policy turns unsupported also stops extending its offline copy and refuses to read from it.

### Who may change a policy

- **Admins** author `org.policy` entries. Approvers, auditors and members cannot.
- **Second admin.** With `two_admin` on, every `org.policy` entry needs a second admin's co-signature, whether it tightens or loosens. A rule that only loosening needs two admins would require replay to compare values, which the replay invariant forbids; the CLI and the console can still say whether a change loosens, so the second admin sees it.
- **Server admission.** Besides replay, the server refuses to append an `org.policy` entry that sets a key it does not know or a value it cannot parse (`400` with code `rejected` and the key in the message), and an entry that conflicts with its operator layer (see [Layers and merge](#layers-and-merge)). It applies the same check when a proposal is created, so a second admin is never asked to co-sign an entry that cannot land.

### Signing and verification per client

Every client already replays the log through one implementation per language, and `org.policy` adds a `Body` variant there:

| Client | Replay | Policy derivation |
|---|---|---|
| CLI, browser host | `pasejo_protocol::log` through `pasejo-client`'s `org.rs` | `Policy::from_log` on the verified log, merged with the CLI's local layer |
| `pasejo-client` | incremental replay against the pinned genesis (`append_fresh` rebuilds an `org.policy` entry on `conflict` like any other) | exposes `OrgLog`; no policy logic of its own |
| `pasejo-mobile` | `pasejo-client` | `Policy::from_log` merged with the managed-configuration layer the app passes in; enforced inside `Device` |
| console | `log.js` | `policy.js`, a port of `Policy` checked against the vectors |
| bridge | `pasejo-client` | `Policy::from_log`, for `min_client_version` and unsupported keys |
| server | `pasejo_protocol::log` in `LogCache` (and the organization object of [the hosted design](hosted.md#code-structure)) | `Policy::from_log` for its own checks |

Writing follows `org settings`: the CLI's `pasejo org policy set KEY VALUE` and `pasejo org policy unset KEY` build a patch of only the keys named, so an older CLI never rewrites keys it does not know. The console offers the same form. Both refuse a key or value they do not know before signing.

## The Policy type

`pasejo-protocol` gains `policy.rs`, pure and without I/O like the rest of the crate, and therefore buildable for `wasm32-unknown-unknown` as [the hosted design](hosted.md#crates) requires:

```rust
pub struct Policy {
    pub unlock_max_seconds: Option<u32>,
    pub key_protection: KeyProtection,       // Any < Verified < Hardware
    pub clipboard_allowed: bool,
    pub clipboard_clear_seconds: Option<u32>,
    pub export_allowed: bool,
    pub offline_reads: bool,
    pub device_approval: ApprovalPolicy,     // Automatic < Manual < Compared
    pub min_client_version: Option<CalVer>,
    pub unsupported: BTreeSet<String>,
    pub server_only: BTreeMap<String, Value>,
    pub sources: BTreeMap<&'static str, Source>, // which layer set each key
}

pub enum Source { Organization { seq: u64, time: Millis, author: Id }, Device, Operator }

impl Policy {
    pub fn from_log(log: &OrgLog) -> Self;
    pub fn from_entries(map: &BTreeMap<String, (Scope, Value)>, source: Source) -> Self;
    pub fn merge(layers: &[Policy]) -> Self;
    pub fn decide(&self, action: Action, client: &ClientFacts) -> Result<(), Denial>;
}

pub enum Action { Reveal, Copy, Fill, Export, OfflineWrite, OfflineRead, Unlock { seconds: u32 }, Approve { compared: bool } }
pub struct ClientFacts { pub kind: ClientKind, pub version: CalVer, pub protection: Protection, pub machine: bool }
pub struct Denial { pub key: &'static str, pub reason: DenialReason, pub source: Source }
```

- `Policy::default()` is the policy of an organization without `org.policy` entries and reproduces today's behavior; every key defaults to its most permissive value.
- `from_log` reads `offline_reads` and `device_approval` from `OrgState::settings`, so the existing settings join the same decisions without moving on the wire.
- `decide` is the only place that turns a policy into a verdict. Clients map a `Denial` to their message; they never compare policy fields themselves.
- `ClientFacts::version` is `pasejo-protocol`'s own `CARGO_PKG_VERSION`, which `dev/set-version.sh` sets to the release's calendar version, so the CLI, the browser host, `pasejo-mobile` and the bridge report the version of the protocol code that evaluates the policy.
- `OrgLog::policy_history` returns every change with its time, author, co-signers, the keys set and unset, and whether it loosened or tightened each known key, for the audit views. It generalizes `offline_read_periods`, which stays as it is.

## The first policy set

Absent keys take the default in the table. "Machines" are devices of machine users, such as the bridge and CI installations of the CLI.

| Key | Values | Default | Applies to machines | Enforced by clients | Enforced by the server |
|---|---|---|---|---|---|
| `unlock_max_seconds` | 10 to 86400 | none | no | Android app, console | no |
| `key_protection` | `any`, `verified`, `hardware` | `any` | no | CLI, Android app, approving clients | admission of enrollments and `device.add`; pending actions |
| `clipboard_allowed` | bool | `true` | no | CLI, Android app | no |
| `clipboard_clear_seconds` | 5 to 3600 | none | no | CLI, Android app | no |
| `export_allowed` | bool | `true` | yes | CLI | no |
| `offline_reads` (in `org.settings`) | bool | `false` | yes | Android app | refuses offline-read reports outside the periods (exists) |
| `device_approval` (in `org.settings`) plus `approval_compare` | `automatic`, `manual`; bool | `manual`; `false` | not applicable | CLI, console | operator layer only |
| `min_client_version` | calendar version `YYYY.M.D` | none | yes | every Rust client; the console through the server | refuses requests from clients that declare an older version |

### Maximum unlock period

**Semantics.** An unlocked device holds unwrapped store keys in memory. `unlock_max_seconds` caps how long a device may hold them after the person last authenticated; when the period ends the keys are dropped and the next value needs a new authentication. A person may choose a shorter period.

**Enforcement.**

- **Android app.** `pasejo-mobile`'s `Device` drops its key rings when the merged cap ends, independently of the Kotlin timer, so a bug in the app's timer cannot extend it. The app's unlock choices come from `Policy::decide(Action::Unlock { seconds })`, which replaces `ManagedConfig.unlockSeconds`.
- **Console.** The console holds names keys only; it drops them after the cap and asks the browser key to unwrap again.
- **CLI.** Not applicable: each command decrypts and forgets, and the CLI holds no keys between commands. PIN and touch caches of age plugins are the plugin's own and outside pasejo's control.
- **Browser host.** Not applicable: it decrypts per request.
- **Bridge.** Exempt as a machine.

**Server.** Cannot enforce: unwrapping happens on the device.

**Bypass.** A modified app keeps keys as long as it likes. The cap protects a stolen, unlocked phone running the real app.

### Key protection

**Semantics.** `key_protection` sets the minimum protection of the age identity of every person's full device:

| Value | Accepted device protections |
|---|---|
| `any` | every protection |
| `verified` | `passphrase`, `sealed`, `hardware`: opening the identity needs the person each time an unlock starts (biometric or device credential, a passphrase, a hardware key's PIN or touch) |
| `hardware` | `hardware`: the identity cannot leave secure hardware and needs the person per unlock (the Android app's hardware tier, age-plugin-yubikey with a PIN or touch policy) |

A device declares its protection when it enrolls, as a new `protection` field of `DeviceRecord` (`file`, `passphrase`, `sealed`, `hardware`, `browser`, `machine`) that `device.add` carries in its signed body. The CLI derives it from the identity matching its recipient: a plugin recipient of a hardware plugin declares `hardware`, a passphrase-protected identity file `passphrase`, any other file `file`. The Android app declares its tier. Browser devices declare `browser` and are exempt, because they never receive a data key. Devices of machine users declare `machine`; the server sets it for machine sessions and refuses it from persons. Older releases ignore the field, as they ignore any unknown field of a device record, and records without it count as `file`. A value a release does not know reads as absent, the weakest protection.

**Enforcement.**

- **Server admission.** The server refuses enrollment requests and `device.add` appends of a person's full device whose declared protection falls short, with code `policy` naming `key_protection`. Replay itself does not check it (see [the replay invariant](#the-orgpolicy-entry)).
- **Approving clients.** The CLI and the console show the declared protection next to the fingerprint and refuse to sign `device.add` for a device that falls short.
- **Devices enrolled before a tightening.** `OrgState` plus the policy yield the set of active devices that fall short. The server adds them to `rotate-epoch` and lists them under a new pending action `replace-device`; clients running `wrap-keys` and `rotate-epoch` leave them out of new wrappings and epochs, which replay allows because `full` and `names_only` need only be subsets of the entitled devices. The device's own client refuses value actions with `key_protection` named, so the person sees why before the next epoch locks them out.
- **Machines.** Exempt; their keys are governed by the workload rules and the bridge's Kubernetes Secret.

**Bypass.** The declared protection is a claim. A modified client can declare `hardware` for a key held in a file, and a `age1yubikey1…` recipient proves nothing about where its key lives. Device posture (see [Extension points](#extension-points)) turns the claim into an attested fact.

### Clipboard

**Semantics.** `clipboard_allowed: false` removes every way of copying a secret value or a one-time code to the clipboard. `clipboard_clear_seconds` caps the time after which a copied value is cleared; a person's own setting may be shorter.

**Enforcement.**

- **CLI.** `secret show --clip` and `otp show --clip`, the two copy paths the CLI has, refuse with `clipboard_allowed` named; the effective `clipboard_timeout` is the smaller of the configuration's value and the cap. Both apply only to remote stores of the organization.
- **Android app.** Copy buttons stay hidden as `allow_copy` hides them today, and the screen says which policy hides them; `Clipboard.CLEAR_SECONDS` becomes the merged cap with 45 seconds as the default.
- **Browser extension and host.** The extension has no copy action and shows a one-time code only as text after a reveal, so nothing changes; the popup states the policy when it shows the code.
- **Console and bridge.** Not applicable: neither handles values.

**Server.** Cannot enforce.

**Bypass.** A modified client copies anyway, and `secret show` prints the value, which the person can copy from the terminal. The policy stops the convenient path and the clipboard managers that keep history.

### Export

**Semantics.** `export_allowed: false` refuses every command whose purpose is to write a remote store's values out in bulk.

**Enforcement.**

- **CLI.** `pasejo export bitwarden` and `pasejo store decrypt` refuse on remote stores of the organization. `pasejo org recover` is exempt: it needs the recovery identity, which the organization keeps offline, and is the exit when every device is lost. `secret grep`, `secret show`, `secret resolve` and `exec` are ordinary use and stay allowed.
- **Android app.** It offers no export of remote stores; any later "save as file store" action calls `decide(Action::Export)`.
- **Console, bridge, browser host.** No export path exists.

**Server.** Cannot enforce: an export is a fetch of every object, which `secret grep` also performs. The audit log shows the fetches either way.

**Bypass.** A client that can read one value can read them all; the policy removes the one-command path to a plaintext file.

### Offline reads

**Semantics.** Unchanged from [the server design](server.md#offline-reads): while `offline_reads` holds, devices may keep an offline copy of values they fetched and report reads from it later. It stays in `org.settings`; `Policy::from_log` reads it from there, and a device layer may forbid it on a device where the organization allows it.

**Enforcement.** `pasejo-mobile` writes and reads the copy only when `decide(Action::OfflineWrite)` and `decide(Action::OfflineRead)` allow it, which replaces its direct reads of `settings.offline_reads`.

**Server.** Refuses offline-read reports outside the periods the log allowed, as it does today.

**Bypass.** A modified client keeps a copy without reporting reads; the audit views name the periods in which unreported reads were possible.

### Device approval

**Semantics.** `device_approval` stays in `org.settings` (`automatic` or `manual`). The new policy key `approval_compare: true` raises `manual` to `compared`: an approver must enter the fingerprint shown on the new device, and the approving client compares it with the one it computes from the enrollment. `Policy` exposes the three as one ordered value, `automatic < manual < compared`.

**Enforcement.**

- **CLI.** `pasejo org approve DEVICE` refuses without `--fingerprint` under `compared`; `org actions --run` approves automatically only under `automatic`, as today.
- **Console.** It already asks for the typed fingerprint in manual mode, so `compared` changes nothing there.
- **Android app.** Its planned approval screen (phase 3 of [the mobile design](mobile.md#phases)) calls `decide(Action::Approve { compared })`.

**Server.** Cannot see whether an approver compared anything. The operator layer can forbid `automatic`: a server configured that way refuses `org.settings` entries that turn it on, which answers open question 6 of [the hosted design](hosted.md#open-questions) through this mechanism.

**Bypass.** A careless approver can read the fingerprint off the enrollment record instead of the device; the comparison binds the honest approver to the procedure.

### Minimum client version

**Semantics.** `min_client_version` names the oldest release allowed to act in the organization. A client older than that refuses value actions and administration and keeps showing the organization, its policy and the upgrade message. Raising the minimum is also how an organization rolls out a new policy key: once every client knows the key, nobody hits the unsupported path.

**Enforcement.**

- **CLI, browser host, bridge, `pasejo-mobile`.** Compare their `pasejo-protocol` version with the merged minimum. A build from source that skipped `dev/set-version.sh` reports `1.0.0` from `[workspace.package]` and is below every calendar version.
- **Console.** Served by the server, so its version is the server's, and the server cannot be older than its own console.
- **Web extension.** Its version is its own, but it reaches stores only through the browser host, which checks.

**Server.** Clients send `User-Agent: pasejo/<version> (<kind>)`, and the server refuses authenticated requests from a declared version below the minimum with code `policy`, sparing log reads, enrollment status and sign-out so the client can still show why. The header is unsigned, and a signature would add nothing, because a client that lies about its version can sign the lie.

**Bypass.** A modified client declares any version. The policy keeps honest, outdated installations out of the organization.

## Layers and merge

A client's effective policy is the merge of up to three layers:

| Layer | Source | Example |
|---|---|---|
| organization | `Policy::from_log` on the verified log | `clipboard_allowed: false` |
| device | Android managed configuration; on desktops an optional system file, `/etc/pasejo/policy.toml` on Linux, that device management can place | `max_unlock_seconds: 60` |
| operator | the server's configuration, for self-hosted and hosted servers | `device_approval` at least `manual` |

`Policy::merge` is a pure function: commutative, associative and idempotent, with `Policy::default()` as its identity. Per key it takes the strictest value:

| Key | Merge |
|---|---|
| `unlock_max_seconds`, `clipboard_clear_seconds` | minimum of the values set; none when no layer sets one |
| `key_protection`, `device_approval`, `min_client_version` | maximum in their order |
| `clipboard_allowed`, `export_allowed`, `offline_reads` | logical AND |
| `unsupported` | union |
| `server_only` | union; displayed only |
| `sources` | for each key, the layer whose value won; the organization on a tie, so a denial names the policy admins can see |

A device layer can tighten but never loosen, so device management cannot grant what the organization forbids, and the organization cannot lift a device's restriction. A device layer that turns offline reads off on one phone is honored by that phone alone; the server still accepts its reports for the organization's periods.

The device layer reads the same key names as the log where they exist. Android's existing `max_unlock_seconds` and `allow_copy` map to `unlock_max_seconds` and `clipboard_allowed`; `app_restrictions.xml` gains `clipboard_clear_seconds`, `export_allowed`, `offline_reads`, `key_protection` and `min_client_version`. Values of the wrong type are ignored, as `ManagedConfig.parse` does today, which leaves the organization's value in force.

The server applies the operator layer at admission: it refuses an `org.settings` or `org.policy` entry that would set an organization value looser than its operator layer, so the log never claims a policy the server overrides.

## Extension points

Each later feature is one more key in `policy.rs`, a row in the merge table, a `decide` branch or a server admission check, and a message. None needs a new entry kind, a new replay rule or a new layer.

| Feature | Key | Scope | Enforcement |
|---|---|---|---|
| export controls | `file_stores_allowed` (bool), `stdout_reveal_allowed` (bool) | `client` | the CLI and the Android app; see [Export controls](policy-export-controls.md) |
| device posture | `attestation_required` (`none`, `hardware`, `verified_boot`) and `attestation_max_age_seconds` | `server` | the server refuses enrollments without a valid attestation chain, and approving clients verify the chain; the declared `protection` becomes the attested one; see [Device posture](policy-device-posture.md) |
| network restrictions | `allowed_networks` (list of CIDR ranges), later per role | `server` | the server refuses sign-ins and authenticated requests from other addresses and audits the refusal, behind its trusted-proxy configuration; clients only display the ranges; see [Network restrictions](policy-network-restrictions.md) |
| offline copy age | `offline_max_age_seconds` | `client` | `pasejo-mobile` deletes an offline copy that has not reconnected within the age (open question of [the mobile design](mobile.md#open-questions)) |

Server-scoped keys show why the scope exists: a phone that predates `allowed_networks` loses nothing by not knowing it, because the server enforces it, and the server refuses to accept it unless it knows it.

## Audit

Policies are audited from two sources that agree:

- **The log.** Every change is a signed entry with its author, co-signers and time. `OrgLog::policy_history` turns the entries into the history of each key, and auditors verify it like the rest of the log, independently of the server.
- **Server events.** `log.append` and `log.propose` events of `org.policy` entries carry the detail `org.policy: set clipboard_allowed, clipboard_clear_seconds; unset export_allowed`, so the event stream and webhook sinks show policy changes without parsing log entries. Refusals at admission are recorded as denied `log.append` events naming the key, like every refused request.
- **Views.** `pasejo org policy` prints the effective organization policy with each key's source entry, and `pasejo org policy --history` the history; `pasejo audit log` names policy changes inline with the events, as it names offline-read periods. The console gains a policy view with the current values, the history and pending proposals, and its audit view marks policy changes.
- **Denials on clients.** A client denial happens on the device, where the server cannot see it. Reporting denials, as offline reads are reported, is left as an open question.

## Denial messages

Every client turns a `Denial` into a message that names the policy, its source and what to do. Policy keys are wire names; each also has a localized name and denial text.

- **CLI.** New Fluent messages per key, `policy-name-<key>` and `error-policy-<key>`, plus `error-policy-source-organization` ("set by { $author } in { $org } on { $date }"), `error-policy-source-device` ("set by this computer's administrator") and `error-policy-unsupported` ("{ $org } uses the policy { $policy }, which this pasejo does not know; upgrade to { $version } or later"). Every message ships in the eight languages, and each language suite gains a case per key, as the CLI's conventions require for every new error.
- **Android app.** Hidden actions carry an explanation line instead of disappearing silently, and a refused unlock period or copy shows the same texts from the app's string resources, generated per key and language.
- **Browser host and extension.** A new `ErrorKind`, `policy_forbidden`, carries the key and the source; the extension localizes it by key from its `_locales`. The host's `PROTOCOL_VERSION` rises to 3, because an extension of protocol 2 would not know the kind.
- **Console.** `i18n.js` gains the same keys in `messages/<lang>.js`; `tests/i18n.test.js` already gates key sets and placeholders.
- **Server.** A new `ErrorCode::Policy` (`403`) with the key in a `policy` field of the error body; clients translate it with the messages above.
- **Bridge.** It logs the key and answers `503`, so external-secrets-operator keeps its Secrets during a policy refusal.

## Tests

### Protocol vectors

`crates/pasejo-protocol/tests/vectors.rs` generates `vectors/console.json`, and the console's `tests/vectors.test.js` replays the same scenarios. The design adds:

- **A `policies` scenario** in `scenarios`: an admin sets and unsets keys, a member's entry is refused with `Unauthorized`, an entry under `two_admin` without and with a co-signer, an entry with a key of both scopes, an unknown key of each scope, a value of the wrong type, an empty patch, a key in both `set` and `unset`, a key breaking the grammar, and a body over the limits. Each step records the verdict and the summary of `OrgState::policy`, which both replays must reproduce.
- **A `policy` section**: for a list of layer sets, the inputs and the expected `Policy::from_entries` and `Policy::merge` results, including `unsupported` and `server_only`, and for a list of actions and client facts the expected `decide` verdicts with key and source. The console's `policy.js` must match every row.
- **Geneses.** A genesis followed by `org.policy` replays in both languages; the existing geneses keep their verdicts.

### Negative cases

- An entry whose policy value is invalid for a key the replaying client knows is accepted by replay and yields `unsupported` (the replay invariant), in Rust and JavaScript.
- A pre-policy log replays exactly as before, and `Policy::from_log` on it equals `Policy::default()` apart from the settings fields.
- The server refuses an unknown key, an unparseable value and an operator-layer conflict at append and at proposal creation, and records a denied event.
- Merge properties: commutativity, associativity, idempotence, the identity, and "no layer loosens" as property tests over generated policies.
- A device that falls short of `key_protection`: enrollment refused, `device.add` refused at admission, left out of a new epoch, listed under `replace-device`, value actions refused on the device.
- A client below `min_client_version`: the server refuses its requests except log, status and sign-out; the client shows the upgrade message.
- The CLI's `org policy set` never writes a key it was not given, checked by decoding the entry it signs.

### Client suites

- **CLI.** trycmd cases for `org policy` without a server (argument validation), language-suite cases for every denial text, and `crates/pasejo-server/tests/cli.rs` cases that set each policy through the built binary and check the refusal of `--clip`, `export bitwarden` and `store decrypt` on a remote store, while file stores stay unaffected.
- **Browser host.** `tests/browser_host_tests.rs` pins the `policy_forbidden` wire shape and `PROTOCOL_VERSION` 3.
- **`pasejo-mobile`.** `crates/pasejo-server/tests/mobile.rs` checks that the key ring is dropped at the cap, that offline copies follow `decide`, and that a managed layer only tightens.
- **Android app.** JVM tests map managed configuration to the device layer; the existing device-owner instrumentation test (`ManagedConfigurationTest`) sets the new keys.
- **Console.** Unit tests of `policy.js` and of the policy view, and `tests/console.rs` setting a policy against the real server.
- **Server.** Integration tests per admission rule, per `ErrorCode::Policy` refusal and for the audit detail.

## Phases

Each phase ships alone and is tested before the next starts.

1. **Unknown kinds.** `Rejection::UnknownKind` in Rust and JavaScript with a localized upgrade message in every client; `User-Agent: pasejo/<version> (<kind>)` from `pasejo-client` and `pasejo-mobile`. Tests: an entry of an invented kind is refused with `UnknownKind` by both replays (vector), and the language suites gate the message.
2. **`org.policy` in the log.** The body variant, `OrgState::policy`, replay checks, the scopes, `policy_history`, the server's admission check for unknown keys and values, the audit detail, and the vectors. No key has an effect yet. Tests: the `policies` scenario, the negative replay cases, server admission and audit integration tests.
3. **`Policy`, merge and decide.** `policy.rs` with every key of the first set, `policy.js`, the `policy` vector section and the merge property tests; `ErrorCode::Policy`. Tests: vectors in both languages and the property tests.
4. **CLI.** `pasejo org policy` (show, history, set, unset), enforcement of clipboard, export, approval comparison and the minimum version, the local layer file, the denial messages in eight languages. Tests: trycmd and language suites, `tests/cli.rs`.
5. **Server enforcement.** The minimum version check, the operator layer, `key_protection` admission, `replace-device`, `rotate-epoch` for devices that fall short, and `protection` in device records and enrollment. Tests: server integration suites, client suites for the refused enrollment.
6. **Android and `pasejo-mobile`.** The core enforces the unlock cap, offline decisions, clipboard and minimum version from the merged policy; managed configuration becomes the device layer with the new keys; the declared tier goes into the enrollment. Tests: `tests/mobile.rs`, JVM and device-owner tests.
7. **Browser host, extension and console.** `policy_forbidden` and protocol version 3, the extension's messages, the console's policy view and unlock cap. Tests: host wire tests, extension locale drift guard, console unit tests and `tests/console.rs`.
8. **Extensions.** Export controls, device posture and network restrictions as keys, each in its own design note and phase.

## Open questions

1. **Per-store and per-team policies.** Whether a policy may name a store or a team, for example forbidding export of `production` only. The patch format allows keys such as `export_allowed@<store>`, but merge and messages grow with it.
2. **Second admin for tightening.** Whether tightening should go through with one admin even under `two_admin`, which needs replay to judge direction and would break the replay invariant, or whether the current rule, two admins for every change, is acceptable.
3. **Fail closed scope.** Whether an unsupported key should also block administration on the older client, or only value actions as proposed.
4. **Reporting client denials.** Whether clients report policy denials to the server as `policy.denied` events, as they report offline reads, so the audit log shows attempts the idea for export controls asks for; honest clients only.
5. **Desktop device layer.** Whether `/etc/pasejo/policy.toml` (and its macOS and Windows equivalents) is worth shipping, or Android managed configuration stays the only device layer.
6. **Existing devices under `key_protection`.** Whether devices enrolled before a tightening lose access at the next epoch, as proposed, or keep it until an admin replaces them.
7. **`org recover` under `export_allowed: false`.** Whether the recovery export stays exempt, as proposed.
8. **Version policy for source builds.** Whether a build reporting `1.0.0` should be treated as older than every release, as proposed, or exempt.
9. **Default on the hosted service.** Whether hosted organizations start with any policy set, and whether the operator layer of the hosted service forbids `automatic` approval.
10. **Related ideas.** The kajero entries d7a49f38 (policies), 79293b12 (export controls), df5458f6 (device posture) and 230fe68c (network restrictions) record the ideas this design covers; whether each extension needs its own design document or fits a section here once it is scheduled.
