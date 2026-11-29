<!--
SPDX-FileCopyrightText: The pasejo Authors
SPDX-License-Identifier: 0BSD
-->

# Export controls

Export controls stop honest clients from moving an organization's values out of its stores, and make attempts visible. They are organization policies in the sense of [policies.md](policies.md): keys of `org.policy` entries, merged across layers and decided by `Policy::decide`. They do not stop a modified client: a client that decrypts a value can copy it, and enforcing anything after decryption stays a non-goal of [the server design](server.md).

## Paths out of a store today

The shipped policies already close the paths that write a store's contents somewhere else in bulk:

| Path | Policy | Enforced by |
|---|---|---|
| `pasejo export bitwarden`, `pasejo store decrypt` on a remote store | `export_allowed` | the CLI, deciding `Export` before anything is fetched |
| copy to the clipboard (CLI, Android app) | `clipboard_allowed`, `clipboard_clear_seconds` | the CLI and `pasejo-mobile` |
| offline copies on phones | `offline_reads` | `pasejo-mobile` and the server's report check |

The row of the extension table in [policies.md](policies.md#extension-points) that proposed `external_recipients_allowed` and `external_grants_allowed` does not fit the code. Remote stores have no recipients: `pasejo recipient add` refuses them through `store_op::require_file_store`, and keys reach devices only by wrapping to devices of the organization. A grant to a user already needs the user to be a member (`require_member` in the replay of `store.grant`), and a team grant needs a team of the organization. The organization therefore has no "outside" to grant to, and those two keys are dropped.

## Remaining paths

Three paths remain for an honest client:

- **Values printed to a terminal.** `secret show` without `--clip`, `secret resolve` and `exec` put values on stdout or into a child's environment. They are the reason pasejo exists for scripts and cannot be forbidden without breaking machine users; `exec --redact` already keeps them out of logs.
- **Copying into a file store.** A member can read a value from a remote store and add it to a file store on the same computer, whose recipients nobody in the organization controls.
- **Exporting from the Android app.** The app exports nothing today; a future export must decide `Export`.

## Keys

| Key | Values | Default | Scope | Enforced by |
|---|---|---|---|---|
| `file_stores_allowed` | bool | `true` | `client` | the CLI and the Android app refuse to create, open or write file stores while a remote store of the organization is registered on the same installation |
| `stdout_reveal_allowed` | bool | `true` | `client` | the CLI refuses `secret show` without `--clip` for persons' devices; machines are exempt, so `exec` and `secret resolve` keep working for them |

`file_stores_allowed` is mostly a device-layer key: a company phone or laptop under management sets it, and an organization sets it only where every member uses managed devices. It applies per installation, because the CLI cannot see other installations on the same computer. `stdout_reveal_allowed` leaves `exec` and `secret resolve` allowed for persons too, since both are meant for scripts and the values reach a process the person started.

## Audit

A refused action happens on the device and leaves no server event. Clients report denials of these keys together with offline-read reports, as the open question in [policies.md](policies.md#audit) proposes, so an organization sees attempts. The report is honest-client data like everything else here.

## Tests

- Protocol unit tests for `decide` with both keys, persons and machines.
- CLI integration tests in `crates/pasejo-server/tests/cli.rs`: a refused `secret show`, an allowed `secret show --clip` and `exec`, a refused `store add` while a remote store is registered, each in every language suite.
- `pasejo-mobile` tests refusing `FileStores::create` and `save` under the device layer.
