# `pasejo audit`

The `audit` subcommand reads an organization's audit trail, which records who read, wrote, granted and changed what, and your account's trail, which records your sign-ins, and verifies both against the server's signed checkpoints and audit tree. Its help output looks like this:

```console
$ pasejo audit --help
Read and verify the audit trails of an organization and of your account

Usage: pasejo audit [OPTIONS] <COMMAND>

Commands:
  log      Print the organization's audit events
  verify   Verify the audit chain against the server's signed checkpoints and audit tree
  account  Verify the signed-in account's audit chain, which records its sign-ins, and print its events
  help     Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

`audit log` prints one event per line: sequence number, time in UTC, the person who acted, the action, its outcome, the store and a detail. `--store NAME` limits the output to one registered remote store, and `--since SEQ` to events after a sequence number. Reading the trail is itself recorded. When the organization allows or allowed offline reads, `audit log` first names each period on standard error: reads from devices' offline copies in those periods appear only as `object.read.offline` events the devices reported.

`audit verify` recomputes the hash chain of the events and checks every checkpoint's signature with the server's checkpoint key, which pasejo pinned at the first sign-in. Organization devices co-sign checkpoints through `pasejo org actions --run`, and every co-signature must verify under the key the membership log records for its device. pasejo remembers the last verified event and checks only newer ones the next time. A server that drops, reorders or rewrites events fails verification.

The server also signs audit tree heads at intervals: a Merkle tree over the latest event of every organization's and every account's trail, where each tree head names the one before it. `audit verify` checks that the organization's trail is part of the latest tree head and remembers that head. From then on, a server that rolls the trail back, drops it from the tree or forks the sequence of tree heads fails verification. A trail younger than the latest tree head verifies with a notice that no tree head includes it yet.

`audit account` prints your account's events (`--since SEQ` limits them, `--server URL` picks the server when several are registered) and verifies that trail the same way.

Admins and auditors may read the trail.
