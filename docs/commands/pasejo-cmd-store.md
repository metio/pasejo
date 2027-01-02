# `pasejo store`

The `store` subcommand is used to manage stores. Its help output looks like this:

```console
$ pasejo store --help
Manage stores

Usage: pasejo store [OPTIONS] <COMMAND>

Commands:
  ack            Trust a store that changed in ways this device did not make, or whose recipients this device has not confirmed yet
  add            Adds a new store
  decrypt        Decrypt a store and print its content
  exec           Executes a command inside the directory of a store
  list           List all available stores
  merge          Merge two stores
  remove         Remove an existing store
  set-default    Mark a store as default
  create-remote  Create a store on a server and register it
  add-remote     Register a store that exists on a server
  delete-remote  Delete a remote store on its server for every device, and remove its registration
  grant          Grant a user or team a role on a remote store
  rekey          Rewrite every entry of a remote store under its current keys
  purge          Rotate a remote store's keys, rewrite its entries and delete every wrapping of its keys that a classic key opens
  rotation       List what a user who lost access could still know
  migrate        Copy a file store to a server and register the copy in its place
  help           Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

`store remove` removes a store from your local configuration. By default the encrypted store file on disk is left untouched and only the registration is dropped. Pass `--remove-data` to also delete the store file — this is irreversible, so make sure the store is backed up (or synced to a remote) before using it.

`store decrypt` prints **every** secret of a store in cleartext to stdout and therefore requires `--yes-i-know` to acknowledge that. `--store-path` decrypts a store file directly by path rather than by its configured name.

`store merge` is the three-way merge driver pasejo registers with git for store files: it takes `--common-ancestor`, `--current-version`, and `--other-version` and writes the merged result back to the `--current-version` path. It is normally invoked by git during a conflicting pull rather than by hand; when `--current-version` is the registered store file itself, the store lock is held for the merge so a concurrent CLI edit cannot race the write. A temporary copy, which is what Git passes, is merged without the lock.

`store exec` runs a command with its working directory set to the store's directory — useful for running `git` against the store's repository without `cd`-ing there yourself.

## Remote stores

A remote store lives on a pasejo server instead of in a local file. Secret names, store labels and values are encrypted on the client, so the server sees opaque identifiers only. Commands read only what they need: `secret list` reads the encrypted index, `secret show` one object, and the browser host a lookup object holding the URL and username fields. Recipients, hooks and merges do not apply to remote stores; the commands for them refuse a remote store.

`store create-remote LABEL` creates a store in an organization (see [`pasejo org`](./pasejo-cmd-org.md)) and registers it under `--name`, which defaults to the label. When a step fails, pasejo deletes the unfinished store, because another attempt always creates a new one, and prints the command to run once the cause is resolved. Under `--two-admin true` the deletion waits for a second admin, who has to co-sign it before anything else in the organization changes, since any other change voids the proposal. When the deletion fails too, or the server's answer got lost and the store may still appear, for example because the server stays unreachable, the message names the store that may be left over. Such a store holds nothing and counts as a store of the organization's plan. `store add-remote STORE --name NAME` registers a store that already exists, by the identifier `pasejo org stores` lists. It opens the store once and keeps the registration only when this device holds its keys.

`store delete-remote` deletes the selected remote store on its server for every device and removes its registration and cache on this one. Only an admin of the store deletes it, and under `--two-admin true` the deletion waits for a second admin and the registration stays until then. It asks for confirmation, or takes `--force` when no terminal is attached.

`store grant PRINCIPAL ROLE` gives a member (by email address) or a team (by name) the role `reader`, `writer` or `admin` on the selected remote store, optionally until the end of the UTC day `--expires YYYY-MM-DD`. `none` takes a grant away. The command then wraps the store's keys for newly entitled devices, or rotates them when someone lost access. It names devices that could not receive the keys, as `org actions --run` does.

`store rotation EMAIL` lists the entries a person who lost access read while they had it and that were not written since. Change those secrets at their source and write them again; `store rekey` rewrites every entry under the current keys.

While the server still holds a wrapping of a remote store's keys that a classic key opens, every command on the store warns once. `store purge` removes them: it runs the store's pending actions, which give the store new keys once a device changed its keys or lost its entitlement, rewrites every entry under the current keys, and has the server delete every classic wrapping of the store together with the entry versions written under keys those wrappings exposed. It refuses while a device or recovery recipient entitled to the store's keys is still classic; such a device changes its keys with `pasejo server keys`, or the organization requires post-quantum wrappings with `pasejo org settings --pq-wrappings true`. Copies of the server's database and exports made before the purge still hold the classic wrappings.

`store migrate --to-remote ORG` copies a file store into a new remote store of the organization and points the registration at it. The store file is left in place.

`store remove --remove-data` on a remote store deletes its local cache directory; the store on the server stays.
