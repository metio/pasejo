# `pasejo passkey`

The `passkey` subcommand lists and removes the passkeys of a store and decides whether a store accepts passkeys. Its help output looks like this:

```console
$ pasejo passkey --help
Manage passkeys

Usage: pasejo passkey [OPTIONS] <COMMAND>

Commands:
  list     List passkeys with their relying party and user name
  remove   Remove a passkey
  setting  Show or change whether the store accepts passkeys
  help     Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

A passkey reaches a store through `pasejo import bitwarden`, which keeps the passkey of a login under the login's name; `pasejo export bitwarden --passkeys` writes it back, private key included. pasejo stores ML-DSA-87, ML-DSA-65, ES256 and EdDSA passkeys and marks them as synced passkeys, with a signature counter of 0.

`passkey list` prints each passkey's name, relying party and user name; the private key is never printed. `passkey remove` takes a passkey out of the store, but the relying party accepts it until you delete it in your account there.

A passkey in a store is a credential every reader of the store holds, and removing a reader does not take it back. `passkey setting` shows whether the store accepts passkeys; `passkey setting allow` accepts them whoever reads the store, `passkey setting refuse` refuses new ones, and `passkey setting default` returns to the default, which accepts passkeys only while a single person reads the store: one recipient of a store file, or one person with a grant on a remote store.

A store holding passkeys or a passkey setting is written in a format that versions of pasejo without passkeys refuse to read, so they cannot drop the passkeys when they write the store back. A passkey with a secret for WebAuthn's `prf` extension moves the store to a third format for the same reason. Every reader of the store gets the same `prf` results from such a passkey, so data a site encrypted with it opens for each of them. `pasejo export bitwarden --passkeys` leaves that secret out, because Bitwarden's format has no field for it, and names the passkeys concerned.
