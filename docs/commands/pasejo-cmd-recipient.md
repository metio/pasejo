# `pasejo recipient`

The `recipient` subcommand is used to manage recipients. Its help output looks like this:

```console
$ pasejo recipient --help
Manage recipients

Usage: pasejo recipient [OPTIONS] <COMMAND>

Commands:
  add     Adds a recipient
  remove  Remove a recipient
  list    Lists all recipients
  help    Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

A recipient is an age or SSH **public** key that a store is encrypted to (see [Post-quantum recipients](#post-quantum-recipients) for age's hybrid post-quantum keys); everyone whose key is a recipient can decrypt it. `recipient add` takes a key inline (`--public-key`), from a file (`--file`), or by fetching a user's published keys from `--codeberg`, `--github`, or `--gitlab` (all the keys on that account are added, not just the first). Adding or removing a recipient re-encrypts the whole store to the new recipient set.

## Post-quantum recipients

age's hybrid post-quantum keys (`age1pq1…`, generated with `age-keygen -pq` or by default from age 1.4.0 on) protect a store against a future quantum computer, which could otherwise decrypt stores recorded today. Hardware tokens get post-quantum protection through tagged recipients (`age1tagpq1…`), which age-plugin-yubikey generates by default from version 0.6.0 on. age encrypts a file to post-quantum or to classic recipients, never to both: a classic recipient (an `age1…` X25519 key, an SSH key, an `age1tag1…` or `age1yubikey1…` recipient) would let whoever breaks its key recover what the post-quantum recipients protect, so `recipient add` refuses a post-quantum key next to classic ones.

To move a store to post-quantum keys, give every member a post-quantum key, add your own post-quantum identity with `pasejo identity add`, and replace all recipients in one step:

```sh
pasejo recipient add --file post-quantum-recipients.txt --replace
```

`--replace` makes the given keys the store's only recipients and writes the store only when one of its identities opens the result, so a replacement cannot lock you out. Earlier versions of the store file, in backups or version control, stay readable with the old keys; rotate the secrets that matter if those copies are a concern. A YubiKey slot set up before age-plugin-yubikey 0.6.0 (`age1yubikey1…`) stays classic; generate a new `age1tagpq1…` identity in another slot with age-plugin-yubikey 0.6.0 or later and replace the old recipient with it.

A store without recipients takes post-quantum recipients only. `recipient add` refuses a classic key for it unless you pass `--allow-classic`, for example while some member has no post-quantum key yet. Every command that writes a store encrypted to classic recipients prints a warning that names one of them and points to `recipient add --replace`.

Tagged recipients (`age1tag1…`, `age1tagpq1…`) are written with the stanzas every hardware plugin that supports them decrypts (`p256tag`, `mlkem768p256tag`). age 1.4.0 writes a second version of these stanzas, which plugins released before it do not decrypt.

`recipient remove` refuses to remove the **last** recipient: a store with no recipients could never be decrypted again, so that removal is rejected rather than silently orphaning the data. Remember that removing a recipient does not rotate the secrets — anyone who already had a copy of the ciphertext and the matching key can still read the secrets that existed before removal, so rotate any exposed secrets after revoking access.

The host names the username lookups hit can be overridden with the `CODEBERG_HOST`, `GITHUB_HOST`, and `GITLAB_HOST` environment variables, for self-hosted instances.


