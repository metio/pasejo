# `pasejo git-credential`

The `git-credential` command is a [credential helper](https://git-scm.com/docs/gitcredentials) for git: git starts it when an `https://` or `http://` remote asks for a username and password, and pasejo answers from a secret. Its help output looks like this:

```console
$ pasejo git-credential --help
Answer git's credential requests from a store (git starts this)

Usage: pasejo git-credential [OPTIONS] <OPERATION>

Arguments:
  <OPERATION>  The operation git appends. Only `get` is answered; every other one is ignored

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --username-keys <USERNAME_KEYS>  [default: login email username]
      --uri-keys <URI_KEYS>            [default: uri url link site]
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -h, --help                           Print help

```

Configure it for every remote, or for the remotes of one host:

```sh
git config --global credential.helper '!pasejo git-credential'
git config --global credential.https://git.example.com.helper '!pasejo git-credential --store work'
```

An absolute path works as well (`/usr/bin/pasejo git-credential`). The leading `!` or the absolute path is required: git turns the value `pasejo git-credential` into the command `git credential-pasejo git-credential`, which does not exist.

## Matching

The secret holds the password on its first line, and names the host in a URL field and the user in a username field:

```text
the-password-or-token
username: alice
url: https://git.example.com
```

`--uri-keys` and `--username-keys` select the names of these fields, with the same defaults as [`browser query`](./pasejo-cmd-browser.md).

- **Only the host itself matches.** A secret for `example.com` does not answer for `git.example.com`, and the name of a secret is never consulted. The port and the path of the remote are ignored, so a secret for `git.example.com` also answers for `git.example.com:8443`.
- **`http://` remotes get only credentials stored for `http://`.** A URL field that names `https://` or no scheme never answers a request over plain text.
- **One store answers**: the one `--store` names, or else the default store.
- **The username chooses between several secrets of one host.** Git sends one when the remote's URL contains it (`https://alice@git.example.com/repo.git`) or `credential.<url>.username` is set. pasejo then answers with the secret of that user, or, when there is none, with a secret that names no user. When several secrets still fit, pasejo lists their names on stderr and gives git nothing.
- **`pasejo-fill: never` hides a secret from git**, as it does from the browser. A secret with `pasejo-confirm` is not given to git either, because the helper has nobody to ask; a warning names it.

Without a credential pasejo writes nothing and exits successfully, and git continues with its next helper or its own prompt. A store that cannot be opened is reported on stderr with the same effect.

For a remote store, the organization's policies decide as they do for filling in the browser, and the server records which secret was read.

## Read-only

pasejo answers git's `get` operation only. `store` and `erase` are ignored, so git neither saves a password it was given at its prompt nor removes one a server rejected. Use [`secret add`](./pasejo-cmd-secret.md) and `secret edit` for that.

## Prompts and caching

Each request opens the store once. Git starts its helpers from editors and graphical clients too, so pasejo never reads from the terminal: plugin PINs and confirmations, and the passphrases of encrypted identity files, are asked for through pinentry.

To enter a PIN or touch a hardware key less often, put git's own cache in front of pasejo. The trade-off is that git then keeps the password in memory for that time, readable by every process of the same user:

```sh
git config --global credential.helper 'cache --timeout=900'
git config --global --add credential.helper '!pasejo git-credential'
```

## Pull hooks

A store's pull hooks run before the store is read, at most once per configured interval; `--offline` skips them. Such a hook may itself be a `git pull` over HTTPS that asks this helper for a password. The store stays locked while its hook runs, so a request for the same store is answered with nothing and a warning instead of waiting for itself. Keep the credential of a store's own remote in another store and select that one for its host with `--store`, or use SSH for that remote.

When another pasejo process holds the store, such as a `secret edit` with an open editor, pasejo waits up to 5 seconds and then gives git nothing.
