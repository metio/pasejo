# `pasejo export`

The `export` subcommand writes the secrets of a store out in the import format of another password manager. Its help output looks like this:

```console
$ pasejo export --help
Export passwords

Usage: pasejo export [OPTIONS] <COMMAND>

Commands:
  bitwarden   Export all passwords of a store in Bitwarden JSON format
  google-csv  Export all passwords of a store as a Google Password Manager CSV file
  help        Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

## Bitwarden

`export bitwarden` decrypts the selected store and serializes every secret as Bitwarden import JSON. **The output is the entire vault in cleartext** — the command prints a `Warning: the export contains every secret in plaintext.` on stderr regardless of where the output goes. Pass `--organization-id` (optionally with `--collection-id` / `--collection-name`) to emit the organization format instead of the personal format; without it the personal format is produced.

By default the JSON is written to stdout. Redirecting it with the shell (`> backup.json`) creates the file at your umask default — typically world- or group-readable — and leaves the command in your shell history. Prefer `--out <FILE>`, which writes the file mode `0600` (Unix) via an atomic sibling-tempfile-and-rename, so the cleartext never lands at the umask default and never passes through the shell. Delete the file as soon as the import is done.

`--username-keys` and `--uri-keys` select which multiline fields of a secret are mapped to the Bitwarden `username` and `uri` fields; they default to the same key lists the browser integration uses (`login email username` and `uri url link site`). Their values are exported without leading and trailing whitespace; the password and all other fields keep theirs. When a secret body repeats a key, the **last** occurrence wins and earlier values are dropped from the export — keep one value per key if you need all of them preserved. When a secret carries several different username keys (for example both `login` and `email`), one of them becomes the Bitwarden username and the others are exported as custom fields. The browser policy fields `pasejo-fill` and `pasejo-confirm` (see [`pasejo browser`](./pasejo-cmd-browser.md)) are exported unchanged as custom fields; Bitwarden does not interpret them.

One-time passwords are exported through the login they belong to: a TOTP entry with the same name as a secret becomes that login's `totp` value, written as an `otpauth://` URI that carries the secret, algorithm, digits and period. Bitwarden cannot store HOTP entries, and an OTP entry without a same-named secret has no login to attach to. Both kinds are left out of the export, and a warning on stderr names each of them so you can move them to an authenticator by hand.

## Google Password Manager

`export google-csv` writes the selected store as the CSV file Google Password Manager imports in Chrome, and that [`pasejo import google-csv`](./pasejo-cmd-import.md) reads back. Like the Bitwarden export, the output is the whole store in cleartext, the same warning appears on stderr, and `--out <FILE>` writes the file mode `0600` instead of printing it.

```console
$ pasejo export google-csv --help
Export all passwords of a store as a Google Password Manager CSV file

Usage: pasejo export google-csv [OPTIONS]

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --username-keys <USERNAME_KEYS>  Field names whose first match becomes the username column [default: login email username]
      --uri-keys <URI_KEYS>            Field names whose first match becomes the url column [default: uri url link site]
      --out <OUT>                      Write the export to this file (created mode 0600 on Unix) instead of stdout
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -h, --help                           Print help

```

The file has the header `name,url,username,password,note`, the one Chrome writes, and one row per secret, in the order of the secret names. The name column holds the secret name and the password column its first line. The username and URL columns hold the first field named in `--username-keys` and `--uri-keys` that the secret has, in the order of those lists. Every other field is written to the note as a `key: value` line, followed by the secret's remaining lines; blank lines are left out. Importing the file into pasejo again turns those `key: value` lines back into fields, so a secret written as a password, `login:` and `uri:` fields and then further lines comes back unchanged, except that its other fields move ahead of its notes, in the order of their keys.

Some data has no place in the file:

- One-time passwords are not exported. A warning on stderr names each of them, so you can move them to an authenticator by hand.
- A secret without a password (an empty secret) is left out, and a warning names it.
- A secret without a URL field is exported, but Google Password Manager skips rows without a URL when it imports a file. A warning names these secrets.
