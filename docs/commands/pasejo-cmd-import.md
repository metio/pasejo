# `pasejo import`

The `import` subcommand reads the export file of another password manager into a store. Its help output looks like this:

```console
$ pasejo import --help
Import passwords

Usage: pasejo import [OPTIONS] <COMMAND>

Commands:
  bitwarden   Import logins from an unencrypted Bitwarden JSON export
  google-csv  Import passwords from a Google Password Manager CSV file
  help        Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

Every importer reads the whole source and checks every entry before it opens the store, so a refused import changes nothing and runs no hooks. A secret of the same name that already exists in the store refuses the import; `--skip-existing` keeps the existing secrets and imports the other entries, and `--force` overwrites them. A one-time password that comes with an entry is stored as a one-time password of the same name as the secret, and an existing one-time password of that name counts as an existing secret.

## Bitwarden

`import bitwarden <FILE>` reads the file that Bitwarden's "Export vault" writes in the format "JSON". Pass `-` as the file to read standard input. The file holds every password in cleartext; delete it once the import is done. Encrypted exports ("JSON (Encrypted)", whether account-restricted or password-protected) are refused, because pasejo cannot decrypt them.

```console
$ pasejo import bitwarden --help
Import logins from an unencrypted Bitwarden JSON export

Usage: pasejo import bitwarden [OPTIONS] <FILE>

Arguments:
  <FILE>  The file to import, or - to read standard input

Options:
  -s, --store <STORE>                Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --force                        Overwrite secrets that already exist
      --skip-existing                Keep secrets that already exist and import only the other entries
      --username-key <USERNAME_KEY>  The field name for usernames [default: login]
      --uri-key <URI_KEY>            The field name for URLs [default: uri]
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

Personal vaults and organization vaults are both read. Each login becomes one secret: the password on the first line, then `login: <username>` and `uri: <first URI>` (left out when empty), every further URI on a line of its own, then every custom field with a value as `<name>: <value>`, then the notes line by line. Linked custom fields refer to the username or password and are left out. A login in a folder is named `<folder>/<name>`, unless its name already starts with `<folder>/`, which is how `pasejo export bitwarden` writes it; collections of an organization vault are not part of the name. Logins that share a name are told apart the same way as rows of a Google Password Manager file: `<name>/<username>`, then `-2`, `-3` and so on.

The login's TOTP becomes a one-time password of the same name as the secret. Bitwarden stores either an `otpauth://` URL, which is read as it is, or a bare base32 secret, which is read as a TOTP with Bitwarden's defaults (SHA-1, six digits, thirty seconds). Steam Guard codes (`steam://`) are not supported and refuse the import, as does any other value that is not a valid `otpauth://` URL.

Items that are not logins (secure notes, cards, identities, SSH keys and the other types) and logins without a password have nothing to put on a secret's first line. They are left out, and the import names them in a warning.

`pasejo export bitwarden` writes a file that this command reads back into the same secrets and TOTP entries, as long as the secrets keep their username and URL in the `login` and `uri` fields (or the fields named by `--username-key` and `--uri-key`) and their other fields in alphabetical order ahead of the free text. The export writes fields in that order, and the import writes them back in the order the export lists them.

## Google Password Manager

`import google-csv <FILE>` reads the file that the "Export passwords" action in the settings of Google Password Manager writes in Chrome. Pass `-` as the file to read standard input. The file holds every password in cleartext; delete it once the import is done.

```console
$ pasejo import google-csv --help
Import passwords from a Google Password Manager CSV file

Usage: pasejo import google-csv [OPTIONS] <FILE>

Arguments:
  <FILE>  The file to import, or - to read standard input

Options:
  -s, --store <STORE>                Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --force                        Overwrite secrets that already exist
      --skip-existing                Keep secrets that already exist and import only the other entries
      --username-key <USERNAME_KEY>  The field name for usernames [default: login]
      --uri-key <URI_KEY>            The field name for URLs [default: uri]
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

The file starts with the header `name,url,username,password,note`. Columns are found by their header name the way Chrome's own importer finds them, ignoring case and surrounding spaces and in any order: `url`, `website`, `origin`, `hostname` or `login_uri` for the URL, `username`, `user`, `login`, `account` or `login_username` for the username, and `password` or `login_password` for the password. These three columns are required and may appear only once. The note is read from `note`, `notes`, `comment` or `comments`, preferring them in that order, and the secret name from `name`. Other columns are ignored.

Each row becomes one secret in the format the rest of pasejo reads: the password on the first line, then `login: <username>` and `uri: <url>` (left out when empty), then the note line by line. `--username-key` and `--uri-key` choose other field names. A row such as

```text
example.com,https://example.com/,alice,hunter2,Recovery codes are in the safe
```

becomes the secret `example.com`:

```text
hunter2
login: alice
uri: https://example.com/
Recovery codes are in the safe
```

A secret is named after the row's `name` column, or after the host of its URL when the name is empty. Google Password Manager writes one row per account and website, so several accounts on one site share a name; when that happens, every row with a username is named `<name>/<username>` (`example.com/alice`, `example.com/bob`). A name still taken after that gets `-2`, `-3` and so on in the order of the file. The same file therefore always yields the same names. Rows for Android apps carry an `android://` URL, which is kept as it is.

The import changes the store only when every row can be imported. It is refused, and the store left as it was, when

- a required column is missing or appears twice,
- a row has an empty password (Google Password Manager never exports one, and a secret needs its password on the first line),
- a row has a line break in its name, URL, username or password (line breaks are kept in the note only),
- a row has neither a name nor a URL with a host,
- or a secret of the same name already exists in the store.

The error names the lines of the offending rows, or the secrets that already exist. Pass `--skip-existing` to keep existing secrets and import the other rows, or `--force` to overwrite them.
