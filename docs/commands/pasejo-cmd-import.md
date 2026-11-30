# `pasejo import`

The `import` subcommand reads the export file of another password manager into a store. Its help output looks like this:

```console
$ pasejo import --help
Import passwords

Usage: pasejo import [OPTIONS] <COMMAND>

Commands:
  apple-csv      Import passwords from a CSV file of Apple's Passwords app or Safari
  bitwarden      Import logins from an unencrypted Bitwarden JSON export
  firefox-csv    Import passwords from a Firefox CSV file
  google-csv     Import passwords from a Google Password Manager CSV file
  gopass         Import the secrets of a gopass store
  keepassxc-csv  Import entries from a KeePassXC CSV file
  pass           Import the secrets of a pass store
  passage        Import the secrets of a passage store
  help           Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

Every importer reads the whole source and checks every entry before it opens the store, so a refused import changes nothing and runs no hooks. A secret of the same name that already exists in the store refuses the import; `--skip-existing` keeps the existing secrets and imports the other entries, and `--force` overwrites them. A one-time password that comes with an entry is stored as a one-time password of the same name as the secret, and an existing one-time password of that name counts as an existing secret.

## Apple Passwords

`import apple-csv <FILE>` reads the file that "Export All Passwords to File" writes in Apple's Passwords app (or Safari's password settings on older systems). Pass `-` as the file to read standard input. The file holds every password in cleartext; delete it once the import is done.

```console
$ pasejo import apple-csv --help
Import passwords from a CSV file of Apple's Passwords app or Safari

Usage: pasejo import apple-csv [OPTIONS] <FILE>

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

The file starts with the header `Title,URL,Username,Password,Notes,OTPAuth`; exports of older Safari versions have only `Title,Url,Username,Password`. Columns are found by their header name, ignoring case and surrounding spaces and in any order. `Title`, `URL`, `Username` and `Password` are required, `Notes` and `OTPAuth` are read when present, and other columns are ignored. Apple does not document these columns; the header comes from the files the apps write, as the importers of other password managers read them.

Each row becomes one secret named after its title, such as `example.com (alice)`, with the password, `login:`, `uri:` and the notes as for a Google Password Manager file. The `OTPAuth` column holds an `otpauth://` URL, which becomes a one-time password of the same name. Errors name the lines of the offending rows, as for a Google Password Manager file.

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

## Firefox

`import firefox-csv <FILE>` reads the CSV file that the export action in the menu of Firefox's password manager (`about:logins`) writes. Pass `-` as the file to read standard input. The file holds every password in cleartext; delete it once the import is done.

```console
$ pasejo import firefox-csv --help
Import passwords from a Firefox CSV file

Usage: pasejo import firefox-csv [OPTIONS] <FILE>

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

Firefox writes the header `"url","username","password","httpRealm","formActionOrigin","guid","timeCreated","timeLastUsed","timePasswordChanged"` and encloses every value in double quotes. The `url`, `username` and `password` columns are found by their header name, ignoring case and surrounding spaces, and are required; the other columns are ignored.

A Firefox login has no name of its own, so each secret is named after the host of its URL, and logins on one host are told apart by their username (`example.com/alice`, `example.com/bob`) as for a Google Password Manager file. The row whose URL is `chrome://FirefoxAccounts` holds the session of the Firefox account signed in to the browser, not a website login, and is left out.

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

## gopass

`import gopass [DIRECTORY]` reads a gopass store directory. A store using gopass's age backend keeps one `.age` file per secret and is read like a passage store (see [passage](#passage)); a store using its gpg backend keeps `.gpg` files and is read like a pass store (see [pass](#pass)), with the program `--gpg` names. A directory holding `.age` files is read with age, any other with gpg. The directory defaults to gopass's root store as gopass finds it: `$PASSWORD_STORE_DIR`, else `~/.password-store` when that directory exists, else `stores/root` in gopass's data directory (`$XDG_DATA_HOME/gopass`, by default `~/.local/share/gopass`). Mounted stores live in directories of their own below `stores/`; import each with its directory.

```console
$ pasejo import gopass --help
Import the secrets of a gopass store

Usage: pasejo import gopass [OPTIONS] [DIRECTORY]

Arguments:
  [DIRECTORY]  The store directory [default: $PASSWORD_STORE_DIR, else ~/.password-store if it exists, else $XDG_DATA_HOME/gopass/stores/root]

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -i, --identity <IDENTITY>  An identity file to decrypt the .age files of a store using gopass's age backend with; repeat it for several [default: $XDG_CONFIG_HOME/gopass/age/identities]
      --no-recipients        Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file
      --gpg <GPG>            The GnuPG program that decrypts the .gpg files of a store using gopass's gpg backend [default: gpg]
      --force                Overwrite secrets that already exist
      --skip-existing        Keep secrets that already exist and import only the other entries
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

gopass keeps its age identities in a keyring, `$XDG_CONFIG_HOME/gopass/age/identities` (by default `~/.config/gopass/age/identities`), an age file encrypted with a passphrase. That keyring is the default `--identity`; age asks for its passphrase. The keyring stores identities of age plugins together with their recipients on one line, which pasejo cannot read; pass the plugin's own identity file with `--identity` instead.

The plaintext of a gopass secret has the password on the first line, as pass and passage do, and is imported the same way. Secrets in the `GOPASS-SECRET-1.0` format that gopass 1.10 wrote are converted: the `Password` header becomes the first line, every other header a `<key>: <value>` line with the key in lowercase, followed by the body.

## KeePassXC

`import keepassxc-csv <FILE>` reads the CSV file that the CSV export in KeePassXC's Database menu writes. Pass `-` as the file to read standard input. The file holds every password in cleartext; delete it once the import is done.

```console
$ pasejo import keepassxc-csv --help
Import entries from a KeePassXC CSV file

Usage: pasejo import keepassxc-csv [OPTIONS] <FILE>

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

KeePassXC writes the header `"Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"` and encloses every value in double quotes. Columns are found by their header name, ignoring case and surrounding spaces and in any order. `Title`, `Username`, `Password` and `URL` are required, `Group`, `Notes` and `TOTP` are read when present, and other columns are ignored.

Each entry becomes one secret named after its title below its group, without the root group that every entry shares: the entry `Mail` in the group `Root/Work` becomes `Work/Mail`, and an entry of the root group keeps its title. An entry without a title is named after the host of its URL. The password, `login:`, `uri:` and the notes follow as for a Google Password Manager file. KeePassXC writes the TOTP settings as an `otpauth://` URL, which becomes a one-time password of the same name. A TOTP with an `encoder`, such as Steam Guard's `encoder=steam`, generates codes pasejo cannot produce and refuses the import.

## pass

`import pass [DIRECTORY]` reads a pass store directly. The directory defaults to `$PASSWORD_STORE_DIR`, else `~/.password-store`, as pass finds it. Every `.gpg` file below it is a secret named after its path without the extension, so `work/mail.gpg` becomes `work/mail`; names keep spaces, quotes and other characters as they are. The `.git` and `.extensions` directories are skipped, as pass skips them.

```console
$ pasejo import pass --help
Import the secrets of a pass store

Usage: pasejo import pass [OPTIONS] [DIRECTORY]

Arguments:
  [DIRECTORY]  The store directory [default: $PASSWORD_STORE_DIR, else ~/.password-store]

Options:
  -s, --store <STORE>  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --gpg <GPG>      The GnuPG program that decrypts the secrets [default: gpg]
      --force          Overwrite secrets that already exist
      --skip-existing  Keep secrets that already exist and import only the other entries
  -v, --verbose...     Increase logging verbosity
  -q, --quiet...       Decrease logging verbosity
  -h, --help           Print help

```

Each file is decrypted by running GnuPG once, `gpg` by default or the program `--gpg` names, with the options pass uses: `gpg --decrypt --quiet --yes --batch --compress-algo=none --no-encrypt-to -- <file>`. No shell is involved and the path is a single argument, so file names cannot be misread as options or shell syntax. GnuPG's agent asks for a passphrase or a smartcard PIN through its pinentry, as it does for pass, and the messages GnuPG writes appear on the terminal. Every file is decrypted before the store is opened; a file that GnuPG cannot decrypt refuses the whole import, naming the file and GnuPG's exit code, and so does a plaintext that is not text.

The plaintext of a secret becomes the secret as it is, without the line break that ends the file: the password on the first line and everything else below it. A file whose first line is empty has no password and refuses the import, naming the secret.

A pass store is encrypted to GnuPG keys, which cannot be recipients of a pasejo store, so `.gpg-id` files are not read. Add the age or SSH keys of everybody who should read the secrets with `recipient add`.

## passage

`import passage [DIRECTORY]` reads a passage store directly, without running passage. The directory defaults to `$PASSAGE_DIR`, else `~/.passage/store`, as passage finds it. Every `.age` file below it is a secret named after its path without the extension, so `work/mail.age` becomes `work/mail`; names keep spaces, quotes and other characters as they are. The `.git` and `.extensions` directories are skipped, as passage skips them.

```console
$ pasejo import passage --help
Import the secrets of a passage store

Usage: pasejo import passage [OPTIONS] [DIRECTORY]

Arguments:
  [DIRECTORY]  The store directory [default: $PASSAGE_DIR, else ~/.passage/store]

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -i, --identity <IDENTITY>  An identity file to decrypt the secrets with; repeat it for several [default: $PASSAGE_IDENTITIES_FILE, else ~/.passage/identities]
      --no-recipients        Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file
      --force                Overwrite secrets that already exist
      --skip-existing        Keep secrets that already exist and import only the other entries
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

The files are decrypted with the identities given by `--identity` (repeat it for several), by default passage's own identity file, `$PASSAGE_IDENTITIES_FILE`, else `~/.passage/identities`. Identity files of age plugins and passphrase-protected identity files work as elsewhere in pasejo. Every file is decrypted before the store is opened, and a file that cannot be read, decrypted or is not text refuses the whole import and names that file.

The plaintext of a secret becomes the secret as it is, without the line break that ends the file: the password on the first line and everything else below it, so fields such as `login:` or `url:` keep working. A file whose first line is empty has no password and refuses the import, naming the secret.

passage encrypts each secret to the recipients of the nearest `.age-recipients` file. The recipients of the store directory's own `.age-recipients` file are added to the store, so everybody who could read the passage store can read the imported secrets; `--no-recipients` keeps the store's recipients as they are. A pasejo store has one set of recipients, so the recipients of `.age-recipients` files in directories below are not added, and the import names those directories in a warning: every recipient of the store can read their secrets afterwards. A store on a pasejo server grants access through its organization; there, no recipients are added and the import says so.
