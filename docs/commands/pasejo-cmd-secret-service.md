# `pasejo secret-service`

The `secret-service` subcommand serves store files to desktop applications as the [freedesktop Secret Service](https://specifications.freedesktop.org/secret-service/), the D-Bus interface that GNOME Keyring and KWallet implement and that libsecret, `secret-tool`, Python's `secretstorage`, Chromium, Evolution and many other programs use to keep passwords. Serving is available on Linux only. Its help output looks like this:

```console
$ pasejo secret-service --help
Serve stores to desktop applications as the freedesktop Secret Service

Usage: pasejo secret-service [OPTIONS] <COMMAND>

Commands:
  serve    Own `org.freedesktop.secrets` on the session bus and serve the stores listed in the `[secret_service]` table (Linux only)
  install  Write the D-Bus activation file and the systemd user unit, without enabling either (Linux only)
  log      Show which values the Secret Service released to which process
  help     Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

## Configuration

Nothing is exported until it is listed. The `[secret_service]` table of the configuration names the stores the service exports, one `[[secret_service.collections]]` entry per store, and the one the `default` alias points to, which is where applications put new passwords:

```toml
[secret_service]
default = "desktop"
lock_after_seconds = 900
push_debounce_seconds = 30

[[secret_service.collections]]
store = "desktop"
label = "Desktop"
prefix = "apps/"
unlock_at_start = true
lock_on_screen_lock = true
unlock_on_search = true
```

Each listed store must be a store file registered with `pasejo store add`; stores on a pasejo server are refused. Every store becomes one collection:

- `label` is the collection's name in applications, the store's name when unset.
- `prefix` limits the collection to secrets whose names start with it, and new items are created below it. Without a prefix the whole store is exported.
- `unlock_at_start` decrypts the store as soon as the service starts (default `false`). It is meant for identities that decrypt without asking anything, such as an unencrypted identity file or a hardware key without touch or PIN policy.
- `lock_after_seconds` locks the collection after that many seconds without use; it falls back to the table's `lock_after_seconds`, which defaults to 900. `0` never locks it for idleness.
- `lock_on_screen_lock` locks the collection when logind reports that your session locks its screen or that the system goes to sleep (default `true`).
- `unlock_on_search` lets a search unlock a locked collection on the spot instead of returning nothing (default `true`). libsecret and most applications search first and never ask for an unlock, so turning this off means they find nothing until something else unlocks the collection.

`push_debounce_seconds` (default 30) delays the push hooks after a change, so a burst of changes is pushed once. Pending pushes run before the service exits.

Besides the listed stores, the service has a `session` collection held only in memory, which applications use for values that should not outlive the login session.

## Unlocking

A collection starts locked. It unlocks when an application calls `Unlock`, when a search reaches it and `unlock_on_search` allows it, or at start with `unlock_at_start`. Unlocking runs the store's pull hooks and decrypts the store with its identities. The service never asks for a passphrase: passphrase-protected identity files and encrypted SSH keys are skipped, as in the browser host. A plugin-backed identity that asks for nothing unlocks without any interaction; one that asks for a PIN or a confirmation asks through pinentry, using `PINENTRY_PROGRAM` or `pinentry` on the `PATH`, and fails when neither exists. The decrypted store stays in the service's memory until the collection locks. When the store file changes underneath, for example through `pasejo secret add` or a pull, the service decrypts it again the next time it is used.

Unattended unlock has a cost: while a collection is unlocked, every program running as your user can read every item in it over D-Bus, exactly as with GNOME Keyring. `unlock_at_start` together with an identity that needs no interaction keeps the store readable to them from login onward. Pick the exported stores and prefixes with that in mind, and keep stores that hold more than desktop application passwords out of the table.

## Items

Each secret below the prefix is one item. Items created through the Secret Service get names like `apps/org.gnome.Evolution/mail-3f9a1c`, built from the application's schema and the item's label. Their labels, attributes and content types are kept in the store, encrypted with it. Secrets written with `pasejo secret add` appear as items labelled with their name and matched by the generic schema. Writes take the store lock like every other pasejo command, so the service and the CLI never overwrite each other's changes.

## Starting the service

`secret-service serve` takes the name `org.freedesktop.secrets` on the session bus and serves until interrupted. It refuses to start while another program, such as gnome-keyring-daemon or KWallet, owns the name; `--replace` takes the name over from it instead, when the owner allows that; an owner that does not is named in the error, and has to be stopped first. A service that loses the name to another program exits.

`secret-service install` writes a D-Bus activation file, which starts the service when the first application asks for it, and a systemd user unit, which starts it with the graphical session once enabled. Neither file is enabled by the command. `--pinentry` writes `PINENTRY_PROGRAM` into the unit, and `PASEJO_CONFIG` is written into it when set. `--print` prints both files instead of writing them.

## Release log

Every value the service hands to an application, and every item it creates, changes or deletes, is recorded first in a local release log, and an access that cannot be recorded is refused. `secret-service log` prints it, naming the time (UTC), the action, the store, the secret, the item's label and the process that asked, with its process id and bus name. Values are never written to the log.

```console
$ pasejo secret-service log
Time	Action	Store	Secret	Label	Process
2026-12-03T08:15:00Z	read	desktop	org.freedesktop.Secret.Generic/mail-0a1b2c	Mail	/usr/bin/evolution (4242, :1.42)

```
