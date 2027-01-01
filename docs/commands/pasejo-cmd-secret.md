# `pasejo secret`

The `secret` subcommand is used to manage secrets. Its help output looks like this:

```console
$ pasejo secret --help
Manage secrets

Usage: pasejo secret [OPTIONS] <COMMAND>

Commands:
  add       Add a new secret or overwrite an existing one
  audit     Audit password strength of secrets
  copy      Copy secret from old-path to new-path
  edit      Edit an existing secret
  generate  Generate a secret and add it into the store
  grep      Grep for a search-string in secrets when decrypted
  list      List all secrets
  move      Move secret from old-path to new-path
  remove    Remove an existing secret
  resolve   Print values from secrets as JSON, for references read from stdin
  show      Show secret
  help      Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

`secret copy` and `secret move` take `--to-store NAME` to copy or move the secret into another store, under the same or a new path; `--store` still selects the source. Both stores stay locked until both are written, and their pull and push hooks run. When the target store has other readers than the source (other recipients, other people with a grant on a remote store, or a file store against a remote store), pasejo names the target's readers before it writes. A move writes the target first and removes the secret from the source afterwards; if that removal fails, pasejo says so and the secret is in both stores. Copying out of a remote store into a file store or another organization's store counts as an export under the organization's policy.

`secret show` prints the requested secret in cleartext to stdout — there is no acknowledgement prompt the way `store decrypt` has one, because a single secret is the intended unit of retrieval. Use `--clip` to copy it to the clipboard instead (auto-cleared after a delay), `--qrcode` to render it as a QR code, `--line N` to print just one line (1-indexed; negatives count from the end, `-1` is the last line), or `--skip-lines N` to drop the first N lines (the convention is that the password is line 1, so `--skip-lines 1` returns just the metadata), or `--field KEY` to print the value of a `KEY: value` line without surrounding whitespace. Field keys compare exactly, and when a key repeats, the last line wins. A `--line` value outside the secret's range prints nothing and exits 0 rather than erroring, so a missing line is indistinguishable from an empty one; a missing field is an error.

`secret grep` lists the paths of the secrets whose value contains the search string, and prints their values as well with `--show-values`. `secret audit` prints a strength score for one secret or for every secret in the store. Both read every value they search or score, so on a remote store the organization's [policies](./pasejo-cmd-org.md) for reading values apply to them, and `--show-values` counts as printing a value.

`secret add --multiline` and `secret edit` open the secret in `$VISUAL`, else `$EDITOR`, else `nano` (`notepad` on Windows), through a temporary file. A blank variable counts as unset. The value is read the way git reads it: a value without shell metacharacters names the program, and any other value is a command line that `/bin/sh` runs with the file name appended as a separate argument, so `EDITOR="code --wait"` and `EDITOR="emacsclient -t"` work. A value that names an existing file is run as that program even when its path contains spaces, and a relative program path such as `./bin/editor` is resolved against the directory pasejo was started in. On Windows there is no `/bin/sh`, so the value is split on whitespace and double quotes group a path that contains spaces, as in `"C:\Program Files\Notepad++\notepad++.exe" -multiInst`. Editors that open a window and return at once need their wait flag, such as `code --wait`, `subl -w` or `gvim -f`; without it the editor returns before anything is saved and pasejo reports the secret as not changed.

Each edit gets a fresh directory, mode `0700` (owner-only), holding one file, mode `0600`. The directory is created in `$XDG_RUNTIME_DIR` when it is set to an absolute path, else in `/dev/shm`; on most Linux systems both are RAM-backed. When neither accepts the directory, as on macOS and Windows, pasejo prints a warning and uses the system temp directory, which may be stored on disk. The editor starts in that directory, so it works even when the directory pasejo was started in has been deleted, and it finds no project-local editor configuration there. After the editor exits, every file in the directory, including swap and backup files the editor left next to the secret, is overwritten with zeros and removed, and so is the directory. On Unix pasejo also overwrites the original file when the editor saved by writing a new file and renaming it over the old one, or deleted it. Ctrl-C, `SIGTERM` and `SIGHUP` that arrive while the editor is open do not end pasejo; they leave the secret unchanged after the editor exits.

The edited text is stored when the editor exits with status 0. Trailing line breaks are removed, and when the secret had no CRLF line endings, CRLF line endings the editor wrote become LF. The secret is left unchanged when the editor exits with a non-zero status or is ended by a signal, when it removes the file or replaces it with a symlink or a directory, when the text is not valid UTF-8, and when the text is empty; use `secret remove` to remove a secret. When the editor saves the secret as it was, pasejo says so and does not rewrite the store or run push hooks. Some exposures remain: `SIGKILL`, a power loss or a crash while the editor is open skips the cleanup; editors may write swap, backup or undo files outside the directory, as Neovim does under `~/.local/state/nvim`; and on Windows the original file is not overwritten after a rename save.

`secret resolve` looks up several values at once for programs that pass them on, such as a task runner that sets environment variables. It reads a JSON object from stdin that maps names, such as environment variable names, to references, and prints a JSON object that maps the same names to the values:

```sh
echo '{"TOKEN": {"secret": "api/github.com/token"}, "DB_USER": {"secret": "db/prod", "store": "work", "field": "username"}}' | pasejo secret resolve
```

```json
{"DB_USER":"alice","TOKEN":"ghp_…"}
```

A reference names its `secret` and optionally a `store`; without one, the store `--store` selects applies. It may add either `line`, counted as for `--line`, or `field`, read as for `--field`. Without either, it selects line 1, the password. The names are labels of the caller's choosing, repeated in the output and in error messages, so they need not be valid variable names. Each store is decrypted once, however many references point into it. The output is all or nothing: a malformed input, an unknown store, or a missing secret, line or field prints nothing to stdout and exits non-zero with an error that names the reference. Unlike `secret show`, a line outside the secret's range is an error here, since an empty value would pass for a real one. [`pasejo exec`](./pasejo-cmd-exec.md) uses the same lookup to run a command with the values in its environment.

Programs that start `secret resolve` usually capture its stderr, so no terminal shows a prompt. When stderr is not a terminal, every question an identity asks goes to pinentry: the PIN or the touch confirmation of a plugin-backed identity such as a YubiKey, and the passphrase of an encrypted identity file. pasejo starts the program `PINENTRY_PROGRAM` names, else `pinentry` from `PATH`, and a dialog cancels itself after 30 seconds. Without a pinentry, plugin requests are refused, so the plugin reports its own error, and encrypted identity files are left out; when every identity of the store is encrypted, the command fails with an error that says so. It never prompts on the terminal it may share with the program that started it. When stderr is a terminal, the questions appear there as for any other command; stdin plays no part in the choice, since it carries the references.
