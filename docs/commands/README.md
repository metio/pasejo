# pasejo commands

The `pasejo` command-line tool provides a set of commands to manage secrets, identities, recipients, and configuration options. This document provides an overview of the available commands and their usage.

The following commands are available in `pasejo`:

- [audit](./pasejo-cmd-audit.md): Read and verify an organization's audit trail
- [browser](./pasejo-cmd-browser.md): Browser integration (query, native-messaging host, manifest install)
- [config](./pasejo-cmd-config.md): Manage `pasejo` configuration
- [docker-credential](./pasejo-cmd-docker-credential.md): Answer Docker's and Podman's registry credential requests from a store
- [exec](./pasejo-cmd-exec.md): Run a command with values from secrets in its environment
- [export](./pasejo-cmd-export.md): Export passwords to another password manager
- [git-credential](./pasejo-cmd-git-credential.md): Answer git's credential requests from a store
- [hook](./pasejo-cmd-hook.md): Manage synchronization hooks
- [identity](./pasejo-cmd-identity.md): Manage identities
- [import](./pasejo-cmd-import.md): Import passwords from another password manager
- [org](./pasejo-cmd-org.md): Manage organizations on a pasejo server
- [otp](./pasejo-cmd-otp.md): Manage one-time passwords
- [passkey](./pasejo-cmd-passkey.md): Manage passkeys
- [recipient](./pasejo-cmd-recipient.md): Manage recipients
- [secret](./pasejo-cmd-secret.md): Manage secrets
- [secret-service](./pasejo-cmd-secret-service.md): Serve stores to desktop applications as the freedesktop Secret Service
- [server](./pasejo-cmd-server.md): Sign in to pasejo servers
- [store](./pasejo-cmd-store.md): Manage stores
- [systemd-credential](./pasejo-cmd-systemd-credential.md): Hand secrets to systemd services as credentials (Linux)

## Environment variables

`pasejo` reads a few environment variables in addition to its command-line flags:

- `PASEJO_CONFIG`: path to the configuration file. Overrides the OS-standard config directory.
- `PASEJO_DEFAULT_STORE`: name of the store to use when no `--store` is given. Takes precedence over the config's `default_store`.
- `PASEJO_DATA_DIR`: directory for pasejo's local data (e.g. hook throttle timestamps). Overrides the OS-standard data directory.
- `PASEJO_DISABLE_HOOK_THROTTLING`: when set, pull/push hooks run on every invocation instead of being rate-limited by their configured interval.
- `PASEJO_HOOK_LOCKED_STORES`: set by pasejo on the pull hooks it runs, naming the lock files of the stores that stay locked meanwhile. `git-credential` and `docker-credential` read it to give no answer from such a store instead of waiting for it. Do not set it yourself.
- `CODEBERG_HOST`, `GITHUB_HOST`, `GITLAB_HOST`: override the host the `recipient add --codeberg/--github/--gitlab` username lookups query, for self-hosted instances. A bare host (`git.example.com`) keeps the default `https://` scheme; include a scheme (`http://git.example.com:3000`) to reach an instance over plain HTTP or a non-standard port.

Hooks do not inherit the variables that tie git to one repository (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE` and the others `git rev-parse --local-env-vars` lists), so a hook acts on the repository of the store even when git itself started pasejo.

## Concurrency

Operations on a **store file** (add/show/edit a secret, OTP, recipient, merge, export, the browser host, …) take an exclusive advisory lock for the pull hooks and the decrypt → mutate → encrypt window, so concurrent pasejo invocations against the same store are safe and never lose a write, including changes a pull hook brings in. The lock is held on a sidecar file next to the store, named after the store file with `.lock` appended (`pasejo.store.lock` for `pasejo.store`). pasejo creates it on first use and never removes it. It carries no data; when the store lives in a Git repository, add it to `.gitignore` (see [Using pasejo with Git](../guides/how-to-use-pasejo-with-git.md)). Push hooks run after the lock is released.

Because pull hooks run while the lock is held, a pull hook must not run a pasejo command against the same store: that command would wait for the lock its own caller holds. [`git-credential`](./pasejo-cmd-git-credential.md) and [`docker-credential`](./pasejo-cmd-docker-credential.md) are the exceptions: they recognize this case and hand out no credential. The `store merge` driver Git runs during a `git pull` is unaffected, because Git hands it a temporary copy of the store rather than the store file itself.

The **configuration file** (the registry of stores, identities, and hooks that `store add` / `store remove` / `store set-default` and `identity` / `recipient` / `hook` edits write) is **not** locked. Running two configuration-mutating commands at the very same moment is unsupported: each reads the config, applies its change, and rewrites the whole file, so the later writer wins and the earlier change is lost. The writes are individually atomic (no torn or truncated file), and a single human running commands one after another is never affected — only genuinely simultaneous mutations race. Serialize configuration changes if you script them.
