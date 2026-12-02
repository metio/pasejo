# `pasejo systemd-credential`

The `systemd-credential` subcommand hands secrets to systemd services as [credentials](https://systemd.io/CREDENTIALS/), so a service reads its key or password from `$CREDENTIALS_DIRECTORY` and never runs pasejo itself. Its help output looks like this:

```console
$ pasejo systemd-credential --help
Hand secrets to systemd units as credentials

Usage: pasejo systemd-credential [OPTIONS] <COMMAND>

Commands:
  serve  Answer one systemd credential request on standard input
  help   Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

## How a service receives a secret

A service names a unix socket in `LoadCredential=`:

```ini
[Service]
LoadCredential=tik-metio-key:%t/pasejo/credentials.sock
```

When the service starts, its service manager connects to that socket and reads the credential from the connection until the other end closes it. It stores what it read as a file of mode `0400` named after the credential in the service's `$CREDENTIALS_DIRECTORY`, a read-only directory only the service sees. A connection that closes without sending anything gives an empty file, and the service still starts (observed with systemd 259); only a socket nobody listens on keeps the service from starting. A service must therefore treat an empty credential as a missing one.

`pasejo systemd-credential serve` answers one such connection on its standard input. Run it from a socket unit with `Accept=yes`, so every connection starts one instance of a service with `StandardInput=socket`. [`pasejo-credentials.socket`](https://github.com/metio/pasejo/blob/main/dev/systemd/pasejo-credentials.socket) and [`pasejo-credentials@.service`](https://github.com/metio/pasejo/blob/main/dev/systemd/pasejo-credentials@.service) are such a pair for a user's service manager. Copy both into `~/.config/systemd/user/`, adjust the paths in the service, then enable the socket:

```shell
systemctl --user daemon-reload
systemctl --user enable --now pasejo-credentials.socket
```

Standard output and standard error of the service must go to the journal. With `StandardInput=socket` they otherwise inherit the connection, and any log line would become part of the credential; `serve` refuses to answer when either of them is the connection.

## The allowlist

`serve` answers only the units and credentials listed in the configuration file, each naming the store and the secret it reads:

```toml
[[systemd_credentials]]
unit = "tik-backend.service"
credential = "tik-metio-key"
store = "personal"
secret = "tik/metio/claude"
```

`unit` and `credential` must match exactly, including the unit's type suffix. The service receives the whole secret, every line of it, byte for byte. An entry needs all four fields and refuses unknown ones, and a unit and credential listed twice are refused, so a misspelt entry never widens what a service receives.

## Checks

For every connection, `serve`:

1. reads the unit and the credential from the peer's address. systemd connects from the abstract address `@<random>/unit/<unit>/<credential>`, and a peer bound to any other address is refused;
2. asks the kernel which process is connected, through the pidfd that `SO_PEERPIDFD` returns (Linux 6.5 and later), and refuses a peer running as another user;
3. reads that process's control group and refuses the request unless it is the cgroup of the unit the address names, directly below the slices of the same user's service manager. A peer that exits while it is checked, and whose process id another process could take over, is refused too, and so is every peer on a kernel without `SO_PEERPIDFD`;
4. looks up the unit and credential in the allowlist;
5. decrypts the store and sends the secret.

A refused connection receives nothing and is closed, so the service finds its credential empty. The reason goes to the journal of the `serve` instance, and `serve` exits with status 1. Each credential it sends is logged there with the unit's name, never with its value.

`serve` reads file stores only and runs no pull hooks, because a service start should not wait for the network. It leaves out passphrase-protected identities, since nobody is there to type the passphrase; plugin identities, such as those of `age-plugin-yubikey`, answer a request for a PIN or a confirmation only through pinentry, as `browser host` does. A YubiKey with a touch policy therefore needs a touch for every credential a service loads.

## Threat model

The checks keep one service from loading another service's credentials. A service that is compromised can connect to the socket and name another unit in its address, but the kernel still places it in its own control group, so it receives nothing. A service whose sandbox hides the socket, for example through `ProtectHome=` or `InaccessiblePaths=`, cannot even connect.

They do not protect a secret from a process that runs as the same user without a sandbox. Such a process can move itself into the control group of any of the user's services, connect as that service, and read what it receives. It can also read the user's identity files and run `pasejo secret show` directly. Keep secrets a same-user process must not reach behind an identity that needs a person, such as a YubiKey with a touch policy.

The allowlist itself is part of the configuration file, which every pasejo command of the same user may rewrite.
