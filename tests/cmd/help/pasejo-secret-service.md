```
$ pasejo help secret-service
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
