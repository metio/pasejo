```
$ pasejo secret-service serve --help
Own `org.freedesktop.secrets` on the session bus and serve the stores listed in the `[secret_service]` table (Linux only)

Usage: pasejo secret-service serve [OPTIONS]

Options:
      --replace     Take `org.freedesktop.secrets` over from the process that owns it, such as GNOME Keyring, instead of refusing to start
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```
