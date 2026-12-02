```
$ pasejo secret-service install --help
Write the D-Bus activation file and the systemd user unit, without enabling either (Linux only)

Usage: pasejo secret-service install [OPTIONS]

Options:
      --binary <BINARY>      The pasejo binary the files start; this binary when unset
      --pinentry <PINENTRY>  The pinentry program identities ask through, written into the unit as `PINENTRY_PROGRAM`
      --print                Print both files instead of writing them
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```
