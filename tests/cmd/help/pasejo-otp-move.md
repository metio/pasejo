```
$ pasejo otp help move
Move a one-time password from old-path to new-path

Usage: pasejo otp move [OPTIONS] <CURRENT_PATH> <NEW_PATH>

Arguments:
  <CURRENT_PATH>  The current path of the secret
  <NEW_PATH>      The new path of the secret

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Move the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

```
$ pasejo otp move --help
Move a one-time password from old-path to new-path

Usage: pasejo otp move [OPTIONS] <CURRENT_PATH> <NEW_PATH>

Arguments:
  <CURRENT_PATH>  The current path of the secret
  <NEW_PATH>      The new path of the secret

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Move the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

```
$ pasejo otp move -h
Move a one-time password from old-path to new-path

Usage: pasejo otp move [OPTIONS] <CURRENT_PATH> <NEW_PATH>

Arguments:
  <CURRENT_PATH>  The current path of the secret
  <NEW_PATH>      The new path of the secret

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Move the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```
