```
$ pasejo otp help copy
Copy a one-time password from old-path to new-path

Usage: pasejo otp copy [OPTIONS] <SOURCE_PATH> <TARGET_PATH>

Arguments:
  <SOURCE_PATH>  The source path of the one-time password
  <TARGET_PATH>  The target path of the one-time password

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Copy the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

```
$ pasejo otp copy --help
Copy a one-time password from old-path to new-path

Usage: pasejo otp copy [OPTIONS] <SOURCE_PATH> <TARGET_PATH>

Arguments:
  <SOURCE_PATH>  The source path of the one-time password
  <TARGET_PATH>  The target path of the one-time password

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Copy the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```

```
$ pasejo otp copy -h
Copy a one-time password from old-path to new-path

Usage: pasejo otp copy [OPTIONS] <SOURCE_PATH> <TARGET_PATH>

Arguments:
  <SOURCE_PATH>  The source path of the one-time password
  <TARGET_PATH>  The target path of the one-time password

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --to-store <TO_STORE>  Copy the one-time password into this store instead of the selected one
  -f, --force                Overwrite an existing one-time password without prompting
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```
