```
$ pasejo import help pass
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
