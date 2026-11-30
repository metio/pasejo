```
$ pasejo import help gopass
Import the secrets of a gopass store

Usage: pasejo import gopass [OPTIONS] [DIRECTORY]

Arguments:
  [DIRECTORY]  The store directory [default: $PASSWORD_STORE_DIR, else ~/.password-store if it exists, else $XDG_DATA_HOME/gopass/stores/root]

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -i, --identity <IDENTITY>  An identity file to decrypt the .age files of a store using gopass's age backend with; repeat it for several [default: $XDG_CONFIG_HOME/gopass/age/identities]
      --no-recipients        Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file
      --gpg <GPG>            The GnuPG program that decrypts the .gpg files of a store using gopass's gpg backend [default: gpg]
      --force                Overwrite secrets that already exist
      --skip-existing        Keep secrets that already exist and import only the other entries
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```
