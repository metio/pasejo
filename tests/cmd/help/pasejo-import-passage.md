```
$ pasejo import help passage
Import the secrets of a passage store

Usage: pasejo import passage [OPTIONS] [DIRECTORY]

Arguments:
  [DIRECTORY]  The store directory [default: $PASSAGE_DIR, else ~/.passage/store]

Options:
  -s, --store <STORE>        Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -i, --identity <IDENTITY>  An identity file to decrypt the secrets with; repeat it for several [default: $PASSAGE_IDENTITIES_FILE, else ~/.passage/identities]
      --no-recipients        Keep the store's recipients as they are instead of adding those of the directory's .age-recipients file
      --force                Overwrite secrets that already exist
      --skip-existing        Keep secrets that already exist and import only the other entries
  -v, --verbose...           Increase logging verbosity
  -q, --quiet...             Decrease logging verbosity
  -h, --help                 Print help

```
