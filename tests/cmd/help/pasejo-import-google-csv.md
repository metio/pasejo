```
$ pasejo import help google-csv
Import passwords from a Google Password Manager CSV file

Usage: pasejo import google-csv [OPTIONS] <FILE>

Arguments:
  <FILE>  The CSV file to import, or - to read standard input

Options:
  -s, --store <STORE>                Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --force                        Overwrite secrets that already exist
      --skip-existing                Keep secrets that already exist and import only the other rows
      --username-key <USERNAME_KEY>  The field name for usernames [default: login]
      --uri-key <URI_KEY>            The field name for URLs [default: uri]
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

```
$ pasejo import google-csv --help
Import passwords from a Google Password Manager CSV file

Usage: pasejo import google-csv [OPTIONS] <FILE>

Arguments:
  <FILE>  The CSV file to import, or - to read standard input

Options:
  -s, --store <STORE>                Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --force                        Overwrite secrets that already exist
      --skip-existing                Keep secrets that already exist and import only the other rows
      --username-key <USERNAME_KEY>  The field name for usernames [default: login]
      --uri-key <URI_KEY>            The field name for URLs [default: uri]
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

```
$ pasejo import google-csv -h
Import passwords from a Google Password Manager CSV file

Usage: pasejo import google-csv [OPTIONS] <FILE>

Arguments:
  <FILE>  The CSV file to import, or - to read standard input

Options:
  -s, --store <STORE>                Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --force                        Overwrite secrets that already exist
      --skip-existing                Keep secrets that already exist and import only the other rows
      --username-key <USERNAME_KEY>  The field name for usernames [default: login]
      --uri-key <URI_KEY>            The field name for URLs [default: uri]
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```
