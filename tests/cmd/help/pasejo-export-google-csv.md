```
$ pasejo export help google-csv
Export all passwords of a store as a Google Password Manager CSV file

Usage: pasejo export google-csv [OPTIONS]

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --username-keys <USERNAME_KEYS>  Field names whose first match becomes the username column [default: login email username]
      --uri-keys <URI_KEYS>            Field names whose first match becomes the url column [default: uri url link site]
      --out <OUT>                      Write the export to this file (created mode 0600 on Unix) instead of stdout
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -h, --help                           Print help

```

```
$ pasejo export google-csv --help
Export all passwords of a store as a Google Password Manager CSV file

Usage: pasejo export google-csv [OPTIONS]

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --username-keys <USERNAME_KEYS>  Field names whose first match becomes the username column [default: login email username]
      --uri-keys <URI_KEYS>            Field names whose first match becomes the url column [default: uri url link site]
      --out <OUT>                      Write the export to this file (created mode 0600 on Unix) instead of stdout
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -h, --help                           Print help

```

```
$ pasejo export google-csv -h
Export all passwords of a store as a Google Password Manager CSV file

Usage: pasejo export google-csv [OPTIONS]

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
      --username-keys <USERNAME_KEYS>  Field names whose first match becomes the username column [default: login email username]
      --uri-keys <URI_KEYS>            Field names whose first match becomes the url column [default: uri url link site]
      --out <OUT>                      Write the export to this file (created mode 0600 on Unix) instead of stdout
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -h, --help                           Print help

```
