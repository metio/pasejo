```
$ pasejo help passkey setting
Show or change whether the store accepts passkeys

Usage: pasejo passkey setting [OPTIONS] [VALUE]

Arguments:
  [VALUE]
          The new setting; without it, the current one is shown

          Possible values:
          - allow:   Accept passkeys, whoever reads the store
          - refuse:  Refuse new passkeys
          - default: Accept passkeys only while a single person reads the store

Options:
  -s, --store <STORE>
          Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration

  -v, --verbose...
          Increase logging verbosity

  -q, --quiet...
          Decrease logging verbosity

  -h, --help
          Print help (see a summary with '-h')

```
