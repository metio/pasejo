```
$ pasejo secret help generate
Generate a secret and add it into the store

Usage: pasejo secret generate [OPTIONS] <SECRET_PATH>

Arguments:
  <SECRET_PATH>  The path of the secret within the selected store

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -f, --force                          Overwrite an existing secrets without prompting
  -i, --inplace                        Overwrite just the password of an existing secret without prompting
  -c, --clip                           Copy the generated password to the clipboard
  -l, --length <LENGTH>                The length of the generated passwords [default: 25]
  -n, --numbers                        Passwords are allowed to, or must if the strict is true, contain a number
      --no-numbers                     Passwords must not contain a number
  -j, --lowercase-letters              Passwords are allowed to, or must if the strict is true, contain a lowercase letter
      --no-lowercase-letters           Passwords must not contain a lowercase letter
  -u, --uppercase-letters              Passwords are allowed to, or must if the strict is true, contain an uppercase letter
      --no-uppercase-letters           Passwords must not contain an uppercase letter
  -y, --symbols                        Passwords are allowed to, or must if the strict is true, contain a symbol
  -w, --spaces                         Passwords are allowed to, or must if the strict is true, contain a space
  -e, --exclude-similar-characters     Whether to exclude similar characters, iI1loO0"'`|`
      --no-exclude-similar-characters  Allow similar characters, iI1loO0"'`|`
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -t, --strict                         Whether the password rules are strict
      --no-strict                      Passwords are allowed to, but do not have to, contain every enabled kind of character
  -h, --help                           Print help

```

```
$ pasejo secret generate --help
Generate a secret and add it into the store

Usage: pasejo secret generate [OPTIONS] <SECRET_PATH>

Arguments:
  <SECRET_PATH>  The path of the secret within the selected store

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -f, --force                          Overwrite an existing secrets without prompting
  -i, --inplace                        Overwrite just the password of an existing secret without prompting
  -c, --clip                           Copy the generated password to the clipboard
  -l, --length <LENGTH>                The length of the generated passwords [default: 25]
  -n, --numbers                        Passwords are allowed to, or must if the strict is true, contain a number
      --no-numbers                     Passwords must not contain a number
  -j, --lowercase-letters              Passwords are allowed to, or must if the strict is true, contain a lowercase letter
      --no-lowercase-letters           Passwords must not contain a lowercase letter
  -u, --uppercase-letters              Passwords are allowed to, or must if the strict is true, contain an uppercase letter
      --no-uppercase-letters           Passwords must not contain an uppercase letter
  -y, --symbols                        Passwords are allowed to, or must if the strict is true, contain a symbol
  -w, --spaces                         Passwords are allowed to, or must if the strict is true, contain a space
  -e, --exclude-similar-characters     Whether to exclude similar characters, iI1loO0"'`|`
      --no-exclude-similar-characters  Allow similar characters, iI1loO0"'`|`
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -t, --strict                         Whether the password rules are strict
      --no-strict                      Passwords are allowed to, but do not have to, contain every enabled kind of character
  -h, --help                           Print help

```

```
$ pasejo secret generate -h
Generate a secret and add it into the store

Usage: pasejo secret generate [OPTIONS] <SECRET_PATH>

Arguments:
  <SECRET_PATH>  The path of the secret within the selected store

Options:
  -s, --store <STORE>                  Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -f, --force                          Overwrite an existing secrets without prompting
  -i, --inplace                        Overwrite just the password of an existing secret without prompting
  -c, --clip                           Copy the generated password to the clipboard
  -l, --length <LENGTH>                The length of the generated passwords [default: 25]
  -n, --numbers                        Passwords are allowed to, or must if the strict is true, contain a number
      --no-numbers                     Passwords must not contain a number
  -j, --lowercase-letters              Passwords are allowed to, or must if the strict is true, contain a lowercase letter
      --no-lowercase-letters           Passwords must not contain a lowercase letter
  -u, --uppercase-letters              Passwords are allowed to, or must if the strict is true, contain an uppercase letter
      --no-uppercase-letters           Passwords must not contain an uppercase letter
  -y, --symbols                        Passwords are allowed to, or must if the strict is true, contain a symbol
  -w, --spaces                         Passwords are allowed to, or must if the strict is true, contain a space
  -e, --exclude-similar-characters     Whether to exclude similar characters, iI1loO0"'`|`
      --no-exclude-similar-characters  Allow similar characters, iI1loO0"'`|`
  -v, --verbose...                     Increase logging verbosity
  -q, --quiet...                       Decrease logging verbosity
  -t, --strict                         Whether the password rules are strict
      --no-strict                      Passwords are allowed to, but do not have to, contain every enabled kind of character
  -h, --help                           Print help

```
