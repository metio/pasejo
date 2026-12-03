```
$ pasejo recipient help add
Adds a recipient

Usage: pasejo recipient add [OPTIONS] <--public-key <PUBLIC_KEY>|--file <FILE>|--codeberg <CODEBERG>|--github <GITHUB>|--gitlab <GITLAB>>

Options:
  -s, --store <STORE>            Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -p, --public-key <PUBLIC_KEY>  The public key of the new recipient
  -f, --file <FILE>              Read public key of recipient from a file
      --codeberg <CODEBERG>      The Codeberg username to add as recipient
      --github <GITHUB>          The GitHub username to add as recipient
      --gitlab <GITLAB>          The GitLab username to add as recipient
  -n, --name <NAME>              The name of the new recipient
      --replace                  Replace every recipient of the store with the new ones, for example to move a store to post-quantum recipients
      --allow-classic            Accept classic recipients (age X25519, SSH, age1yubikey1, age1tag1) for a store that has none yet, although whoever breaks their keys with a quantum computer could decrypt the store
  -v, --verbose...               Increase logging verbosity
  -q, --quiet...                 Decrease logging verbosity
  -h, --help                     Print help

```

```
$ pasejo recipient add --help
Adds a recipient

Usage: pasejo recipient add [OPTIONS] <--public-key <PUBLIC_KEY>|--file <FILE>|--codeberg <CODEBERG>|--github <GITHUB>|--gitlab <GITLAB>>

Options:
  -s, --store <STORE>            Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -p, --public-key <PUBLIC_KEY>  The public key of the new recipient
  -f, --file <FILE>              Read public key of recipient from a file
      --codeberg <CODEBERG>      The Codeberg username to add as recipient
      --github <GITHUB>          The GitHub username to add as recipient
      --gitlab <GITLAB>          The GitLab username to add as recipient
  -n, --name <NAME>              The name of the new recipient
      --replace                  Replace every recipient of the store with the new ones, for example to move a store to post-quantum recipients
      --allow-classic            Accept classic recipients (age X25519, SSH, age1yubikey1, age1tag1) for a store that has none yet, although whoever breaks their keys with a quantum computer could decrypt the store
  -v, --verbose...               Increase logging verbosity
  -q, --quiet...                 Decrease logging verbosity
  -h, --help                     Print help

```

```
$ pasejo recipient add --allow-classic -h
Adds a recipient

Usage: pasejo recipient add [OPTIONS] <--public-key <PUBLIC_KEY>|--file <FILE>|--codeberg <CODEBERG>|--github <GITHUB>|--gitlab <GITLAB>>

Options:
  -s, --store <STORE>            Optional name of store to use. Defaults to the default store or the first one defined in the local user configuration
  -p, --public-key <PUBLIC_KEY>  The public key of the new recipient
  -f, --file <FILE>              Read public key of recipient from a file
      --codeberg <CODEBERG>      The Codeberg username to add as recipient
      --github <GITHUB>          The GitHub username to add as recipient
      --gitlab <GITLAB>          The GitLab username to add as recipient
  -n, --name <NAME>              The name of the new recipient
      --replace                  Replace every recipient of the store with the new ones, for example to move a store to post-quantum recipients
      --allow-classic            Accept classic recipients (age X25519, SSH, age1yubikey1, age1tag1) for a store that has none yet, although whoever breaks their keys with a quantum computer could decrypt the store
  -v, --verbose...               Increase logging verbosity
  -q, --quiet...                 Decrease logging verbosity
  -h, --help                     Print help

```
