```
$ pasejo server help keys
Change the age recipient this device's store keys are wrapped to, in every organization of a server, without a new approval

Usage: pasejo server keys [OPTIONS] [URL]

Arguments:
  [URL]  The server's base URL. Defaults to the only registered server

Options:
      --recipient <RECIPIENT>  The new age recipient. Defaults to the recipient of the first global identity
      --allow-classic          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
  -v, --verbose...             Increase logging verbosity
  -q, --quiet...               Decrease logging verbosity
  -h, --help                   Print help

```

```
$ pasejo server keys --help
Change the age recipient this device's store keys are wrapped to, in every organization of a server, without a new approval

Usage: pasejo server keys [OPTIONS] [URL]

Arguments:
  [URL]  The server's base URL. Defaults to the only registered server

Options:
      --recipient <RECIPIENT>  The new age recipient. Defaults to the recipient of the first global identity
      --allow-classic          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
  -v, --verbose...             Increase logging verbosity
  -q, --quiet...               Decrease logging verbosity
  -h, --help                   Print help

```

```
$ pasejo server keys -h
Change the age recipient this device's store keys are wrapped to, in every organization of a server, without a new approval

Usage: pasejo server keys [OPTIONS] [URL]

Arguments:
  [URL]  The server's base URL. Defaults to the only registered server

Options:
      --recipient <RECIPIENT>  The new age recipient. Defaults to the recipient of the first global identity
      --allow-classic          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
  -v, --verbose...             Increase logging verbosity
  -q, --quiet...               Decrease logging verbosity
  -h, --help                   Print help

```
