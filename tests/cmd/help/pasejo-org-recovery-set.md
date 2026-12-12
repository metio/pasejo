```
$ pasejo org recovery help set
Set the age recipient whose identity the organization keeps offline

Usage: pasejo org recovery set [OPTIONS] <RECIPIENT>

Arguments:
  <RECIPIENT>  The age recipient

Options:
      --allow-classic  Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store of the organization
  -o, --org <ORG>      Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...     Increase logging verbosity
  -q, --quiet...       Decrease logging verbosity
  -h, --help           Print help

```

```
$ pasejo org recovery set --help
Set the age recipient whose identity the organization keeps offline

Usage: pasejo org recovery set [OPTIONS] <RECIPIENT>

Arguments:
  <RECIPIENT>  The age recipient

Options:
      --allow-classic  Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store of the organization
  -o, --org <ORG>      Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...     Increase logging verbosity
  -q, --quiet...       Decrease logging verbosity
  -h, --help           Print help

```

```
$ pasejo org recovery set -h
Set the age recipient whose identity the organization keeps offline

Usage: pasejo org recovery set [OPTIONS] <RECIPIENT>

Arguments:
  <RECIPIENT>  The age recipient

Options:
      --allow-classic  Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store of the organization
  -o, --org <ORG>      Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...     Increase logging verbosity
  -q, --quiet...       Decrease logging verbosity
  -h, --help           Print help

```
