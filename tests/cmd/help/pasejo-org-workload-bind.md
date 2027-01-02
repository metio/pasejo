```
$ pasejo org workload help bind
Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding

Usage: pasejo org workload bind [OPTIONS] <SPIFFE_ID> <MACHINE>

Arguments:
  <SPIFFE_ID>  The SPIFFE ID of the workload, such as spiffe://example.org/ci
  <MACHINE>    The machine user, as machine:NAME or by its identifier

Options:
  -o, --org <ORG>               Name or identifier of the organization. Defaults to the only registered organization
      --device <DEVICE>         List a device of the machine: its digest, or the fingerprint or approval code of an active or waiting device. Only listed devices can be approved. Repeat it for several devices
      --remove-device <DEVICE>  Take a device off the machine's list, named like --device
  -v, --verbose...              Increase logging verbosity
  -q, --quiet...                Decrease logging verbosity
  -h, --help                    Print help

```

```
$ pasejo org workload bind --help
Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding

Usage: pasejo org workload bind [OPTIONS] <SPIFFE_ID> <MACHINE>

Arguments:
  <SPIFFE_ID>  The SPIFFE ID of the workload, such as spiffe://example.org/ci
  <MACHINE>    The machine user, as machine:NAME or by its identifier

Options:
  -o, --org <ORG>               Name or identifier of the organization. Defaults to the only registered organization
      --device <DEVICE>         List a device of the machine: its digest, or the fingerprint or approval code of an active or waiting device. Only listed devices can be approved. Repeat it for several devices
      --remove-device <DEVICE>  Take a device off the machine's list, named like --device
  -v, --verbose...              Increase logging verbosity
  -q, --quiet...                Decrease logging verbosity
  -h, --help                    Print help

```

```
$ pasejo org workload bind -h
Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding

Usage: pasejo org workload bind [OPTIONS] <SPIFFE_ID> <MACHINE>

Arguments:
  <SPIFFE_ID>  The SPIFFE ID of the workload, such as spiffe://example.org/ci
  <MACHINE>    The machine user, as machine:NAME or by its identifier

Options:
  -o, --org <ORG>               Name or identifier of the organization. Defaults to the only registered organization
      --device <DEVICE>         List a device of the machine: its digest, or the fingerprint or approval code of an active or waiting device. Only listed devices can be approved. Repeat it for several devices
      --remove-device <DEVICE>  Take a device off the machine's list, named like --device
  -v, --verbose...              Increase logging verbosity
  -q, --quiet...                Decrease logging verbosity
  -h, --help                    Print help

```
