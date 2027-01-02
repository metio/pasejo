```
$ pasejo org help workload
Manage the machines that sign in by their SPIFFE ID

Usage: pasejo org workload [OPTIONS] <COMMAND>

Commands:
  bind      Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding
  create    Create a machine user and make it a member
  distrust  Withdraw the trust in a SPIFFE domain, which unbinds every machine bound to an ID of it
  list      List the trusted domains and the recorded machines with their SPIFFE IDs and devices
  trust     Trust a SPIFFE domain, so machines can be bound to its IDs
  unbind    Unbind a SPIFFE ID, which ends the sessions it started
  help      Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org workload --help
Manage the machines that sign in by their SPIFFE ID

Usage: pasejo org workload [OPTIONS] <COMMAND>

Commands:
  bind      Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding
  create    Create a machine user and make it a member
  distrust  Withdraw the trust in a SPIFFE domain, which unbinds every machine bound to an ID of it
  list      List the trusted domains and the recorded machines with their SPIFFE IDs and devices
  trust     Trust a SPIFFE domain, so machines can be bound to its IDs
  unbind    Unbind a SPIFFE ID, which ends the sessions it started
  help      Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org workload -h
Manage the machines that sign in by their SPIFFE ID

Usage: pasejo org workload [OPTIONS] <COMMAND>

Commands:
  bind      Bind a machine to a SPIFFE ID and list its devices. Repeated with the same ID, it changes the list and keeps the binding
  create    Create a machine user and make it a member
  distrust  Withdraw the trust in a SPIFFE domain, which unbinds every machine bound to an ID of it
  list      List the trusted domains and the recorded machines with their SPIFFE IDs and devices
  trust     Trust a SPIFFE domain, so machines can be bound to its IDs
  unbind    Unbind a SPIFFE ID, which ends the sessions it started
  help      Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```
