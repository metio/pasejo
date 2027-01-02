```
$ pasejo org help create
Create an organization with this device as its founding device

Usage: pasejo org create [OPTIONS] <NAME>

Arguments:
  <NAME>  The organization's name

Options:
      --server <SERVER>              The server's base URL. Defaults to the only registered server
      --pq-wrappings <PQ_WRAPPINGS>  Whether store keys reach only post-quantum recipients. Found with `false` to admit devices or a recovery recipient with classic keys [default: true] [possible values: true, false]
      --store <LABEL>                Also create the organization's first store with this label, and register it under the same name
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

```
$ pasejo org create --help
Create an organization with this device as its founding device

Usage: pasejo org create [OPTIONS] <NAME>

Arguments:
  <NAME>  The organization's name

Options:
      --server <SERVER>              The server's base URL. Defaults to the only registered server
      --pq-wrappings <PQ_WRAPPINGS>  Whether store keys reach only post-quantum recipients. Found with `false` to admit devices or a recovery recipient with classic keys [default: true] [possible values: true, false]
      --store <LABEL>                Also create the organization's first store with this label, and register it under the same name
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```

```
$ pasejo org create -h
Create an organization with this device as its founding device

Usage: pasejo org create [OPTIONS] <NAME>

Arguments:
  <NAME>  The organization's name

Options:
      --server <SERVER>              The server's base URL. Defaults to the only registered server
      --pq-wrappings <PQ_WRAPPINGS>  Whether store keys reach only post-quantum recipients. Found with `false` to admit devices or a recovery recipient with classic keys [default: true] [possible values: true, false]
      --store <LABEL>                Also create the organization's first store with this label, and register it under the same name
  -v, --verbose...                   Increase logging verbosity
  -q, --quiet...                     Decrease logging verbosity
  -h, --help                         Print help

```
