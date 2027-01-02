```
$ pasejo org workload help trust
Trust a SPIFFE domain, so machines can be bound to its IDs

Usage: pasejo org workload trust [OPTIONS] <DOMAIN>

Arguments:
  <DOMAIN>  The trust domain, such as example.org

Options:
  -o, --org <ORG>   Name or identifier of the organization. Defaults to the only registered organization
      --yes         Record the organization's first entry about SPIFFE without asking. Every pasejo up to release 2026.12.31 refuses the whole organization from then on
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org workload trust --help
Trust a SPIFFE domain, so machines can be bound to its IDs

Usage: pasejo org workload trust [OPTIONS] <DOMAIN>

Arguments:
  <DOMAIN>  The trust domain, such as example.org

Options:
  -o, --org <ORG>   Name or identifier of the organization. Defaults to the only registered organization
      --yes         Record the organization's first entry about SPIFFE without asking. Every pasejo up to release 2026.12.31 refuses the whole organization from then on
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org workload trust -h
Trust a SPIFFE domain, so machines can be bound to its IDs

Usage: pasejo org workload trust [OPTIONS] <DOMAIN>

Arguments:
  <DOMAIN>  The trust domain, such as example.org

Options:
  -o, --org <ORG>   Name or identifier of the organization. Defaults to the only registered organization
      --yes         Record the organization's first entry about SPIFFE without asking. Every pasejo up to release 2026.12.31 refuses the whole organization from then on
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```
