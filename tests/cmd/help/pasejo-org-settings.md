```
$ pasejo org help settings
Change the organization's settings

Usage: pasejo org settings [OPTIONS]

Options:
      --device-approval <DEVICE_APPROVAL>
          How devices are approved [possible values: manual, automatic]
      --two-admin <TWO_ADMIN>
          Whether role, setting and recovery changes need a second admin [possible values: true, false]
      --auto-join <AUTO_JOIN>
          Whether users signing in through the identity provider join automatically [possible values: true, false]
      --offline-reads <OFFLINE_READS>
          Whether devices may keep an offline copy of secret values, whose reads reach the audit log only when the device reports them [possible values: true, false]
      --pq-wrappings <PQ_WRAPPINGS>
          Whether store keys reach only post-quantum recipients; classic devices then receive no keys until they change their keys [possible values: true, false]
  -o, --org <ORG>
          Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```

```
$ pasejo org settings --help
Change the organization's settings

Usage: pasejo org settings [OPTIONS]

Options:
      --device-approval <DEVICE_APPROVAL>
          How devices are approved [possible values: manual, automatic]
      --two-admin <TWO_ADMIN>
          Whether role, setting and recovery changes need a second admin [possible values: true, false]
      --auto-join <AUTO_JOIN>
          Whether users signing in through the identity provider join automatically [possible values: true, false]
      --offline-reads <OFFLINE_READS>
          Whether devices may keep an offline copy of secret values, whose reads reach the audit log only when the device reports them [possible values: true, false]
      --pq-wrappings <PQ_WRAPPINGS>
          Whether store keys reach only post-quantum recipients; classic devices then receive no keys until they change their keys [possible values: true, false]
  -o, --org <ORG>
          Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```

```
$ pasejo org settings -h
Change the organization's settings

Usage: pasejo org settings [OPTIONS]

Options:
      --device-approval <DEVICE_APPROVAL>
          How devices are approved [possible values: manual, automatic]
      --two-admin <TWO_ADMIN>
          Whether role, setting and recovery changes need a second admin [possible values: true, false]
      --auto-join <AUTO_JOIN>
          Whether users signing in through the identity provider join automatically [possible values: true, false]
      --offline-reads <OFFLINE_READS>
          Whether devices may keep an offline copy of secret values, whose reads reach the audit log only when the device reports them [possible values: true, false]
      --pq-wrappings <PQ_WRAPPINGS>
          Whether store keys reach only post-quantum recipients; classic devices then receive no keys until they change their keys [possible values: true, false]
  -o, --org <ORG>
          Name or identifier of the organization. Defaults to the only registered organization
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```
