```
$ pasejo help org
Manage organizations on a pasejo server

Usage: pasejo org [OPTIONS] <COMMAND>

Commands:
  actions         Show and run pending actions
  approve         Approve a pending device
  cosign          Co-sign a change proposed by another admin
  create          Create an organization with this device as its founding device
  devices         List the organization's devices and pending enrollments
  export          Write the organization's signed archive for `pasejo-server import`
  invitation      Manage the invitations people join the organization through
  join            Join an organization, or check whether this device was approved
  policy          Show and change the organization's policies
  paper-device    Create paper devices and recover from lost devices with them
  proposals       List changes waiting for a second admin
  require-hybrid  Require hybrid Ed25519 and ML-DSA-65 signatures from every device
  recover         Decrypt every store with the organization's recovery identity
  recovery        Manage the organization's recovery recipient
  review          Review who has access to a remote store
  revoke          Revoke a device
  role            Change a member's role
  scim-token      Manage the tokens the identity provider provisions users with
  settings        Change the organization's settings
  stores          List the organization's stores
  upgrade-key     Add an ML-DSA-65 key to this device's signing key
  team            Manage teams
  webhook         Manage the webhook the organization's audit events are posted to
  help            Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org --help
Manage organizations on a pasejo server

Usage: pasejo org [OPTIONS] <COMMAND>

Commands:
  actions         Show and run pending actions
  approve         Approve a pending device
  cosign          Co-sign a change proposed by another admin
  create          Create an organization with this device as its founding device
  devices         List the organization's devices and pending enrollments
  export          Write the organization's signed archive for `pasejo-server import`
  invitation      Manage the invitations people join the organization through
  join            Join an organization, or check whether this device was approved
  policy          Show and change the organization's policies
  paper-device    Create paper devices and recover from lost devices with them
  proposals       List changes waiting for a second admin
  require-hybrid  Require hybrid Ed25519 and ML-DSA-65 signatures from every device
  recover         Decrypt every store with the organization's recovery identity
  recovery        Manage the organization's recovery recipient
  review          Review who has access to a remote store
  revoke          Revoke a device
  role            Change a member's role
  scim-token      Manage the tokens the identity provider provisions users with
  settings        Change the organization's settings
  stores          List the organization's stores
  upgrade-key     Add an ML-DSA-65 key to this device's signing key
  team            Manage teams
  webhook         Manage the webhook the organization's audit events are posted to
  help            Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo org -h
Manage organizations on a pasejo server

Usage: pasejo org [OPTIONS] <COMMAND>

Commands:
  actions         Show and run pending actions
  approve         Approve a pending device
  cosign          Co-sign a change proposed by another admin
  create          Create an organization with this device as its founding device
  devices         List the organization's devices and pending enrollments
  export          Write the organization's signed archive for `pasejo-server import`
  invitation      Manage the invitations people join the organization through
  join            Join an organization, or check whether this device was approved
  policy          Show and change the organization's policies
  paper-device    Create paper devices and recover from lost devices with them
  proposals       List changes waiting for a second admin
  require-hybrid  Require hybrid Ed25519 and ML-DSA-65 signatures from every device
  recover         Decrypt every store with the organization's recovery identity
  recovery        Manage the organization's recovery recipient
  review          Review who has access to a remote store
  revoke          Revoke a device
  role            Change a member's role
  scim-token      Manage the tokens the identity provider provisions users with
  settings        Change the organization's settings
  stores          List the organization's stores
  upgrade-key     Add an ML-DSA-65 key to this device's signing key
  team            Manage teams
  webhook         Manage the webhook the organization's audit events are posted to
  help            Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```
