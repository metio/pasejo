```
$ pasejo help store
Manage stores

Usage: pasejo store [OPTIONS] <COMMAND>

Commands:
  ack            Trust a store that changed in ways this device did not make, or whose recipients this device has not confirmed yet
  add            Adds a new store
  decrypt        Decrypt a store and print its content
  exec           Executes a command inside the directory of a store
  list           List all available stores
  merge          Merge two stores
  remove         Remove an existing store
  set-default    Mark a store as default
  create-remote  Create a store on a server and register it
  add-remote     Register a store that exists on a server
  delete-remote  Delete a remote store on its server for every device, and remove its registration
  grant          Grant a user or team a role on a remote store
  rekey          Rewrite every entry of a remote store under its current keys
  purge          Rotate a remote store's keys, rewrite its entries and delete every wrapping of its keys that a classic key opens
  rotation       List what a user who lost access could still know
  migrate        Copy a file store to a server and register the copy in its place
  help           Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo store --help
Manage stores

Usage: pasejo store [OPTIONS] <COMMAND>

Commands:
  ack            Trust a store that changed in ways this device did not make, or whose recipients this device has not confirmed yet
  add            Adds a new store
  decrypt        Decrypt a store and print its content
  exec           Executes a command inside the directory of a store
  list           List all available stores
  merge          Merge two stores
  remove         Remove an existing store
  set-default    Mark a store as default
  create-remote  Create a store on a server and register it
  add-remote     Register a store that exists on a server
  delete-remote  Delete a remote store on its server for every device, and remove its registration
  grant          Grant a user or team a role on a remote store
  rekey          Rewrite every entry of a remote store under its current keys
  purge          Rotate a remote store's keys, rewrite its entries and delete every wrapping of its keys that a classic key opens
  rotation       List what a user who lost access could still know
  migrate        Copy a file store to a server and register the copy in its place
  help           Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

```
$ pasejo store -h
Manage stores

Usage: pasejo store [OPTIONS] <COMMAND>

Commands:
  ack            Trust a store that changed in ways this device did not make, or whose recipients this device has not confirmed yet
  add            Adds a new store
  decrypt        Decrypt a store and print its content
  exec           Executes a command inside the directory of a store
  list           List all available stores
  merge          Merge two stores
  remove         Remove an existing store
  set-default    Mark a store as default
  create-remote  Create a store on a server and register it
  add-remote     Register a store that exists on a server
  delete-remote  Delete a remote store on its server for every device, and remove its registration
  grant          Grant a user or team a role on a remote store
  rekey          Rewrite every entry of a remote store under its current keys
  purge          Rotate a remote store's keys, rewrite its entries and delete every wrapping of its keys that a classic key opens
  rotation       List what a user who lost access could still know
  migrate        Copy a file store to a server and register the copy in its place
  help           Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```
