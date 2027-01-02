```
$ pasejo server help login
Register this installation as a device of a server and sign in

Usage: pasejo server login [OPTIONS] <URL>

Arguments:
  <URL>  The server's base URL

Options:
      --label <LABEL>
          The device label shown to approvers. Defaults to the host name
      --recipient <RECIPIENT>
          The age recipient the server encrypts store keys to. Defaults to the recipient of the first global post-quantum, X25519 or SSH identity
      --allow-classic
          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
      --workload-token <WORKLOAD_TOKEN>
          Sign in as a machine with the workload token in this file, read again whenever the session expires
      --workload-token-command <COMMAND>
          Sign in as a machine with the workload token this command prints, run again whenever the session expires. The program and its arguments are split with shell quoting rules and run without a shell; the token is its trimmed standard output
      --org <ORG>
          Sign in to the organization with this identifier by the SPIFFE ID of the workload token, which the organization's log binds to this machine. Each organization gets a session of its own, and a token command reads the audience the token must carry from PASEJO_WORKLOAD_AUDIENCE
      --public-origin <URL>
          The server's public origin, when this machine reaches the server under another address. The audience of the workload token names it
      --attestation <ATTESTATION>
          A PEM file attesting an age-plugin-yubikey recipient: the slot's attestation certificate, then the YubiKey's f9 certificate. Organizations that require hardware attestation need it
      --attestation-from-yubikey
          Record the attestation of the age-plugin-yubikey recipient from the connected YubiKey that holds it, instead of reading --attestation. Needs a pasejo built with the yubikey feature
      --emergency
          Sign in with this device's key while the server's emergency window is open, without the identity provider
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```

```
$ pasejo server login --help
Register this installation as a device of a server and sign in

Usage: pasejo server login [OPTIONS] <URL>

Arguments:
  <URL>  The server's base URL

Options:
      --label <LABEL>
          The device label shown to approvers. Defaults to the host name
      --recipient <RECIPIENT>
          The age recipient the server encrypts store keys to. Defaults to the recipient of the first global post-quantum, X25519 or SSH identity
      --allow-classic
          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
      --workload-token <WORKLOAD_TOKEN>
          Sign in as a machine with the workload token in this file, read again whenever the session expires
      --workload-token-command <COMMAND>
          Sign in as a machine with the workload token this command prints, run again whenever the session expires. The program and its arguments are split with shell quoting rules and run without a shell; the token is its trimmed standard output
      --org <ORG>
          Sign in to the organization with this identifier by the SPIFFE ID of the workload token, which the organization's log binds to this machine. Each organization gets a session of its own, and a token command reads the audience the token must carry from PASEJO_WORKLOAD_AUDIENCE
      --public-origin <URL>
          The server's public origin, when this machine reaches the server under another address. The audience of the workload token names it
      --attestation <ATTESTATION>
          A PEM file attesting an age-plugin-yubikey recipient: the slot's attestation certificate, then the YubiKey's f9 certificate. Organizations that require hardware attestation need it
      --attestation-from-yubikey
          Record the attestation of the age-plugin-yubikey recipient from the connected YubiKey that holds it, instead of reading --attestation. Needs a pasejo built with the yubikey feature
      --emergency
          Sign in with this device's key while the server's emergency window is open, without the identity provider
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```

```
$ pasejo server login -h
Register this installation as a device of a server and sign in

Usage: pasejo server login [OPTIONS] <URL>

Arguments:
  <URL>  The server's base URL

Options:
      --label <LABEL>
          The device label shown to approvers. Defaults to the host name
      --recipient <RECIPIENT>
          The age recipient the server encrypts store keys to. Defaults to the recipient of the first global post-quantum, X25519 or SSH identity
      --allow-classic
          Accept a classic recipient (age X25519, SSH, age1yubikey1, age1tag1), although whoever breaks its key with a quantum computer could decrypt every store key the device receives
      --workload-token <WORKLOAD_TOKEN>
          Sign in as a machine with the workload token in this file, read again whenever the session expires
      --workload-token-command <COMMAND>
          Sign in as a machine with the workload token this command prints, run again whenever the session expires. The program and its arguments are split with shell quoting rules and run without a shell; the token is its trimmed standard output
      --org <ORG>
          Sign in to the organization with this identifier by the SPIFFE ID of the workload token, which the organization's log binds to this machine. Each organization gets a session of its own, and a token command reads the audience the token must carry from PASEJO_WORKLOAD_AUDIENCE
      --public-origin <URL>
          The server's public origin, when this machine reaches the server under another address. The audience of the workload token names it
      --attestation <ATTESTATION>
          A PEM file attesting an age-plugin-yubikey recipient: the slot's attestation certificate, then the YubiKey's f9 certificate. Organizations that require hardware attestation need it
      --attestation-from-yubikey
          Record the attestation of the age-plugin-yubikey recipient from the connected YubiKey that holds it, instead of reading --attestation. Needs a pasejo built with the yubikey feature
      --emergency
          Sign in with this device's key while the server's emergency window is open, without the identity provider
  -v, --verbose...
          Increase logging verbosity
  -q, --quiet...
          Decrease logging verbosity
  -h, --help
          Print help

```
