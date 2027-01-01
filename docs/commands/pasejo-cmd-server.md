# `pasejo server`

The `server` subcommand registers this installation as a device of a pasejo server and manages its session. Its help output looks like this:

```console
$ pasejo server --help
Sign in to pasejo servers

Usage: pasejo server [OPTIONS] <COMMAND>

Commands:
  login   Register this installation as a device of a server and sign in
  logout  Sign out of a server
  status  Show the servers, organizations and sessions of this installation
  keys    Change the age recipient this device's store keys are wrapped to, in every organization of a server, without a new approval
  help    Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

`server login URL` creates the device on first use: a random device identifier, a composite ML-DSA-87 and ECDSA P-384 signing key kept mode `0600` in the data directory, and the age recipient the server encrypts store keys to. The recipient is `--recipient`, or else the recipient of the first global identity pasejo can derive one from (a post-quantum or X25519 identity, or an SSH key with a `.pub` file beside it). A post-quantum recipient (`age1pq1...`, `age1tagpq1...`) is taken as it is. A classic one (X25519, SSH, `age1yubikey1...` and other plugin recipients) needs `--allow-classic`, because whoever breaks its key with a quantum computer could decrypt every store key the device receives, and organizations that require post-quantum wrappings refuse such a device. `--label` names the device for approvers and defaults to the host name.

`--attestation FILE` attests an age-plugin-yubikey recipient for organizations that set `attestation_required=hardware`. The file holds two PEM certificates: the attestation certificate of the slot that holds the identity, then the YubiKey's own attestation certificate from slot `f9`. With [ykman](https://developers.yubico.com/yubikey-manager/), for the identity in retired slot 1 (`82`, the slot `age-plugin-yubikey --list` calls `Slot: 1`; `ykman piv info` lists the slots with the names age-plugin-yubikey gave them):

```shell
ykman piv keys attest 82 slot.pem
ykman piv certificates export f9 f9.pem
cat slot.pem f9.pem > attestation.pem
pasejo server login https://pasejo.example --recipient age1tagpq1... --attestation attestation.pem
```

A classic YubiKey identity (`age1yubikey1...` or `age1tag1...`) is attested the same way and needs `--allow-classic` as well.

The attestation covers the P-256 key, which the YubiKey generated and never releases. Of a post-quantum identity (`age1tagpq1...`) that is one half. The other half, an ML-KEM-768 seed, was made on the computer and lies in a data object on the YubiKey, from which it can be extracted. No attestation covers it, so protection against a quantum computer rests on that seed staying secret. age-plugin-yubikey encrypts it under the PIN policies `once` (its default) and `always` and stores it in plaintext under `never`: use `once` or `always`.

pasejo checks the chain against Yubico's PIV anchors and refuses a file that attests another key than the recipient or that holds any other number of certificates than these two, so Yubico's root certificate does not belong in the file. The attestation is kept with the server registration and goes with every later `org create` and `org join`; passing `--attestation` to `server login` for a registered server replaces it. Enrollments made before keep the attestation they carried.

`--attestation-from-yubikey` records the same chain directly: pasejo finds the connected YubiKey slot holding the recipient's key, asks the YubiKey to attest it, reads the `f9` certificate and checks the chain as it checks a file. It needs neither ykman nor a PIN, but it needs `pcscd` running and a pasejo built with the `yubikey` feature (`cargo install pasejo --features yubikey`; on Linux the build links libpcsclite, found through pkg-config). The release archives are built without it and refuse the flag with a message naming the ykman route.

```shell
pasejo server login https://pasejo.example --recipient age1tagpq1... --attestation-from-yubikey
```

Without `--workload-token` or `--workload-token-command`, sign-in runs the device flow: pasejo prints a link and a code, and waits while you open the link, sign in with the identity provider and approve. It also prints the fingerprint of the device's sign-in key, which the approval page shows as well: approve only when the two are the same. The device's own fingerprint, which an approver compares before admitting the device to an organization, is a different one; `org join` and `server status` print it. With `--workload-token FILE`, pasejo signs in as a machine with the JWT in that file and reads the file again whenever the session expires, so a rotated token (a Kubernetes projected service-account token, for example) keeps working.

`--workload-token-command COMMAND` signs in as a machine with the JWT a command prints, for tokens that a program fetches on demand: an OAuth client-credentials grant, a CI provider's OIDC endpoint or `gcloud auth print-identity-token`. pasejo splits the command into a program and its arguments with shell quoting rules and runs it without a shell, so pipes, redirections and variables are not expanded; wrap the command in `sh -c '…'` when it needs them. The program's standard input is closed, its standard error passes through, and its standard output, trimmed, is the token. pasejo runs the command again whenever the session expires and keeps the token only in memory. A command that cannot be started, exits unsuccessfully, prints nothing or runs longer than 60 seconds fails the sign-in. The two options exclude each other; passing either for a registered server replaces the other.

```shell
pasejo server login https://pasejo.example --workload-token-command 'gcloud auth print-identity-token --audiences=pasejo-server'
```

With `--emergency`, a device that is already registered signs in with its own signing key while the server's break-glass administrator has opened an emergency window, for example during an outage of the identity provider. The session lasts at most one hour and never outlasts the window. The window admits only devices that are active in an organization, so it creates no new trust, and a new installation cannot use it.

The first sign-in pins the server's checkpoint key. A later sign-in that sees a different key fails, because a replaced server could otherwise present a rewritten audit trail.

After a sign-in, a person who belongs to no organization on the server reads what to do next, one line per way on standard error: the commands that create an organization or join one, or, where the account may not create one, whom to ask or where in the console to request early access or buy an organization. The commands name the server and need only their upper-case placeholders filled in. The hosted service accepts only devices with post-quantum keys, so a classic device first reads the `server keys` command that replaces its key. Machines read nothing further, and neither do people who belong to an organization, wait for its approval or asked to join it. `--quiet` hides the lines.

`server logout` ends the session on the server and removes it locally. `--forget` also removes the device's keys, cached logs and the server's registration; signing in again creates a new device, which needs approval again.

`server status` lists each registered server with its device, fingerprint and whether a session exists, then the URL of its `/auth/account` page, where passkeys and recovery codes are managed, followed by the organizations registered for it.

`server keys --recipient RECIPIENT` changes the age recipient this device's store keys are wrapped to, in every organization of the server, without a new approval: the device signs the change itself. Without `--recipient` it takes the recipient of the first global identity. Stores whose keys the device held get new keys, wrapped to the new recipient, once an admin runs `org actions --run`; until then the old identity still opens them, so keep it configured until then. This is how a device moves to a post-quantum recipient (`age1pq1...`, `age1tagpq1...`). A classic recipient needs `--allow-classic`, as at `server login`. A recorded hardware attestation covers the old recipient only and is dropped with it, so an organization that sets `attestation_required` refuses the change unless the new recipient brings its own: `--attestation FILE` or `--attestation-from-yubikey`, which work as at `server login`. pasejo checks the attestation before it contacts the server.

```shell
pasejo server keys --recipient age1tagpq1... --attestation attestation.pem
```

## Files

The device's files live in the data directory under `servers/<device>/`: `signing.key`, `session.json`, `orgs/<org>.json` (the verified membership log) and `stores/<store>/` (the pinned index of each remote store). Set `PASEJO_DATA_DIR` to move them.
