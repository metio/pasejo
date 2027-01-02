# `pasejo org`

The `org` subcommand manages organizations on a pasejo server: members, devices, teams, settings and the recovery recipient. Every change is an entry in the organization's membership log, signed by your device and checked by every client that replays the log. Its help output looks like this:

```console
$ pasejo org --help
Manage organizations on a pasejo server

Usage: pasejo org [OPTIONS] <COMMAND>

Commands:
  actions       Show and run pending actions
  approve       Approve a pending device
  billing       Show the links into the payment provider's customer portal (admins only)
  cosign        Co-sign a change proposed by another admin
  create        Create an organization with this device as its founding device
  devices       List the organization's devices and pending enrollments
  export        Write the organization's signed archive for `pasejo-server import`
  invitation    Manage the invitations people join the organization through
  join          Join an organization, or check whether this device was approved
  members       List the organization's members with their roles and teams
  plan          Show the organization's plan, its limits and what is used of them (admins only)
  policy        Show and change the organization's policies
  paper-device  Create paper devices and recover from lost devices with them
  proposals     List changes waiting for a second admin
  refuse        Refuse a pending device, or withdraw this device's own request
  recover       Decrypt every store with the organization's recovery identity
  recovery      Manage the organization's recovery recipient
  review        Review who has access to a remote store
  revoke        Revoke a device
  role          Change a member's role
  scim-token    Manage the tokens the identity provider provisions users with
  settings      Change the organization's settings
  stores        List the organization's stores
  team          Manage teams
  webhook       Manage the webhook the organization's audit events are posted to
  workload      Manage the machines that sign in by their SPIFFE ID
  help          Print this message or the help of the given subcommand(s)

Options:
  -v, --verbose...  Increase logging verbosity
  -q, --quiet...    Decrease logging verbosity
  -h, --help        Print help

```

Commands that act on one organization take `--org NAME_OR_ID`, which may be left out when only one organization is registered.

## Creating and joining

`org create NAME` creates an organization with this device as its founding device and you as its first admin. It prints the organization's identifier and fingerprint. Give both to the people who will join, over a channel other than the server. A new organization takes post-quantum devices only, as with `org settings --pq-wrappings true`, so `org create` refuses to found one from a device with a classic recipient. Change the device's keys with `pasejo server keys` first, or found an organization that admits classic devices and recovery recipients with `org create NAME --pq-wrappings false`. The console founds with the same settings, and without post-quantum wrappings only when the browser's own key is classic.

`org create NAME --store LABEL` also creates the organization's first store and registers it under its label, so one person needs no other command before adding secrets. A label that is already the name of a local store is refused before anything is created. When only the store fails, the organization stays: pasejo deletes what the attempt left of the store and prints the command that creates it. Do not run `org create` again then, since it would create a second organization.

The founding device is the organization's only one, and losing it means losing access. `org create` therefore prints the `org paper-device create` command that keeps a way back in on paper; a machine gets no such line, since paper devices belong to people. A recovery recipient does not replace it: `org recover` needs an admin's active device.

`org join URL ORG --fingerprint F` asks to join. Sign in to the server first. pasejo enrolls the device, fetches the membership log and compares the fingerprint of its first entry with `F`; without `--fingerprint`, it asks interactively. When they match, the organization is registered locally and every later replay starts from that entry. A device whose fingerprint check fails is never registered, so its enrollment stays unused. Running `org join` again after approval reports that the device is active. A device the organization revoked cannot join again with its keys: `org join` fails and says to create new ones with `pasejo server logout --forget URL` and `pasejo server login URL`.

While the device waits, `org join` prints its fingerprint and its approval code, four groups of four characters such as `89RS-B6KE-BPEX-RNEQ`. The code is a shorter spelling of the fingerprint's first 80 bits and stands for the same keys. On a terminal, pasejo also shows a QR code carrying the organization, the device and the whole fingerprint for an app that can scan it.

`org join URL ORG --fingerprint F --invitation TOKEN` redeems an invitation first, which asks an admin to add you as a member, so the join appears among the pending actions even when the organization does not join people automatically.

## Invitations

`org invitation create` creates an invitation that one person redeems within seven days. Its token goes to standard output and is shown only this once; the server keeps its hash and sends no mail, so you pass the token on yourself. pasejo prints how to use it, with the organization's fingerprint to pass on. Someone with an account on the server opens `URL/console/#invitation=TOKEN` in a browser, or runs `org join URL ORG --fingerprint F --invitation TOKEN`. Someone without one signs up with a passkey at `URL/auth/signup?invitation=TOKEN`, on a server that takes sign-ups by invitation. Signing up uses the token up, so they then open the organization in the console at `URL/console/`, or run `org join URL ORG --fingerprint F` without the token. Redeeming an invitation does not make anyone a member: an admin still gives the person a role and approves their device. `org invitation list` lists the invitations with their creation and expiry times and whether each is open, used, revoked or expired, and `org invitation revoke INVITATION` revokes an open one. Only admins manage invitations, and the organization's plan refuses new ones while its seats are taken.

## Plans

A server that holds organizations to plans refuses what a plan does not allow. pasejo names the reason: the plan's limit on seats, devices per person, stores or storage is reached; the subscription lapsed, which leaves the organization read-only apart from revoking devices, removing members, taking access away, rotating store keys and updating existing entries one at a time, up to a number of updates a day the server sets, so HOTP codes keep working; once those are used up, pasejo says so; or the organization is disabled a week after the lapse, after which only `org export`, `org recover`, `org plan` and `org billing` keep working. A payment returns the organization to normal.

`org plan` shows admins where the organization stands; the server refuses everybody else. It prints:

- the plan's name as the server's operator chose it, or that the organization has no plan and so no limits. When the server's catalog does not contain the plan, every limit is zero and nothing can be added until the operator corrects it.
- the status: active, payment overdue (nothing is restricted yet), lapsed or disabled, with the times since when, from when the organization is disabled and from when its data may be deleted. For an overdue or lapsed subscription, `org billing` leads to the place where it is paid. Whether the server deletes it is its operator's choice.
- what is used of each limit: seats, devices, stores and storage. The number of devices is the most that one person holds, not a total, because the limit applies to each person. Storage counts every kept version of every entry, also those of deleted stores, so deleting a store frees none.
- the people who hold as many devices as the plan allows. In a disabled organization they appear by identifier, because the server no longer gives out their names.

A server that does not report plans makes the command fail.

`org billing` prints the links into the payment provider's customer portal: the overview with invoices and payment methods and, when the provider gives them, the links that show the subscription, change its payment method and cancel it. The plan and the number of seats can be changed there where the provider's portal offers it. Only admins get the links, and only from a server that opens a portal; otherwise the command says that the server opens none or that no subscription pays for the organization. The portal is that of the customer who bought the subscription, so it may list other subscriptions of theirs.

The links sign in without a password until they expire, so open one right away and keep them out of chats and tickets. pasejo prints them to standard output only and opens no browser. Every run that gets links opens a session at the provider and records `billing.portal` in the organization's audit chain.

## Devices and members

`org devices` lists active devices and pending enrollments with their fingerprints. Admins and approvers see every pending enrollment, other people their own.

Every command names a person by email address and a machine as `machine:NAME`. When several machines have the same name, the command lists their identifiers and takes one of them instead. An account without an email address, such as one that signs in with a passkey, shows as its name followed by the start of its identifier: `Alice (account 3f9c02d1)`. People choose that name themselves, so compare the fingerprint before you approve a device.

`org role EMAIL ROLE` gives a person a role (`admin`, `approver`, `auditor` or `member`), or removes them with `none`. A person waiting for approval can be found by email address already, so the usual order is `org role bob@example.com member` followed by `org approve`.

`org approve --fingerprint F` admits a pending device. `F` is the approval code or the fingerprint that the new device shows, read from its screen or told over a channel other than the server; pasejo approves the pending device whose keys it stands for and refuses a part of either. `org approve DEVICE` names the device instead and asks on a terminal whether fingerprint and code match, and with both, the code or fingerprint must be that device's. The device's owner must already be a member, and every member may approve further devices of their own. `org revoke DEVICE` removes a device. A revoked device never returns; enrolling again creates a new one.

`org members` lists every member with their role and teams, admins first, and a machine bound to a SPIFFE ID with that ID.

`org team create NAME`, `org team add TEAM EMAIL` and `org team remove TEAM EMAIL` manage teams. Grants to a team (see `store grant`) apply to all its members. `org team list` lists the teams with their members, and `org team delete NAME` deletes a team together with every store role granted to it; only admins delete teams.

When another device of yours waits for approval, the next command that contacts the organization says so on standard error, with the device's label, its approval code and the commands to approve or refuse it, which name the organization by its identifier so that they work as printed when several are registered. pasejo looks at most once every 15 minutes for each organization, names at most three devices and counts the rest. Machine users see no such notice, nor do commands that another program drives: `browser host`, `browser query`, `git-credential`, `provider`, `secret-service`, `systemd-credential` and `secret resolve`. If the device is not yours, somebody else signed in as you: refuse it, and change the password of the account you sign in with. In an organization that approves devices automatically, the notice offers the refusal only.

`org refuse DEVICE` takes a pending device's request back, so nobody approves it. You refuse your own devices from an active device of yours, admins and approvers refuse anyone's, and a waiting device withdraws its own request. The server records each refusal as `device.enrollment.refuse` in the organization's audit log, which counts as an alert, and each withdrawal as `device.enrollment.withdraw`. A refused device may ask again with `org join`.

## Machines bound to a SPIFFE ID

An organization can bind a machine user to a SPIFFE ID in its membership log. A workload holding a JWT-SVID with that ID then signs in as the machine, in this organization only (see [server](pasejo-cmd-server.md)). The server's operator configures where the signing keys of each trust domain come from; the admins of the organization decide which domains it trusts and which ID belongs to which machine.

```shell
pasejo org workload trust example.org
pasejo org workload create ci
pasejo org workload bind spiffe://example.org/ci machine:ci --device DIGEST
pasejo store grant machine:ci reader
```

`org workload trust DOMAIN` trusts a SPIFFE trust domain. The organization's first entry about SPIFFE locks out every pasejo up to release 2026.12.31, on any device: those releases refuse the whole organization, and no later entry undoes that. Update the devices first. pasejo asks before it records that entry and needs `--yes` without a terminal.

`org workload create NAME` creates the machine user `machine:NAME` and makes it a member, and completes either step when repeated. A name has 1 to 64 lowercase letters, digits, dots, dashes and underscores.

`org workload bind SPIFFE_ID MACHINE` binds the ID and records the machine. From then on only devices on its list can be approved, whatever `--device-approval` says, and the machine can be a plain member only. `--device` lists a device: by the digest `server login` prints on the machine, or, once the device is active or waits for approval, by its fingerprint or approval code. `--remove-device` takes one off the list. Both repeat. Running `bind` again with the same ID changes the list and keeps the binding and its sessions. An ID belongs to one machine at a time.

`org workload unbind SPIFFE_ID` ends the binding and every session it started. The machine stays recorded with its devices and grants. `org workload distrust DOMAIN` withdraws the trust in a domain and ends all bindings to its IDs, which trusting it again does not bring back. `org role MACHINE none` removes the machine together with its record; a machine that returns is an ordinary user until an admin binds it again.

`org workload list` prints the trusted domains, then each recorded machine with its identifier, its SPIFFE ID and the digests of its devices.

With `--two-admin true`, trusting a domain and binding need a second admin. Repeating a command whose proposal still waits names that proposal instead of making another.

## Settings and second admins

`org settings` changes `--device-approval` (`manual` or `automatic`), `--two-admin`, `--auto-join`, `--offline-reads` and `--pq-wrappings`. With `--device-approval automatic`, `org actions --run` adds every device a member enrolls without anyone comparing its fingerprint, so a compromised server or identity provider can enroll a device of its own and receive store keys. pasejo warns when the setting turns automatic and after each device it approves that way, and the console shows a warning while the setting is on. With `--two-admin true`, role, setting and recovery changes need a second admin's signature. Turning it on also needs one. Such a change is recorded as a proposal, and pasejo prints its identifier. Another admin lists proposals with `org proposals` and signs one with `org cosign PROPOSAL`.

With `--offline-reads true`, devices may keep an offline copy of secret values. A read from that copy reaches the audit log only when the device reports it after reconnecting, so a lost or compromised device leaves no trace of what it read, and removing a member leaves the copies on their devices. pasejo warns when the setting turns on, the console shows a warning while it is on, and `pasejo audit log` names every period in which offline reads were allowed. The CLI keeps no offline copy itself.

New organizations start with `--pq-wrappings true`. With it, store keys reach only post-quantum recipients: devices and a recovery recipient whose key a quantum computer could break receive no store keys, the organization accepts no new classic device or recovery recipient, and servers refuse classic wrappings. pasejo names how many active devices are classic when the setting turns on; they change their keys with `pasejo server keys`. The setting cannot turn on while the recovery recipient is classic. A server operator can impose it on every organization with `require_pq_wrappings = true` under `[orgs]`. Existing classic wrappings stay on the server until `pasejo store purge` removes them. Until the setting is on, every change an admin records ends with a warning, at most once per command: how many classic devices and recovery recipients still receive store keys and how to move them, or, when none does, that the organization still admits them.

## Policies

Organization policies restrict what devices may do with the secrets of the organization's remote stores. Admins change them with `org policy set KEY=VALUE…` and `org policy unset KEY…`; each change is an `org.policy` entry in the membership log and needs a second admin under `--two-admin true`. A value that is not JSON is taken as a string, so `org policy set min_client_version=2026.12.7` and `org policy set clipboard_allowed=false` both work. pasejo refuses a key it does not know and a value the key does not accept before contacting the server; `--server` sets a policy the server enforces, which this pasejo need not know.

| Policy | Value | Effect in the CLI |
|---|---|---|
| `clipboard_allowed` | `true` or `false` | `secret show --clip` and `otp show --clip` are refused when `false`. |
| `clipboard_clear_seconds` | 5 to 3600 | A copied value is cleared after at most this many seconds, whatever `clipboard_timeout` says. |
| `export_allowed` | `true` or `false` | `export bitwarden`, `store decrypt` and `org recover` are refused when `false`. |
| `file_stores_allowed` | `true` or `false` | When `false`, an installation holding one of the organization's stores refuses to add, open or write file stores, and the Android app locks and refuses its store files. The CLI judges from the organization's log as it last fetched it, so it works offline. |
| `stdout_reveal_allowed` | `true` or `false` | When `false`, `secret show` and `secret grep --show-values` refuse to print a value and point to `secret show --clip`; `secret grep` without `--show-values`, `secret audit`, `exec`, `secret resolve` and machine users are not affected. |
| `min_client_version` | a release such as `2026.12.7` | Older releases refuse every action on the organization's stores and every change to the organization, and ask for an upgrade. A build from source reports `1.0.0`. |
| `key_protection` | `any`, `verified` or `hardware` | Reading a value needs identities protected by a passphrase or a hardware key (`verified`), or kept on a hardware key such as a YubiKey through an age plugin (`hardware`). `secret grep` and `secret audit` read the values they search and score, so they need the same. The server refuses to enroll a device that falls short, devices enrolled before the policy tightened receive no keys of new epochs, and `org actions` lists them for replacement. Machine users are exempt. |
| `unlock_max_seconds` | 10 to 86400 | Caps how long the mobile app keeps a store unlocked; the CLI unlocks for one command at a time. |
| `approval_compare` | `true` or `false` | Approving a device needs its fingerprint compared, which `org approve` always does. |

The server enforces `allowed_networks`, a list of CIDR ranges set with `--server`: `org policy set --server 'allowed_networks=["10.0.0.0/8", "2001:db8::/32"]'`. Requests concerning the organization from other addresses are refused, a sign-in is refused when every organization of the person excludes its address, and the server refuses ranges that exclude the address the change comes from. Behind a reverse proxy, the server needs the proxy in `trusted_proxies` to see client addresses.

The server also enforces `attestation_required`, set with `--server` to `none`, `hardware` or `verified_boot`. Under `hardware`, a person's device enrolls only with an Android Key Attestation of both device keys, chained to Google's attestation roots, that places them in a trusted environment or StrongBox. A phone with a post-quantum key (`age1pq1...`) meets it when the attestation of the key's X25519 half also carries the binding of its ML-KEM half, a challenge derived from the ML-KEM public key; a phone that made its keys without the binding makes new ones. The ML-KEM half and the ML-DSA half of the signing key are sealed by the phone's key store and not attested, so protection against a quantum computer rests on that sealing. A device that changes its keys needs the same attestation for the new ones as an enrolling device. `verified_boot` further needs a locked bootloader that verified the operating system with the manufacturer's key. To accept an operating system signed with its own key, such as GrapheneOS, list the SHA-256 of its verified boot key in `attestation_boot_keys`: `org policy set --server 'attestation_boot_keys=["<64 hex digits>"]'`. A CLI whose recipient is an age-plugin-yubikey identity meets `hardware` with the YubiKey's PIV attestation of that identity, given to `server login --attestation` or `server keys --attestation` (see [server](pasejo-cmd-server.md)); its signing key lives in a file, so the attestation covers the key that opens store keys. Of a post-quantum identity (`age1tagpq1...`) it covers the P-256 half; the ML-KEM seed is not attested and can be extracted from the YubiKey, so have members use the PIN policy `once` or `always`, under which age-plugin-yubikey encrypts it. A YubiKey reports no boot, so `verified_boot` enrolls only phones. Other CLI devices and browser devices cannot attest; machine users are exempt. The roots, Yubico's PIV anchors and Google's revocation list ship with the server and age with it.

`attestation_max_age_seconds`, set with `--server` to 3600 (an hour) to 31536000 (a year), lists every person's device added longer ago under `org actions` for replacement. An attestation describes the keys and the boot at the moment the keys were made, so a device renews its attestation by being replaced: its owner enrolls a new device and an admin revokes the old one. When the operator sets the key too, the shorter age applies.

`machine_sign_in`, set with `--server` to `spiffe`, admits machine users only through a SPIFFE ID that the organization's membership log binds to them: `org policy set --server machine_sign_in=spiffe`. The server then refuses every request to the organization from a machine that signed in through a `[[workload]]` rule or an open emergency window; people are not affected, and neither are other organizations of the same machine. The server refuses the change when it comes from a machine's session that it would lock out. An operator who sets the key closes the `[[workload]]` sign-in for the whole server. Bind every machine before you set the policy. `pasejo-bridge` signs in through `[[workload]]` rules, so the policy locks it out. While the issuer of the SPIFFE IDs is down, no machine gets a new session; an admin can unset the policy meanwhile with `org policy unset machine_sign_in`.

A device declares how its identity is protected when `org create` or `org join` enrolls it: `hardware` when every global identity is an age plugin identity, `passphrase` when one is passphrase-protected, `file` otherwise. A device enrolled by an older release counts as `file`. The declaration is a claim the server cannot check.

`org policy show` prints the policy in force with the source of every value: the log entry that set it, this computer, the server's operator, or the default. `org policy history` lists every change with its signers and whether it tightened or loosened each policy. File stores have no organization and are never restricted.

A release that does not know a policy the organization uses refuses to read the organization's secrets until it is upgraded, so a new restriction never goes unenforced on an old client.

Device management can tighten the policy of one computer with a TOML file of the same keys, `/etc/pasejo/policy.toml` on Linux, or the file named by `PASEJO_POLICY_FILE`; it also accepts `offline_reads` and `device_approval`. The file never loosens the organization's policy. Keys it does not know and values of the wrong type are ignored, and a file that is not valid TOML stops every command on a remote store until it is fixed.

## Pending actions

`org actions` lists the work the log asks devices to do: approving devices automatically, adding people who signed in with `auto_join`, wrapping store keys for newly entitled devices, rotating store keys after someone lost access or after a device fell short of `key_protection`, replacing such devices, and co-signing audit checkpoints. A device to replace stays listed until an admin removes it with `org revoke DEVICE`; its owner then joins again from a device that meets the policy. `org actions --run` performs every action this device may perform. `store grant` runs the key wrapping and rotation of its store itself.

Rotating a store's keys records the new epoch and hands its keys out in one request, so a rotation that fails or is interrupted leaves the store either at its old keys or at new ones its readers can open. A device pasejo cannot encrypt to does not stop a rotation: its recipient belongs to an age plugin that is not installed here, is classic while post-quantum keys are required, or is no usable key. pasejo names such a device and the reason, and its wrapping stays under `org actions`. Until a device that can encrypt to it runs `org actions --run`, or its owner sets another recipient with `server keys`, it cannot open what is written under the new keys. pasejo names the recovery recipient the same way when it cannot wrap a store's current keys for it; replace it with `org recovery set`, because `org recover` cannot open that store until it holds the keys. Nothing is rotated while the device running the rotation or the organization's recovery recipient would be left out.

Creating a store and rotating its keys need a server and a pasejo that both know this request. Upgrade the server first: an older pasejo is refused these two changes by an upgraded server, and a newer pasejo refuses them on an older server before it changes anything. Everything else keeps working in between.

## Access reviews

`org review open --reviewer EMAIL --due YYYY-MM-DD` asks the named reviewers to decide on every grant of the selected remote store (`--store`) by the end of that UTC day. Organization admins and admins of the store may open reviews. Repeat `--reviewer` for several reviewers.

`org review list` prints each review with its identifier, store, due day and state, followed by one line per grant with the member or team, the role and the decision so far.

`org review decide REVIEW PRINCIPAL keep|revoke` records a reviewer's decision on the grant of a member (by email address) or a team (by name). Nobody decides on a grant they benefit from, directly or through a team, so another reviewer has to confirm each reviewer's own access. A `revoke` decision becomes a pending action, and the grant ends when an organization admin or an admin of the store runs `org actions --run`.

## SCIM tokens

`org scim-token create` creates a bearer token for the identity provider's SCIM client, which provisions users and groups at `/scim/v2/<org>` on the server. The token goes to standard output and is shown only this once; the server keeps its hash. `org scim-token list` lists the live tokens by identifier and creation time, and `org scim-token revoke TOKEN` revokes one. Only admins manage SCIM tokens. SCIM changes become pending actions that `org actions --run` applies.

## Webhook

`org webhook set URL` posts the organization's audit events to `URL`, signed with HMAC-SHA256. When the organization has no webhook yet, the server generates its signing secret and pasejo prints it to standard output this once; the server keeps it sealed and never returns it again. Setting another URL later keeps the secret. `org webhook rotate` generates a new secret and prints it once; deliveries are signed with the new secret from then on. `org webhook show` prints the URL and when the webhook was created and its secret generated, and `org webhook remove` removes the webhook and stops its deliveries. Only admins manage the webhook, and each change is recorded in the organization's audit log, naming the URL's host.

A new webhook receives the events recorded from the moment it was set; earlier events stay available through `pasejo audit log`. The webhook receives this organization's events only. Each request is a `POST` with a JSON body `{"chain", "alert", "events"}`, a `pasejo-timestamp` header (milliseconds since the Unix epoch) and a `pasejo-signature` header, `sha256=` followed by the hex HMAC-SHA256 of `<timestamp>.<body>` under the secret. Any 2xx answer accepts the batch; any other answer, including a redirect, is retried with a backoff from one second up to five minutes. Delivery is at least once: a batch whose answer was lost is sent again, and every event carries an `id` (`<chain>:<seq>`) that stays the same across retries, so receivers drop events whose `id` they already have.

Events go out within seconds of being recorded, or within about a minute on a deployment that checks each organization for new events once a minute. The server accepts only `https` URLs naming public hosts unless its operator sets `org_webhook_targets = "any"` in `[audit]`.

## Recovery

`org recovery set RECIPIENT` sets the age recipient whose identity the organization keeps offline. A classic recipient needs `--allow-classic`, because whoever breaks its key with a quantum computer could decrypt every store of the organization. After the next `org actions --run`, every store's keys are also wrapped for it. A mistyped `age1` recipient is refused, and setting the current recipient again records nothing. The console's Recovery tab sets, replaces and removes the recipient as well.

`org recover --identity FILE --output DIR` is for admins. It downloads every store and decrypts it with the recovery identity. It writes one file store per remote store to `DIR/<store>.age`, encrypted to the recovery recipient, so the data stays usable without the server: register a file with `pasejo store add` and the recovery identity with `pasejo identity add`.

## Paper devices

A paper device lets an admin approve a new device of their own after losing every other one. `org paper-device create --output FILE` generates the device's signing key and age identity on this computer, writes them to `FILE`, readable by you only, and adds the device to the organization's log as a device of yours. The keys never reach the server. The command refuses an existing `FILE`, and only admins hold paper devices. Print the file, keep the paper offline and delete the file.

Paper protects its keys by where you keep it, which no policy can check. While `key_protection` is `verified` or `hardware`, or `attestation_required` is anything but `none`, whether your organization or the server's operator set it, `create` names the policy and writes no file. When the server refuses the device, `create` removes the file again. When the answer of the server is lost, it keeps the file and says so: if `org devices` lists the paper device, the file holds its keys, and otherwise nobody accepts them and you delete the file.

After losing your devices, sign in on the new device as usual, through the identity provider or a passkey, and run `org join` there; it prints the device's identifier, fingerprint and approval code. On any computer, `org paper-device approve --key FILE DEVICE --fingerprint F`, with the code or the fingerprint as `F`, then signs in with the paper key, approves that device and wraps the keys of your stores for it. `org paper-device revoke --key FILE DEVICE` revokes a lost device.

A paper device created before `key_protection` was tightened still approves devices, and it wraps the keys of a store until that store's keys rotate. After that, `approve` names the stores whose keys it no longer holds: the new device receives them once a device that holds them runs `org actions --run`, and if none is left, an admin decrypts the stores with `org recover`.

A paper device signs in by signing a one-time challenge from the server. Its session lasts 15 minutes and reaches only the membership log, the pending enrollments of its own user and the key wrappings of its own user's devices. It approves only devices its own user enrolled through a normal sign-in, revokes only its own user's devices and makes no other change; every pasejo client refuses a log entry that breaks these rules. Revoke a paper device with `org revoke DEVICE` like any other device, for instance once you have used it, and create a new one.

## Moving to another server

`org export --output FILE` is for admins. It downloads the organization's archive, which its server signs, and writes it to `FILE` with mode `0600`. The archive holds the membership log, every store with its encrypted objects and key wrappings, the audit chain, access reviews, SCIM users and groups, and the user records of members. Values stay encrypted to the members' devices, so the file reveals no secret, but it does name every store's members and the organization's audit history. pasejo refuses to replace an existing file unless `--force` is given, and writes nothing when the download breaks off.

pasejo checks that the archive names the checkpoint key pinned for the server at your first sign-in, and prints that key, in unpadded base64url, on standard output. The operator of the new server passes it to the import, which refuses an archive that key did not sign:

```sh
key=$(pasejo org export --output acme.json)
pasejo-server import acme.json --source-key "$key"
```

The organization starts under a plan of the new server: the one the operator names with `--plan NAME`, otherwise that server's `plans.default`. Without either it is unlimited. Neither the old server's plan nor its subscription moves along, and an organization whose subscription had lapsed there starts active. Open invitations stay behind too, so create new ones after the move.

An organization that already uses more than its plan allows is imported all the same, and the import prints every limit it is above. It keeps what it brought, but cannot grow beyond a limit it exceeds. Above the storage limit no value can be added or changed, which includes the counters of HOTP codes, until the operator gives it a larger plan with `pasejo-server plan set ORG --plan NAME`; reading and removing still work.

The server records every export, and every refused one, as `org.export` in the organization's audit log.

## Stores

`org stores` lists the organization's stores this device sees, with the label of each store whose keys the device holds, your role and the local name under which it is registered.
