```
$ pasejo server status
https://new.example: device 0123456789abcdef0123456789abcdef (ci), fingerprint 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, not signed in
Passkeys and recovery codes: https://new.example/auth/account
- signs in to the organization 0000000000000000000000000000000a: not signed in
Audience of the token: https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest of this device: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: device 0123456789abcdef0123456789abcdef (ci), fingerprint 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, not signed in
Passkeys and recovery codes: https://bound.example/auth/account
- signs in to the organization 0000000000000000000000000000000b: not signed in
- signs in to the organization 0000000000000000000000000000000c: not signed in
Audience of the token: https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest of this device: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- organization bound (0000000000000000000000000000000b), fingerprint 03030303 03030303 03030303 03030303 03030303
- organization unlisted (0000000000000000000000000000000d), fingerprint 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: This device is not signed in to https://new.example. Run 'pasejo server login https://new.example --org 0000000000000000000000000000000a'.

$ pasejo server login https://new.example --emergency
? 1
Error: This device is not signed in to https://new.example. Run 'pasejo server login https://new.example --org 0000000000000000000000000000000a'.

$ pasejo org devices --org unlisted
? 1
Error: This machine does not sign in to the organization 0000000000000000000000000000000d. Run 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'.

$ pasejo server login https://bound.example
? 1
Error: This machine signs in to several organizations on https://bound.example. Name one with --org.

$ pasejo org create third --server https://bound.example --pq-wrappings false
? 1
Error: This machine signs in to single organizations on https://bound.example, and such a session does not reach the account. The command needs another device.

$ pasejo audit account --server https://bound.example
? 1
Error: This machine signs in to single organizations on https://bound.example, and such a session does not reach the account. The command needs another device.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: A machine that signs in by its SPIFFE ID is a member already and redeems no invitation. Leave out --invitation.

$ pasejo org devices --org bound
? 1
Error: The workload token at token cannot be read.

Caused by:
    No such file or directory (os error 2)

$ pasejo server login https://bound.example --emergency --org 0000000000000000000000000000000b
? 2
error: the argument '--emergency' cannot be used with '--org <ORG>'

Usage: pasejo server login --emergency <URL>

For more information, try '--help'.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: Signing in to one organization needs a workload token. Pass --workload-token or --workload-token-command.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org acme
? 1
Error: 'acme' is not a valid identifier.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin applies only to a machine that signs in to an organization. Pass --org as well.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example does not name a server's origin, as https://pasejo.example does.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' is not a SPIFFE trust domain: 1 to 255 lowercase letters, digits, dots, dashes and underscores, without spiffe://.

$ pasejo org workload distrust Example.org
? 1
Error: 'Example.org' is not a SPIFFE trust domain: 1 to 255 lowercase letters, digits, dots, dashes and underscores, without spiffe://.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' is not the SPIFFE ID of a workload, such as spiffe://example.org/ci.

$ pasejo org workload unbind spiffe://example.org
? 1
Error: 'spiffe://example.org' is not the SPIFFE ID of a workload, such as spiffe://example.org/ci.

$ pasejo org workload create ""
? 1
Error: The machine's name is empty.

$ pasejo org workload trust example.org --org nope
? 1
Error: No registered organization matches 'nope'.

```
