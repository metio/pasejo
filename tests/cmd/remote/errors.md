```
$ pasejo recipient list
? 1
Error: The store 'team' is a remote store; recipients, hooks and merges do not apply to it.

$ pasejo hook get
? 1
Error: The store 'team' is a remote store; recipients, hooks and merges do not apply to it.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' is not a date in the form YYYY-MM-DD.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: The store 'files' is not a remote store.

$ pasejo org devices --org nope
? 1
Error: No registered organization matches 'nope'.

$ pasejo org plan --org nope
? 1
Error: No registered organization matches 'nope'.

$ pasejo org billing --org nope
? 1
Error: No registered organization matches 'nope'.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: No server is registered at https://other.example. Run 'pasejo server login https://other.example'.

$ pasejo audit account --server https://other.example
? 1
Error: No server is registered at https://other.example. Run 'pasejo server login https://other.example'.

$ pasejo org devices
? 1
Error: This device is not signed in to https://pasejo.example. Run 'pasejo server login https://pasejo.example'.

$ pasejo server login https://other.example --emergency
? 1
Error: Emergency sign-in needs a device that is already registered at https://other.example.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed is not KEY=VALUE.

$ pasejo org policy set org_future=1
? 1
Error: This pasejo does not know the policy org_future. Pass --server for a policy the server enforces.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 is not a valid value for the policy unlock_max_seconds.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key is not a policy name: names are lowercase letters, digits and underscores, starting with a letter.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem holds no PEM certificates.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem must hold exactly two certificates: the attestation of the YubiKey's slot, then the YubiKey's own certificate from slot f9.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem holds no PEM certificates.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: This pasejo was built without YubiKey support. Record the attestation with ykman and pass it with --attestation.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p is not an age-plugin-yubikey recipient, so no YubiKey can attest it.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem already exists; a paper key is never written over another file.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem is not a paper key file.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' is not an http or https URL.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml exists. Pass --force to replace it.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: The recipient 'age1ql3z7hjy54pw3hyw…aqmcac8p' is classic: whoever breaks its key with a quantum computer could decrypt every store key this device receives. Use a post-quantum identity or recipient (age1pq1..., age1tagpq1...) or accept a classic device with '--allow-classic'.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: The recovery recipient 'age1ql3z7hjy54pw3hyw…aqmcac8p' is classic: whoever breaks its key with a quantum computer could decrypt every store of the organization. Use a post-quantum recipient (age1pq1..., age1tagpq1...) or accept a classic recovery recipient with '--allow-classic'.

$ pasejo org create founded
? 1
Error: This device's recipient 'age1ql3z7hjy54pw3hyw…aqmcac8p' is classic, and a new organization takes post-quantum devices only. Change this device's keys with 'pasejo server keys --recipient age1pq1...', or found an organization that admits classic keys with '--pq-wrappings false'.

```
