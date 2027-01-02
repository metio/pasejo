A store read by more than one person refuses passkeys until its setting
allows them, and then warns that every reader can sign in with them.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
Recipient for 'age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04' added
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo passkey setting
The store has no passkey setting and refuses passkeys because more than one person reads it.

$ pasejo import bitwarden vault.json
? failed
Error: The store refuses passkeys, so nothing was written: work/Mail, Forge. A passkey in a store is a credential every reader holds; run 'pasejo passkey setting allow' only if every reader may hold it.

$ pasejo secret list

$ pasejo passkey setting allow
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
The store accepts passkeys.

$ pasejo import bitwarden vault.json
Warning: more than one person reads this store, and each of them can sign in with these passkeys: work/Mail, Forge. Removing a reader does not take a passkey back; only registering a new passkey at the relying party and deleting the old one there does. Every reader also gets the same PRF results from a passkey, so data a site encrypted with such a passkey opens for each of them.
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 3
Warning: these logins were imported without their passkeys, which are not single ES256 passkeys: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

```
