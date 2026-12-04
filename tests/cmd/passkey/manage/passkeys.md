A store read by one person accepts passkeys without a setting. A Bitwarden
login's passkey is stored under the login's name, a login holding only a
passkey yields the passkey alone, and a passkey that is not ES256 is left
out with a warning. Listing names the relying party and the user, never the
key, and removing a passkey reminds that the relying party still accepts it.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo passkey setting
The store has no passkey setting and accepts passkeys while a single person reads it.

$ pasejo import bitwarden vault.json
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 3
Warning: these logins were imported without their passkeys, which are not single ES256 passkeys: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo secret list
Old
work/Mail

$ pasejo passkey remove Forge
? 1
Error: Cannot get user confirmation from non-terminal input. Use --force to skip confirmation.

$ pasejo passkey remove Forge --force
Removed the passkey 'Forge'. The relying party still accepts it until you delete it in your account there.
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo passkey remove Forge --force
? failed
Error: No passkey found at 'Forge'

$ pasejo passkey list
work/Mail  mail.example.com  alice@example.com

$ pasejo passkey setting refuse
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
The store refuses new passkeys.

$ pasejo passkey setting
The store refuses new passkeys.

$ pasejo passkey setting default
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
The store has no passkey setting and accepts passkeys while a single person reads it.

```
