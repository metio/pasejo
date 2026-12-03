An encrypted export, a file that is not an export, and logins the import
cannot turn into secrets each refuse the whole import and leave the store as
it was.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import bitwarden encrypted.json
? 1
Error: The file is an encrypted Bitwarden export. Export the vault again in the unencrypted JSON format.

$ pasejo import bitwarden not-json.json
? 1
Error: The file is not a readable Bitwarden JSON export.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: These entries have no password: blank. Nothing was imported.

$ pasejo import bitwarden line-break.json
? 1
Error: These entries have a line break in their name, URL, username, password or one-time password: #1. Nothing was imported.

$ pasejo import bitwarden no-name.json
? 1
Error: These entries have neither a name nor a URL with a host: #1. Nothing was imported.

$ pasejo import bitwarden bad-otp.json
? 1
Error: These secrets have a one-time password that is not a valid otpauth URL: game. Nothing was imported.

$ pasejo secret generate Bank
Generated secret at 'Bank'
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo import bitwarden vault.json
? 1
Error: These secrets already exist: Bank. Use --force to overwrite them or --skip-existing to keep them. Nothing was imported.

$ pasejo secret list
Bank

```
