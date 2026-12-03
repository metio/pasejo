A Bitwarden export becomes one secret per login with a password: the
password on line 1, `login:` and `uri:` fields, further URIs, custom fields,
then the notes. A login in a folder is named below it, and its TOTP becomes
a one-time password of the same name. Secure notes and logins without a
password are named in warnings and left out.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import bitwarden vault.json
Secrets imported: 2
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Warning: these items are not logins and were left out: Wi-Fi
Warning: these logins have no password and were left out: Passkey only

$ pasejo secret list
Bank
work/Mail

$ pasejo secret show work/Mail
hunter2
login: alice
uri: https://mail.example.com/
https://webmail.example.com/
email: alice@example.com
Recovery codes are in the safe

$ pasejo secret show Bank
s3cret
login: bob

$ pasejo otp list
Bank
work/Mail

```
