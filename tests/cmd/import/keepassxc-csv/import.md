A KeePassXC export becomes one secret per entry, named after its title below
its group without the root group, with its TOTP as a one-time password of the
same name. A TOTP with an encoder, such as Steam's, refuses the import.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import keepassxc-csv steam.csv
? 1
Error: These secrets have a one-time password that is not a valid otpauth URL: Games/Steam. Nothing was imported.

$ pasejo import keepassxc-csv export.csv
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 2

$ pasejo secret list
Bank
Work/Mail

$ pasejo secret show Work/Mail
hunter2
login: alice
uri: https://mail.example.com/
first line
second line

$ pasejo otp list
Work/Mail

```
