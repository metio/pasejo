An export of Apple's Passwords app becomes one secret per row, named after
its title, with the `OTPAuth` column as a one-time password of the same
name.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import apple-csv Passwords.csv
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 2

$ pasejo secret list
bank.example (bob)
example.com (alice)

$ pasejo secret show "example.com (alice)"
hunter2
login: alice
uri: https://example.com/
Recovery codes
are in the safe

$ pasejo otp list
example.com (alice)

```
