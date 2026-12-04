A Google Password Manager export becomes one secret per row: the password on
line 1, `login:` and `uri:` fields, then the note. Rows sharing a name are
told apart by their username, and a row without a name is named after the
host of its URL.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import google-csv passwords.csv
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 4

$ pasejo secret list
My App
example.com/alice
example.com/bob
login.example.org

$ pasejo secret show example.com/alice
hunter2
login: alice
uri: https://example.com/

$ pasejo secret show example.com/bob
pa,ss"word
login: bob
uri: https://example.com/
first line
second line

$ pasejo secret show "My App"
s3cret
login: carol
uri: android://hash@com.example.app/

$ pasejo secret show login.example.org
only-password
uri: https://login.example.org/path

```
