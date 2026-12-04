A Firefox export becomes one secret per login, named after the host of its
URL; logins sharing a host are told apart by their username. The row of the
Firefox account signed in to the browser is left out.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import firefox-csv logins.csv
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Secrets imported: 3

$ pasejo secret list
example.com/alice
example.com/bob
intranet.example.org

$ pasejo secret show example.com/bob
pa,ss"word
login: bob
uri: https://example.com

$ pasejo secret show intranet.example.org
basic
uri: https://intranet.example.org:8443

```
