```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity
Identity using file '[CWD]/some-identity' added

$ pasejo hook set --push 'echo push' --pull 'echo pull'

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --public-key age1acvmq9pv8lwr60xa7va36vnz2wr78zutk3mpy3jzyw8pfpdeg45qjhfqp8 --quiet

$ pasejo recipient add --allow-classic --public-key age142fqusnk9ye2nap204yryenxejkwuztt0xqnt8626gx7c5a96djs7smpyg --verbose
Executing pull hooks for store 'something'
Recipient for 'age142fqusnk9ye2nap204yryenxejkwuztt0xqnt8626gx7c5a96djs7smpyg' added
Executing push hooks for store 'something'

```
