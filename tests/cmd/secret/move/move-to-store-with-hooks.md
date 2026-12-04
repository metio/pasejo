```
$ pasejo store add --path first --name first
Store 'first' added at '[CWD]/first'

$ pasejo store add --path second --name second
Store 'second' added at '[CWD]/second'

$ pasejo identity add --file some-identity --global
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --store first --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --store second --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo hook set --store first --push 'echo push first' --pull 'echo pull first'

$ pasejo hook set --store second --push 'echo push second' --pull 'echo pull second'

$ pasejo secret generate --store first some-secret
Generated secret at 'some-secret'
The store 'first' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret move --store first --to-store second some-secret moved --verbose
Executing pull hooks for store 'first'
Executing pull hooks for store 'second'
The store 'second' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Moved secret 'some-secret' from store 'first' to 'moved' in store 'second'
Executing push hooks for store 'second'
Executing push hooks for store 'first'

$ pasejo secret copy --store second --to-store first moved back --verbose
Executing pull hooks for store 'second'
Executing pull hooks for store 'first'
The store 'first' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Copied secret 'moved' from store 'second' to 'back' in store 'first'
Executing push hooks for store 'first'

```
