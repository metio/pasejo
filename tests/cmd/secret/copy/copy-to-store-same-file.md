```
$ pasejo store add --path store --name one
Store 'one' added at '[CWD]/store'

$ pasejo store add --path store --name two
Store 'two' added at '[CWD]/store'

$ pasejo identity add --file some-identity --global
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --store one --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo secret generate --store one some-secret
Generated secret at 'some-secret'
The store 'one' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret copy --store one --to-store two some-secret elsewhere
? 1
Error: Stores 'one' and 'two' use the same file '[CWD]/store'. Copy within one store by leaving out --to-store.

```
