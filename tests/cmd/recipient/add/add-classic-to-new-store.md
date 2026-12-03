A new store takes a classic recipient only with `--allow-classic`, and every command that writes a classic store warns once.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name old-laptop
? 1
Error: The recipient 'old-laptop' is classic: whoever breaks its key with a quantum computer could decrypt the store. Use a post-quantum recipient (age1pq1..., age1tagpq1...) or accept a classic store with '--allow-classic'.

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name old-laptop
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo secret generate some-secret
Generated secret at 'some-secret'
The store 'something' is encrypted to the classic recipient 'old-laptop': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo identity add --file pq-identity --store something
Identity using file '[CWD]/pq-identity' added

$ pasejo recipient add --file pq.pub --name laptop --replace --quiet

$ pasejo secret generate other-secret
Generated secret at 'other-secret'

```
