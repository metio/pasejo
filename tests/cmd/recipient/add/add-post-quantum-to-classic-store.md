A post-quantum recipient is refused next to a classic one. Replacing every recipient moves the store, but only once one of its identities opens the result.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name old-laptop
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --file pq.pub
? 1
Error: Cannot encrypt store

Caused by:
    The post-quantum recipient 'age1pq1evmz72j3n53tc…vycgfst0' cannot be combined with the classic recipient 'old-laptop': whoever breaks the classic recipient's key could decrypt the store. Replace every recipient at once with 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: None of the store's identities can decrypt the store encrypted to the new recipients, so the store was left unchanged. Add the identity of one of the new recipients with 'pasejo identity add ...' first.

Caused by:
    No matching keys found

$ pasejo identity add --file pq-identity --store something
Identity using file '[CWD]/pq-identity' added

$ pasejo recipient add --file pq.pub --name laptop --replace --quiet

$ pasejo recipient remove age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: Recipient not found in the store

$ pasejo secret add some-secret
Added secret at 'some-secret'

$ pasejo secret list
some-secret

```
