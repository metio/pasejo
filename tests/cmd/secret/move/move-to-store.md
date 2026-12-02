```
$ pasejo store add --path first --name first
Store 'first' added at '[CWD]/first'

$ pasejo store add --path second --name second
Store 'second' added at '[CWD]/second'

$ pasejo identity add --file some-identity --global
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --store first --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --store second --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo secret generate --store first some-secret
Generated secret at 'some-secret'

$ pasejo secret move --store first --to-store second some-secret moved
Moved secret 'some-secret' from store 'first' to 'moved' in store 'second'

$ pasejo secret list --store first

$ pasejo secret list --store second
moved

$ pasejo secret move --store second --to-store second moved renamed
Moved secret from 'moved' to 'renamed'

$ pasejo secret list --store second
renamed

```
