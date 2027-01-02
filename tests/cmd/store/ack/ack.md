A store file rolled back behind this device's last write, and a store added from an existing file, are refused until `store ack` trusts them.

```
$ pasejo store add --path store --name s
Store 's' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store s
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
Generated secret at 'some-secret'
The store 's' is encrypted to the classic recipient 'me': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: The store 's' changed in ways this device did not make, so pasejo neither reads nor writes it:
  it went back from generation 2 to 1
If you trust the change, run 'pasejo store ack --store s'. Otherwise restore the store file from its history, for example with 'git revert'.

$ pasejo store ack
? 1
The store 's' changed since this device last saw it:
  it went back from generation 2 to 1
Error: Without a terminal, pass --yes to trust the store 's'

$ pasejo store ack --yes
The store 's' changed since this device last saw it:
  it went back from generation 2 to 1
The store 's' is trusted as shown

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
Store 't' added at '[CWD]/other'
The store file exists already: confirm its recipients with 'pasejo store ack --store t' before using it

$ pasejo identity add --file some-identity --store t
Identity using file '[CWD]/some-identity' added

$ pasejo secret list --store t
? 1
Error: The store 't' was added from an existing file and nobody confirmed its recipients on this device yet. Run 'pasejo store ack --store t' to review them.

$ pasejo store ack --store t --yes
The store 't' is encrypted to:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
The store 't' is trusted as shown

```
