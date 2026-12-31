```
$ pasejo store add --path something --name something
Store 'something' added at '[CWD]/something'

$ pasejo store add --path other --name other
Store 'other' added at '[CWD]/other'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo identity add --file some-identity --store other
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --store something
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name Bob --store other
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo store decrypt --store something --yes-i-know
store_key = "[..]"
generation = 1

[[recipients]]
name = ""
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]

[otp]


$ pasejo store merge --common-ancestor something --current-version something --other-version other
? 1
Error: The other version of the store 'something' changed in ways this device did not make, so the merge stops:
  its store key was replaced: somebody who never read this store wrote it, or another device removed a recipient
If you trust the change, run 'pasejo store ack --store something'. Otherwise restore the store file from its history, for example with 'git revert'.

$ pasejo store ack --store something --yes
A merge refused another version of the store 'something', which changed:
  its store key was replaced: somebody who never read this store wrote it, or another device removed a recipient
The store 'something' is trusted as shown

$ pasejo store merge --common-ancestor something --current-version something --other-version other

$ pasejo store decrypt --store something --yes-i-know
store_key = "[..]"
generation = 2

[[recipients]]
name = "Bob"
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]

[otp]


```
