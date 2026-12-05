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

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --store other
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo secret add secret1 --store something
Added secret at 'secret1'
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret add secret1 --store other
Added secret at 'secret1'
The store 'other' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp add --type totp --secret JEQDYMZAN5YGK3RAONXXK4TDMU some-name --store something
Added one-time password at 'some-name'
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp add --type totp --secret JEQDYMZAN5YGK3RAONXXK4TDMU some-name --store other
Added one-time password at 'some-name'
The store 'other' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo store decrypt --store something --yes-i-know
store_key = "[..]"
generation = 3

[[recipients]]
name = ""
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]
secret1 = ""

[otp.some-name]
secret = "JEQDYMZAN5YGK3RAONXXK4TDMU"
otp_type = "Totp"
algorithm = "Sha1"
digits = 6
period = 30
counter = 0
skew = 0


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
generation = 4

[[recipients]]
name = ""
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]
secret1 = ""

[otp.some-name]
secret = "JEQDYMZAN5YGK3RAONXXK4TDMU"
otp_type = "Totp"
algorithm = "Sha1"
digits = 6
period = 30
counter = 0
skew = 0


```
