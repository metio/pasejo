```
$ pasejo store add --path ancestor --name ancestor
Store 'ancestor' added at '[CWD]/ancestor'

$ pasejo store add --path current --name current
Store 'current' added at '[CWD]/current'

$ pasejo store add --path other --name other
Store 'other' added at '[CWD]/other'

$ pasejo identity add --file some-identity --store ancestor
Identity using file '[CWD]/some-identity' added

$ pasejo identity add --file some-identity --store current
Identity using file '[CWD]/some-identity' added

$ pasejo identity add --file some-identity --store other
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --store ancestor
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --store current
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --store other
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo otp add --type totp --secret JFQDYMZAN5YGK3RAONXXK4TDMU some-name --store current
Added one-time password at 'some-name'
The store 'current' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp add --type totp --secret JEQDYMZAN5YGK3RAONXXK4TDMU some-name --store other
Added one-time password at 'some-name'
The store 'other' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret generate secret1 --store current
Generated secret at 'secret1'
The store 'current' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret generate secret1 --store other
Generated secret at 'secret1'
The store 'other' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo recipient add --allow-classic --public-key age15nh49vntjcaqcuqk604sg9fd568zazqhedx7mz4mled245wy9u5sl3dlvl --name someone --store current
Recipient for 'age15nh49vntjcaqcuqk604sg9fd568zazqhedx7mz4mled245wy9u5sl3dlvl' added

$ pasejo recipient add --allow-classic --public-key age15nh49vntjcaqcuqk604sg9fd568zazqhedx7mz4mled245wy9u5sl3dlvl --name different --store other
Recipient for 'age15nh49vntjcaqcuqk604sg9fd568zazqhedx7mz4mled245wy9u5sl3dlvl' added

$ pasejo store decrypt --store ancestor --yes-i-know
store_key = "[..]"
generation = 1

[[recipients]]
name = ""
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]

[otp]


$ pasejo store merge --store current --common-ancestor ancestor --current-version current --other-version other
? 1
Error: The other version of the store 'current' changed in ways this device did not make, so the merge stops:
  its store key was replaced: somebody who never read this store wrote it, or another device removed a recipient
If you trust the change, run 'pasejo store ack --store current'. Otherwise restore the store file from its history, for example with 'git revert'.

$ pasejo store ack --store current --yes
A merge refused another version of the store 'current', which changed:
  its store key was replaced: somebody who never read this store wrote it, or another device removed a recipient
The store 'current' is trusted as shown

$ pasejo store merge --store current --common-ancestor ancestor --current-version current --other-version other
? 1
Merge conflict for recipient with public key 'age15nh49vntjcaqcuqk604sg9fd568zazqhedx7mz4mled245wy9u5sl3dlvl': names 'someone' and 'different' differ
Merge conflict for secret at 'secret1': values differ in the two versions
Merge conflict for one-time password at 'some-name': values differ in the two versions
Error: Merge conflict detected in recipients. Please resolve manually.
       Merge conflict detected in secrets. Please resolve manually.
       Merge conflict detected in one-time passwords. Please resolve manually.

$ pasejo store decrypt --store ancestor --yes-i-know
store_key = "[..]"
generation = 1

[[recipients]]
name = ""
public_key = "age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd"

[secrets]

[otp]


```
