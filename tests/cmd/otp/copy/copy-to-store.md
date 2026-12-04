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

$ pasejo recipient add --store second --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
Recipient for 'age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04' added
The store 'second' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp add --store first --type totp --secret JEQDYMZAN5YGK3RAONXXK4TDMU some-name
Added one-time password at 'some-name'
The store 'first' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp copy --store first --to-store second some-name copied
Store 'second' has other readers than store 'first': age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd, age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
The store 'second' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Copied one-time password 'some-name' from store 'first' to 'copied' in store 'second'

$ pasejo otp list --store first
some-name

$ pasejo otp list --store second
copied

$ pasejo otp copy --store first --to-store second missing elsewhere
? 1
Error: No one-time password found at 'missing'

```
