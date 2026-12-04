```
$ pasejo store add --path personal --name personal
Store 'personal' added at '[CWD]/personal'

$ pasejo store add --path team --name team
Store 'team' added at '[CWD]/team'

$ pasejo identity add --file some-identity --global
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --store personal --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --allow-classic --store team --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --store team --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04 --name colleague
Recipient for 'age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04' added
The store 'team' is encrypted to the classic recipient 'me': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret generate --store personal some-secret
Generated secret at 'some-secret'
The store 'personal' is encrypted to the classic recipient 'me': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo secret copy --store personal --to-store team some-secret shared/secret
Store 'team' has other readers than store 'personal': me (age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd), colleague (age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04)
The store 'team' is encrypted to the classic recipient 'me': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Copied secret 'some-secret' from store 'personal' to 'shared/secret' in store 'team'

$ pasejo secret list --store personal
some-secret

$ pasejo secret list --store team
shared/secret

$ pasejo secret copy --store personal --to-store team some-secret shared/secret --force
Store 'team' has other readers than store 'personal': me (age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd), colleague (age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04)
The store 'team' is encrypted to the classic recipient 'me': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.
Copied secret 'some-secret' from store 'personal' to 'shared/secret' in store 'team'

$ pasejo secret copy --store personal --to-store team missing elsewhere
? 1
Error: No secret found at 'missing'

```
