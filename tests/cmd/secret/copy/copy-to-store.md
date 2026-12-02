```
$ pasejo store add --path personal --name personal
Store 'personal' added at '[CWD]/personal'

$ pasejo store add --path team --name team
Store 'team' added at '[CWD]/team'

$ pasejo identity add --file some-identity --global
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --store personal --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --store team --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo recipient add --store team --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04 --name colleague
Recipient for 'age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04' added

$ pasejo secret generate --store personal some-secret
Generated secret at 'some-secret'

$ pasejo secret copy --store personal --to-store team some-secret shared/secret
Store 'team' has other readers than store 'personal': me (age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd), colleague (age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04)
Copied secret 'some-secret' from store 'personal' to 'shared/secret' in store 'team'

$ pasejo secret list --store personal
some-secret

$ pasejo secret list --store team
shared/secret

$ pasejo secret copy --store personal --to-store team some-secret shared/secret --force
Store 'team' has other readers than store 'personal': me (age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd), colleague (age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04)
Copied secret 'some-secret' from store 'personal' to 'shared/secret' in store 'team'

$ pasejo secret copy --store personal --to-store team missing elsewhere
? 1
Error: No secret found at 'missing'

```
