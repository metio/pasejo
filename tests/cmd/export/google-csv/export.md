`export google-csv` writes the header Google Password Manager writes and one
row per secret. Google Password Manager has no place for one-time passwords
and skips rows without a URL on import; a warning on stderr names both.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo import google-csv passwords.csv
Secrets imported: 1
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU github
Added one-time password at 'github'
The store 'something' is encrypted to the classic recipient 'age1fdalwkzzv0vztxm0…qssxx8qd': whoever breaks its key with a quantum computer could decrypt the store. Move the store to post-quantum recipients with 'pasejo recipient add --replace ...'.

$ pasejo export google-csv --out exported.csv
Warning: the export contains every secret in plaintext.
Warning: these secrets have no URL, and Google Password Manager skips such rows when it imports the file: github
Warning: Google Password Manager cannot store one-time passwords, so these are not part of the export: github
Wrote the export to 'exported.csv'

```
