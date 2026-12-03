```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
Recipient for 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' added

$ pasejo secret generate some-secret --length='-8'
? 2
error: invalid value '-8' for '--length <LENGTH>': invalid digit found in string

For more information, try '--help'.

$ pasejo secret generate some-secret --length 0
? 1
Error: The password length must not be 0

$ pasejo secret generate some-secret --length 2
? 1
Error: The password length is too short for the required character kinds

```
