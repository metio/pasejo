```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import passage empty --identity some-identity
? 1
Error: 'empty' non contiene file .age. Non è stato importato nulla.

$ pasejo import passage foreign --identity some-identity
? 1
Error: Impossibile decifrare 'foreign/x.age'. Non è stato importato nulla.

Caused by:
    No matching keys found

```
