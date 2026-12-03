```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import passage empty --identity some-identity
? 1
Error: 'empty' 中没有 .age 文件。未导入任何内容。

$ pasejo import passage foreign --identity some-identity
? 1
Error: 无法解密 'foreign/x.age'。未导入任何内容。

Caused by:
    No matching keys found

```
