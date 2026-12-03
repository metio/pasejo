```
$ pasejo store add --path store --name something
已在 '[CWD]/store' 添加存储 'something'

$ pasejo identity add --file some-identity --store something
已添加使用文件 '[CWD]/some-identity' 的身份

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo recipient add --file pq.pub
? 1
Error: 无法加密存储

Caused by:
    后量子接收者 'age1pq1evmz72j3n53tc…vycgfst0' 不能与传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 组合：破解传统接收者密钥的人即可解密存储。请使用 'pasejo recipient add --replace ...' 一次性替换所有接收者。

$ pasejo recipient add --file pq.pub --replace
? 1
Error: 存储的任何身份都无法解密为新接收者加密的存储，因此存储未被更改。请先使用 'pasejo identity add ...' 添加其中一个新接收者的身份。

Caused by:
    No matching keys found

```
