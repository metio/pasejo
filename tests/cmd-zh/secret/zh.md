```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo secret generate --length 0 zero
? 1
Error: 密码长度不能为 0

$ pasejo secret generate --length 2 short
? 1
Error: 密码长度对于所需的字符类型来说太短

$ pasejo secret generate --no-numbers --no-lowercase-letters --no-uppercase-letters none
? 1
Error: 必须至少启用一种字符类型

$ pasejo secret generate edited
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo secret edit edited
? 1
...
Error: 无法读取 edited 的密钥

Caused by:
    编辑器 'false' 以状态 1 退出，因此密钥保持不变

```
