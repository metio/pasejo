```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo export bitwarden --out backup.json
警告：导出内容包含所有明文密钥。
警告：Bitwarden 无法存储 HOTP 一次性密码，因此以下条目不包含在导出中：bank
警告：以下一次性密码没有同名的密文，不包含在导出中：orphan
已将导出写入 'backup.json'

$ pasejo secret generate github
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo export google-csv --out google.csv
警告：导出内容包含所有明文密钥。
警告：这些密钥没有 URL，Google 密码管理工具导入文件时会跳过这些行：github
警告：Google 密码管理工具无法存储一次性密码，因此这些不在导出内容中：bank, orphan
已将导出写入 'google.csv'

```
