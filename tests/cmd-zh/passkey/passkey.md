```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
此存储没有通行密钥设置，在只有一个人读取时接受通行密钥。

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo passkey setting
此存储没有通行密钥设置，因为有多人读取而拒绝通行密钥。

$ pasejo import bitwarden vault.json
? failed
Error: 此存储拒绝通行密钥，因此未写入任何内容：work/Mail, Forge。存储中的通行密钥是每位读者都持有的凭据；仅当每位读者都可以持有它时才运行 'pasejo passkey setting allow'。

$ pasejo passkey setting allow
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。
此存储接受通行密钥。

$ pasejo import bitwarden vault.json
警告：多人读取此存储，每人都能用这些通行密钥登录：work/Mail, Forge。移除读者无法收回通行密钥；只有在依赖方注册新的通行密钥并在那里删除旧的才行。每位读者还会从通行密钥得到相同的 PRF 结果，因此网站用这种通行密钥加密的数据，每位读者都能打开。
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。
已导入的密钥：3
警告：这些登录项在导入时未带通行密钥，因为它们不是单个 ES256 通行密钥：Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
警告：导出内容包含所有明文密钥。
这些通行密钥不在导出中；传入 --passkeys 可连同私钥一起导出：Forge, work/Mail
已将导出写入 'export.json'

$ pasejo export bitwarden --passkeys --out export.json
警告：导出内容包含所有明文密钥。
警告：导出包含 2 个通行密钥的私钥。任何持有它的人都能用它们登录。
已将导出写入 'export.json'

$ pasejo export google-csv --out export.csv
警告：导出内容包含所有明文密钥。
警告：Google 的 CSV 格式没有通行密钥，因此这些不在导出中：Forge, work/Mail
已将导出写入 'export.csv'

$ pasejo passkey remove Forge --force
已删除通行密钥 'Forge'。在你于依赖方账户中删除它之前，依赖方仍会接受它。
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo passkey remove Forge --force
? failed
Error: 在 'Forge' 未找到通行密钥

$ pasejo passkey setting refuse
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。
此存储拒绝新的通行密钥。

```
