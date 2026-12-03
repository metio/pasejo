```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: 该文件是加密的 Bitwarden 导出文件。请以未加密的 JSON 格式重新导出密码库。

$ pasejo import bitwarden not-json.json
? 1
Error: 该文件不是可读的 Bitwarden JSON 导出文件。

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: 这些条目没有密码：blank。未导入任何内容。

$ pasejo import bitwarden line-break.json
? 1
Error: 这些条目的名称、URL、用户名、密码或一次性密码中含有换行符：#1。未导入任何内容。

$ pasejo import bitwarden no-name.json
? 1
Error: 这些条目既没有名称，也没有带主机的 URL：#1。未导入任何内容。

$ pasejo import bitwarden bad-otp.json
? 1
Error: 这些密钥的一次性密码不是有效的 otpauth URL：game。未导入任何内容。

$ pasejo import bitwarden vault.json
已导入的密钥：2
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。
警告：这些条目不是登录信息，已被跳过：Wi-Fi
警告：这些登录信息没有密码，已被跳过：Passkey only

```
