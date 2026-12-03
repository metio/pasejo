```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: 该文件没有 username 列。

$ pasejo import google-csv two-passwords.csv
? 1
Error: 该文件有多个 password 列。

$ pasejo import google-csv no-password.csv
? 1
Error: 这些行没有密码（第 2, 4 行）。未导入任何内容。

$ pasejo import google-csv line-break.csv
? 1
Error: 这些行的名称、URL、用户名或密码中含有换行符（第 2 行）。未导入任何内容。

$ pasejo import google-csv no-name.csv
? 1
Error: 这些行既没有名称，也没有带主机的 URL（第 2 行）。未导入任何内容。

$ pasejo import google-csv not-utf8.csv
? 1
Error: 该文件不是可读的 CSV 文件。

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo import google-csv passwords.csv
? 1
Error: 这些密钥已存在：example.com。使用 --force 覆盖它们，或使用 --skip-existing 保留它们。未导入任何内容。

$ pasejo import google-csv --skip-existing passwords.csv
这些密钥已存在，已保留：example.com
已导入的密钥：1
存储 'something' 是为传统接收者 'age1fdalwkzzv0vztxm0…qssxx8qd' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

```
