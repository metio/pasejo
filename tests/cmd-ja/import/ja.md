```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: ファイルに username 列がありません。

$ pasejo import google-csv two-passwords.csv
? 1
Error: ファイルに password 列が複数あります。

$ pasejo import google-csv no-password.csv
? 1
Error: これらの行にはパスワードがありません (行 2, 4)。何もインポートされませんでした。

$ pasejo import google-csv line-break.csv
? 1
Error: これらの行の名前、URL、ユーザー名、またはパスワードに改行が含まれています (行 2)。何もインポートされませんでした。

$ pasejo import google-csv no-name.csv
? 1
Error: これらの行には名前もホストを含む URL もありません (行 2)。何もインポートされませんでした。

$ pasejo import google-csv not-utf8.csv
? 1
Error: このファイルは読み取り可能な CSV ファイルではありません。

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo import google-csv passwords.csv
? 1
Error: これらのシークレットは既に存在します: example.com。上書きするには --force、保持するには --skip-existing を使用してください。何もインポートされませんでした。

$ pasejo import google-csv --skip-existing passwords.csv
これらのシークレットは既に存在するため、保持しました: example.com
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
インポートしたシークレット: 1

```
