```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: このファイルは暗号化された Bitwarden のエクスポートです。保管庫を暗号化されていない JSON 形式で再度エクスポートしてください。

$ pasejo import bitwarden not-json.json
? 1
Error: このファイルは読み取り可能な Bitwarden の JSON エクスポートではありません。

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: これらの項目にはパスワードがありません: blank。何もインポートされませんでした。

$ pasejo import bitwarden line-break.json
? 1
Error: これらの項目の名前、URL、ユーザー名、パスワード、またはワンタイムパスワードに改行が含まれています: #1。何もインポートされませんでした。

$ pasejo import bitwarden no-name.json
? 1
Error: これらの項目には名前もホストを含む URL もありません: #1。何もインポートされませんでした。

$ pasejo import bitwarden bad-otp.json
? 1
Error: これらのシークレットのワンタイムパスワードは有効な otpauth URL ではありません: game。何もインポートされませんでした。

$ pasejo import bitwarden vault.json
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
インポートしたシークレット: 2
警告: これらの項目はログインではないため、除外しました: Wi-Fi
警告: これらのログインにはパスワードがないため、除外しました: Passkey only

```
