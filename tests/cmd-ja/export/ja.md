```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo export bitwarden --out backup.json
警告: エクスポートにはすべてのシークレットが平文で含まれます。
警告: Bitwarden は HOTP ワンタイムパスワードを保存できないため、次のものはエクスポートに含まれません: bank
警告: 次のワンタイムパスワードには同名のシークレットがないため、エクスポートに含まれません: orphan
エクスポートを 'backup.json' に書き込みました

$ pasejo secret generate github
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo export google-csv --out google.csv
警告: エクスポートにはすべてのシークレットが平文で含まれます。
警告: これらのシークレットには URL がなく、Google パスワード マネージャーはファイルのインポート時にそのような行をスキップします: github
警告: Google パスワード マネージャーはワンタイムパスワードを保存できないため、これらはエクスポートに含まれません: bank, orphan
エクスポートを 'google.csv' に書き込みました

```
