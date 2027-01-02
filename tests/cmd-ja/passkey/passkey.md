```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
このストアにはパスキーの設定がなく、読む人が一人の間はパスキーを受け入れます。

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo passkey setting
このストアにはパスキーの設定がなく、複数の人が読むためパスキーを拒否します。

$ pasejo import bitwarden vault.json
? failed
Error: このストアはパスキーを拒否するため、何も書き込まれませんでした: work/Mail, Forge。ストア内のパスキーは読む人全員が持つ認証情報です。読む人全員が持ってよい場合にのみ 'pasejo passkey setting allow' を実行してください。

$ pasejo passkey setting allow
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
このストアはパスキーを受け入れます。

$ pasejo import bitwarden vault.json
警告: このストアは複数の人が読んでおり、全員が次のパスキーでサインインできます: work/Mail, Forge。読む人を外してもパスキーは取り戻せません。依拠当事者で新しいパスキーを登録し、古いものをそこで削除する必要があります。また、読む人は全員、パスキーから同じ PRF の結果を得るため、サイトがそのパスキーで暗号化したデータは全員が開けます。
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
インポートしたシークレット: 3
警告: 次のログインは、単一の ES256 パスキーではないため、パスキーなしでインポートされました: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
警告: エクスポートにはすべてのシークレットが平文で含まれます。
次のパスキーはエクスポートに含まれていません。秘密鍵ごとエクスポートするには --passkeys を指定してください: Forge, work/Mail
エクスポートを 'export.json' に書き込みました

$ pasejo export bitwarden --passkeys --out export.json
警告: エクスポートにはすべてのシークレットが平文で含まれます。
警告: エクスポートには 2 個のパスキーの秘密鍵が含まれています。これを持つ人は誰でもそれらでサインインできます。
エクスポートを 'export.json' に書き込みました

$ pasejo export google-csv --out export.csv
警告: エクスポートにはすべてのシークレットが平文で含まれます。
警告: Google の CSV 形式にはパスキーがないため、次のものはエクスポートに含まれていません: Forge, work/Mail
エクスポートを 'export.csv' に書き込みました

$ pasejo passkey remove Forge --force
パスキー 'Forge' を削除しました。依拠当事者は、そちらのアカウントで削除するまでこのパスキーを受け入れ続けます。
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo passkey remove Forge --force
? failed
Error: 'Forge' にパスキーが見つかりません

$ pasejo passkey setting refuse
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
このストアは新しいパスキーを拒否します。

```
