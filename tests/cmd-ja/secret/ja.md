```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo secret generate --length 0 zero
? 1
Error: パスワードの長さを 0 にすることはできません

$ pasejo secret generate --length 2 short
? 1
Error: パスワードの長さが必要な文字の種類に対して短すぎます

$ pasejo secret generate --no-numbers --no-lowercase-letters --no-uppercase-letters none
? 1
Error: 少なくとも 1 種類の文字を有効にする必要があります

$ pasejo secret generate edited
[..]
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo secret edit edited
? 1
...
Error: edited のシークレットを読み込めませんでした

Caused by:
    エディター 'false' がステータス 1 で終了したため、シークレットは変更されていません

```
