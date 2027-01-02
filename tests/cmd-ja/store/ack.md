```
$ pasejo store add --path store --name s
ストア 's' を '[CWD]/store' に追加しました

$ pasejo identity add --file some-identity --store s
ファイル '[CWD]/some-identity' を使用するアイデンティティを追加しました

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
受信者 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' を追加しました

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
'some-secret' にシークレットを生成しました
ストア 's' は従来型の受信者 'me' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: ストア 's' はこのデバイスが行っていない方法で変更されたため、pasejo は読み書きしません:
  世代 2 から 1 に戻りました
この変更を信頼する場合は 'pasejo store ack --store s' を実行してください。そうでない場合は、たとえば 'git revert' でストアファイルを履歴から復元してください。

$ pasejo store ack
? 1
このデバイスが最後に見てから、ストア 's' は変更されました:
  世代 2 から 1 に戻りました
Error: 端末がない場合は、ストア 's' を信頼するために --yes を指定してください

$ pasejo store ack --yes
このデバイスが最後に見てから、ストア 's' は変更されました:
  世代 2 から 1 に戻りました
ストア 's' を表示されたとおりに信頼しました

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
ストア 't' を '[CWD]/other' に追加しました
ストアファイルはすでに存在します: 使用する前に 'pasejo store ack --store t' で受信者を確認してください

$ pasejo identity add --file some-identity --store t
ファイル '[CWD]/some-identity' を使用するアイデンティティを追加しました

$ pasejo secret list --store t
? 1
Error: ストア 't' は既存のファイルから追加され、このデバイスではまだ受信者が確認されていません。'pasejo store ack --store t' を実行して確認してください。

$ pasejo store ack --store t --yes
ストア 't' の暗号化先:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
ストア 't' を表示されたとおりに信頼しました

```
