```
$ pasejo store add --path store --name something
ストア 'something' を '[CWD]/store' に追加しました

$ pasejo identity add --file some-identity --store something
ファイル '[CWD]/some-identity' を使用するアイデンティティを追加しました

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: 受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' は従来型です。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。ポスト量子の受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型のストアを受け入れてください。

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo secret generate some-secret
'some-secret' にシークレットを生成しました
ストア 'something' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。

$ pasejo recipient add --file pq.pub
? 1
Error: ストアを暗号化できません

Caused by:
    ポスト量子受信者 'age1pq1evmz72j3n53tc…vycgfst0' は従来型の受信者 'age1fdalwkzzv0vztxm0…qssxx8qd' と組み合わせられません。従来型の受信者の鍵を破った者がストアを復号できてしまうためです。'pasejo recipient add --replace ...' ですべての受信者を一度に置き換えてください。

$ pasejo recipient add --file pq.pub --replace
? 1
Error: ストアのどのアイデンティティも、新しい受信者向けに暗号化されたストアを復号できないため、ストアは変更されていません。先に 'pasejo identity add ...' で新しい受信者のいずれかのアイデンティティを追加してください。

Caused by:
    No matching keys found

```
