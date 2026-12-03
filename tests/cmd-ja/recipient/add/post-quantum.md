```
$ pasejo store add --path store --name something
ストア 'something' を '[CWD]/store' に追加しました

$ pasejo identity add --file some-identity --store something
ファイル '[CWD]/some-identity' を使用するアイデンティティを追加しました

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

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
