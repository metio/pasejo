```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' には .gpg ファイルがありません。何もインポートされませんでした。

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: './no-such-gpg' を実行できません。GnuPG をインストールするか、--gpg でそのプログラムを指定してください。何もインポートされませんでした。

Caused by:
    [..]

```
