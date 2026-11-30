```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: ワークロードトークンコマンド ''unbalanced' にはプログラムが指定されていないか、引用符の対応が取れていません。

$ pasejo org devices --org both
? 1
Error: https://both.example の登録にはワークロードトークンファイルとワークロードトークンコマンドの両方が指定されています。どちらか一方を削除してください。

$ pasejo org devices --org missing
? 1
Error: ワークロードトークンコマンド /nonexistent/pasejo-token-command を起動できません。

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: ワークロードトークンコマンド false は終了コード 1 で失敗しました。

```
