```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' 中没有 .gpg 文件。未导入任何内容。

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: 无法运行 './no-such-gpg'。请安装 GnuPG，或用 --gpg 指定其程序。未导入任何内容。

Caused by:
    [..]

```
