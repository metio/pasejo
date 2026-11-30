```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: 工作负载令牌命令“'unbalanced”没有指定程序，或其引号不配对。

$ pasejo org devices --org both
? 1
Error: https://both.example 的注册同时指定了工作负载令牌文件和工作负载令牌命令；请删除其中之一。

$ pasejo org devices --org missing
? 1
Error: 无法启动工作负载令牌命令 /nonexistent/pasejo-token-command。

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: 工作负载令牌命令 false 失败，退出码为 1。

```
