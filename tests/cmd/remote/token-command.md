```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: The workload token command ''unbalanced' names no program, or its quotes are unbalanced.

$ pasejo server login https://new.example --workload-token-command ""
? 1
Error: The workload token command '' names no program, or its quotes are unbalanced.

$ pasejo server login https://new.example --workload-token token --workload-token-command printf
? 2
error: the argument '--workload-token <WORKLOAD_TOKEN>' cannot be used with '--workload-token-command <COMMAND>'

Usage: pasejo[EXE] server login --workload-token <WORKLOAD_TOKEN> <URL>

For more information, try '--help'.

$ pasejo org devices --org both
? 1
Error: The registration of https://both.example names both a workload token file and a workload token command; remove one of them.

$ pasejo org devices --org missing
? 1
Error: The workload token command /nonexistent/pasejo-token-command cannot be started.

Caused by:
...

```
