```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: El comando del token de carga de trabajo ''unbalanced' no nombra ningún programa o sus comillas no están equilibradas.

$ pasejo org devices --org both
? 1
Error: El registro de https://both.example nombra tanto un archivo como un comando de token de carga de trabajo; elimine uno de ellos.

$ pasejo org devices --org missing
? 1
Error: No se puede iniciar el comando del token de carga de trabajo /nonexistent/pasejo-token-command.

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: El comando del token de carga de trabajo false falló con el código de salida 1.

```
