```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: Il comando del token del workload ''unbalanced' non indica alcun programma, oppure le sue virgolette non sono bilanciate.

$ pasejo org devices --org both
? 1
Error: La registrazione di https://both.example indica sia un file sia un comando per il token del workload; rimuovine uno.

$ pasejo org devices --org missing
? 1
Error: Impossibile avviare il comando del token del workload /nonexistent/pasejo-token-command.

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: Il comando del token del workload false non è riuscito con il codice di uscita 1.

```
