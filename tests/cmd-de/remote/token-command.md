```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: Der Workload-Token-Befehl ''unbalanced' nennt kein Programm, oder seine Anführungszeichen sind unausgeglichen.

$ pasejo org devices --org both
? 1
Error: Die Registrierung von https://both.example nennt sowohl eine Workload-Token-Datei als auch einen Workload-Token-Befehl; entfernen Sie eines davon.

$ pasejo org devices --org missing
? 1
Error: Der Workload-Token-Befehl /nonexistent/pasejo-token-command kann nicht gestartet werden.

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: Der Workload-Token-Befehl false ist mit dem Exit-Code 1 fehlgeschlagen.

```
