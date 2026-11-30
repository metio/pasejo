```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: La commande du jeton de charge de travail ''unbalanced' ne nomme aucun programme, ou ses guillemets ne sont pas équilibrés.

$ pasejo org devices --org both
? 1
Error: L'enregistrement de https://both.example nomme à la fois un fichier et une commande de jeton de charge de travail ; supprimez l'un des deux.

$ pasejo org devices --org missing
? 1
Error: La commande du jeton de charge de travail /nonexistent/pasejo-token-command ne peut pas être lancée.

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: La commande du jeton de charge de travail false a échoué avec le code de sortie 1.

```
