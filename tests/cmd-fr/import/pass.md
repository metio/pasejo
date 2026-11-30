```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' ne contient aucun fichier .gpg. Rien n'a été importé.

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: Impossible d'exécuter './no-such-gpg'. Installez GnuPG ou indiquez son programme avec --gpg. Rien n'a été importé.

Caused by:
    [..]

```
