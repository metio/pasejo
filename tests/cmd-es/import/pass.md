```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' no contiene archivos .gpg. No se ha importado nada.

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: No se puede ejecutar './no-such-gpg'. Instale GnuPG o indique su programa con --gpg. No se ha importado nada.

Caused by:
    [..]

```
