```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' non contiene file .gpg. Non è stato importato nulla.

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: Impossibile eseguire './no-such-gpg'. Installa GnuPG o indica il suo programma con --gpg. Non è stato importato nulla.

Caused by:
    [..]

```
