```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty' enthält keine .gpg-Dateien. Nichts wurde importiert.

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: './no-such-gpg' kann nicht ausgeführt werden. Installieren Sie GnuPG oder geben Sie sein Programm mit --gpg an. Nichts wurde importiert.

Caused by:
    [..]

```
