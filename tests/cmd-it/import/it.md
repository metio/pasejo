```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: Il file non ha una colonna username.

$ pasejo import google-csv two-passwords.csv
? 1
Error: Il file ha più di una colonna password.

$ pasejo import google-csv no-password.csv
? 1
Error: Queste righe non hanno una password (righe 2, 4). Non è stato importato nulla.

$ pasejo import google-csv line-break.csv
? 1
Error: Queste righe contengono un'interruzione di riga nel nome, nell'URL, nel nome utente o nella password (righe 2). Non è stato importato nulla.

$ pasejo import google-csv no-name.csv
? 1
Error: Queste righe non hanno né un nome né un URL con un host (righe 2). Non è stato importato nulla.

$ pasejo import google-csv not-utf8.csv
? 1
Error: Il file non è un file CSV leggibile.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo import google-csv passwords.csv
? 1
Error: Questi segreti esistono già: example.com. Usare --force per sovrascriverli o --skip-existing per mantenerli. Non è stato importato nulla.

$ pasejo import google-csv --skip-existing passwords.csv
Questi segreti esistono già e sono stati mantenuti: example.com
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
Segreti importati: 1

```
