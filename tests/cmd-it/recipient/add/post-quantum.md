```
$ pasejo store add --path store --name something
Archivio 'something' aggiunto in '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identità con file '[CWD]/some-identity' aggiunta

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo recipient add --file pq.pub
? 1
Error: Impossibile cifrare l'archivio

Caused by:
    Il destinatario post-quantistico 'age1pq1evmz72j3n53tc…vycgfst0' non può essere combinato con il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi rompe la chiave del destinatario classico potrebbe decifrare l'archivio. Sostituire tutti i destinatari in una volta con 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: Nessuna identità dell'archivio può decifrare l'archivio cifrato per i nuovi destinatari, quindi l'archivio non è stato modificato. Aggiungere prima l'identità di uno dei nuovi destinatari con 'pasejo identity add ...'.

Caused by:
    No matching keys found

```
