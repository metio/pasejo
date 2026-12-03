```
$ pasejo store add --path store --name something
Archivio 'something' aggiunto in '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identità con file '[CWD]/some-identity' aggiunta

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: Il destinatario 'age1fdalwkzzv0vztxm0…qssxx8qd' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Usare un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un archivio classico con '--allow-classic'.

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo secret generate some-secret
Segreto generato in 'some-secret'
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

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
