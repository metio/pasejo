```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo export bitwarden --out backup.json
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Attenzione: Bitwarden non può memorizzare password monouso HOTP, quindi queste non fanno parte dell'esportazione: bank
Attenzione: queste password monouso non hanno un segreto con lo stesso nome e non fanno parte dell'esportazione: orphan
Esportazione scritta in 'backup.json'

$ pasejo secret generate github
[..]
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo export google-csv --out google.csv
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Avviso: questi segreti non hanno un URL e Gestore delle password di Google salta tali righe quando importa il file: github
Avviso: Gestore delle password di Google non può memorizzare password monouso, quindi queste non fanno parte dell'esportazione: bank, orphan
Esportazione scritta in 'google.csv'

```
