```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
L'archivio non ha un'impostazione per le passkey e le accetta finché una sola persona lo legge.

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo passkey setting
L'archivio non ha un'impostazione per le passkey e le rifiuta perché più di una persona lo legge.

$ pasejo import bitwarden vault.json
? failed
Error: L'archivio rifiuta le passkey, quindi non è stato scritto nulla: work/Mail, Forge. Una passkey in un archivio è una credenziale posseduta da ogni lettore; esegui 'pasejo passkey setting allow' solo se ogni lettore può possederla.

$ pasejo passkey setting allow
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
L'archivio accetta le passkey.

$ pasejo import bitwarden vault.json
Attenzione: più di una persona legge questo archivio, e ognuna può accedere con queste passkey: work/Mail, Forge. Rimuovere un lettore non riprende una passkey; solo registrarne una nuova presso la parte affidataria ed eliminare lì la vecchia lo fa. Ogni lettore ottiene inoltre gli stessi risultati PRF da una passkey, quindi i dati che un sito ha cifrato con essa si aprono per ciascuno di loro.
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
Segreti importati: 3
Attenzione: questi accessi sono stati importati senza le loro passkey, che non sono singole passkey ES256: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Queste passkey non fanno parte dell'esportazione; usa --passkeys per esportarle con le loro chiavi private: Forge, work/Mail
Esportazione scritta in 'export.json'

$ pasejo export bitwarden --passkeys --out export.json
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Attenzione: l'esportazione contiene le chiavi private di 2 passkey. Chiunque la possieda può accedere con esse.
Esportazione scritta in 'export.json'

$ pasejo export google-csv --out export.csv
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Attenzione: il formato CSV di Google non prevede passkey, quindi queste non fanno parte dell'esportazione: Forge, work/Mail
Esportazione scritta in 'export.csv'

$ pasejo passkey remove Forge --force
Passkey 'Forge' rimossa. La parte affidataria continua ad accettarla finché non la elimini nel tuo account presso di essa.
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.

$ pasejo passkey remove Forge --force
? failed
Error: Nessuna passkey trovata in 'Forge'

$ pasejo passkey setting refuse
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
L'archivio rifiuta nuove passkey.

```
