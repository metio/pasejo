```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: Il file è un'esportazione cifrata di Bitwarden. Esporta di nuovo la cassaforte nel formato JSON non cifrato.

$ pasejo import bitwarden not-json.json
? 1
Error: Il file non è un'esportazione JSON di Bitwarden leggibile.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: Queste voci non hanno una password: blank. Non è stato importato nulla.

$ pasejo import bitwarden line-break.json
? 1
Error: Queste voci contengono un'interruzione di riga nel nome, nell'URL, nel nome utente, nella password o nella password monouso: #1. Non è stato importato nulla.

$ pasejo import bitwarden no-name.json
? 1
Error: Queste voci non hanno né un nome né un URL con un host: #1. Non è stato importato nulla.

$ pasejo import bitwarden bad-otp.json
? 1
Error: Questi segreti hanno una password monouso che non è un URL otpauth valido: game. Non è stato importato nulla.

$ pasejo import bitwarden vault.json
L'archivio 'something' è cifrato per il destinatario classico 'age1fdalwkzzv0vztxm0…qssxx8qd': chi ne rompe la chiave con un computer quantistico potrebbe decifrare l'archivio. Passare l'archivio a destinatari post-quantistici con 'pasejo recipient add --replace ...'.
Segreti importati: 2
Avviso: questi elementi non sono credenziali di accesso e sono stati esclusi: Wi-Fi
Avviso: queste credenziali di accesso non hanno una password e sono state escluse: Passkey only

```
