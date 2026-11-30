```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]

$ pasejo export bitwarden --out backup.json
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Attenzione: Bitwarden non può memorizzare password monouso HOTP, quindi queste non fanno parte dell'esportazione: bank
Attenzione: queste password monouso non hanno un segreto con lo stesso nome e non fanno parte dell'esportazione: orphan
Esportazione scritta in 'backup.json'

$ pasejo secret generate github
[..]

$ pasejo export google-csv --out google.csv
Attenzione: l'esportazione contiene ogni segreto in chiaro.
Avviso: questi segreti non hanno un URL e Gestore delle password di Google salta tali righe quando importa il file: github
Avviso: Gestore delle password di Google non può memorizzare password monouso, quindi queste non fanno parte dell'esportazione: bank, orphan
Esportazione scritta in 'google.csv'

```
