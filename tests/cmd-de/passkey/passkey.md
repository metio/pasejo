```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
Der Store hat keine Passkey-Einstellung und akzeptiert Passkeys, solange nur eine Person ihn liest.

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]

$ pasejo passkey setting
Der Store hat keine Passkey-Einstellung und lehnt Passkeys ab, weil mehr als eine Person ihn liest.

$ pasejo import bitwarden vault.json
? failed
Error: Der Store lehnt Passkeys ab, daher wurde nichts geschrieben: work/Mail, Forge. Ein Passkey in einem Store ist ein Zugang, den jede lesende Person besitzt; führen Sie 'pasejo passkey setting allow' nur aus, wenn jede lesende Person ihn besitzen darf.

$ pasejo passkey setting allow
Der Store akzeptiert Passkeys.

$ pasejo import bitwarden vault.json
Warnung: Mehr als eine Person liest diesen Store, und jede von ihnen kann sich mit diesen Passkeys anmelden: work/Mail, Forge. Das Entfernen einer lesenden Person nimmt keinen Passkey zurück; das gelingt nur, indem bei der vertrauenden Partei ein neuer Passkey registriert und der alte dort gelöscht wird.
Importierte Geheimnisse: 3
Warnung: Diese Logins wurden ohne ihre Passkeys importiert, da es keine einzelnen ES256-Passkeys sind: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
Warnung: Der Export enthält jedes Geheimnis im Klartext.
Diese Passkeys sind nicht Teil des Exports; geben Sie --passkeys an, um sie mit ihren privaten Schlüsseln zu exportieren: Forge, work/Mail
Export nach 'export.json' geschrieben

$ pasejo export bitwarden --passkeys --out export.json
Warnung: Der Export enthält jedes Geheimnis im Klartext.
Warnung: Der Export enthält die privaten Schlüssel von 2 Passkeys. Wer ihn besitzt, kann sich damit anmelden.
Export nach 'export.json' geschrieben

$ pasejo export google-csv --out export.csv
Warnung: Der Export enthält jedes Geheimnis im Klartext.
Warnung: Googles CSV-Format kennt keine Passkeys, daher sind diese nicht Teil des Exports: Forge, work/Mail
Export nach 'export.csv' geschrieben

$ pasejo passkey remove Forge --force
Passkey 'Forge' entfernt. Die vertrauende Partei akzeptiert ihn weiterhin, bis Sie ihn in Ihrem Konto dort löschen.

$ pasejo passkey remove Forge --force
? failed
Error: Kein Passkey unter 'Forge' gefunden

$ pasejo passkey setting refuse
Der Store lehnt neue Passkeys ab.

```
