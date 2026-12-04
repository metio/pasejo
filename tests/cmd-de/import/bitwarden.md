```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: Die Datei ist ein verschlüsselter Bitwarden-Export. Exportieren Sie den Tresor erneut im unverschlüsselten JSON-Format.

$ pasejo import bitwarden not-json.json
? 1
Error: Die Datei ist kein lesbarer Bitwarden-JSON-Export.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: Diese Einträge haben kein Passwort: blank. Nichts wurde importiert.

$ pasejo import bitwarden line-break.json
? 1
Error: Diese Einträge enthalten einen Zeilenumbruch in Name, URL, Benutzername, Passwort oder Einmalpasswort: #1. Nichts wurde importiert.

$ pasejo import bitwarden no-name.json
? 1
Error: Diese Einträge haben weder einen Namen noch eine URL mit Host: #1. Nichts wurde importiert.

$ pasejo import bitwarden bad-otp.json
? 1
Error: Diese Geheimnisse haben ein Einmalpasswort, das keine gültige otpauth-URL ist: game. Nichts wurde importiert.

$ pasejo import bitwarden vault.json
Der Speicher 'something' ist für den klassischen Empfänger 'age1fdalwkzzv0vztxm0…qssxx8qd' verschlüsselt: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte den Speicher entschlüsseln. Stellen Sie den Speicher mit 'pasejo recipient add --replace ...' auf Post-Quanten-Empfänger um.
Importierte Geheimnisse: 2
Warnung: Diese Einträge sind keine Zugangsdaten und wurden ausgelassen: Wi-Fi
Warnung: Diese Zugangsdaten haben kein Passwort und wurden ausgelassen: Passkey only

```
