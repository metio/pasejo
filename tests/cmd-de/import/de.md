```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: Die Datei hat keine Spalte username.

$ pasejo import google-csv two-passwords.csv
? 1
Error: Die Datei hat mehr als eine Spalte password.

$ pasejo import google-csv no-password.csv
? 1
Error: Diese Zeilen haben kein Passwort (Zeilen 2, 4). Nichts wurde importiert.

$ pasejo import google-csv line-break.csv
? 1
Error: Diese Zeilen enthalten einen Zeilenumbruch in Name, URL, Benutzername oder Passwort (Zeilen 2). Nichts wurde importiert.

$ pasejo import google-csv no-name.csv
? 1
Error: Diese Zeilen haben weder einen Namen noch eine URL mit Host (Zeilen 2). Nichts wurde importiert.

$ pasejo import google-csv not-utf8.csv
? 1
Error: Die Datei ist keine lesbare CSV-Datei.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]

$ pasejo import google-csv passwords.csv
? 1
Error: Diese Geheimnisse existieren bereits: example.com. Verwenden Sie --force, um sie zu überschreiben, oder --skip-existing, um sie zu behalten. Nichts wurde importiert.

$ pasejo import google-csv --skip-existing passwords.csv
Diese Geheimnisse existieren bereits und wurden beibehalten: example.com
Importierte Geheimnisse: 1

```
