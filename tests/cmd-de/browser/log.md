```
$ pasejo browser log
Übersprungene unlesbare Zeilen im Browser-Freigabeprotokoll: 1
Zeit	Domain	Speicher	Geheimnis	Aufrufer	Art
2025-11-05T08:15:00Z	login.example.com	personal	alice	pasejo@metio.wtf	Passwort
2025-11-06T12:00:00Z	example.org	work	sites/example.org/bob	chrome-extension://abcdefgh/	Passwort
2025-11-06T12:05:00Z	example.org	work	carol	-	Passwort
2025-11-06T12:10:00Z	example.com	personal	alice	pasejo@metio.wtf	Passkey
2025-11-06T12:15:00Z	example.com	personal	alice	pasejo@metio.wtf	Passkey (PRF)

```
