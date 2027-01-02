```
$ pasejo server status
https://new.example: Gerät 0123456789abcdef0123456789abcdef (ci), Fingerabdruck 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, nicht angemeldet
Passkeys und Wiederherstellungscodes: https://new.example/auth/account
- Anmeldung bei der Organisation 0000000000000000000000000000000a: nicht angemeldet
Audience des Tokens: https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest dieses Geräts: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: Gerät 0123456789abcdef0123456789abcdef (ci), Fingerabdruck 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, nicht angemeldet
Passkeys und Wiederherstellungscodes: https://bound.example/auth/account
- Anmeldung bei der Organisation 0000000000000000000000000000000b: nicht angemeldet
- Anmeldung bei der Organisation 0000000000000000000000000000000c: nicht angemeldet
Audience des Tokens: https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest dieses Geräts: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- Organisation bound (0000000000000000000000000000000b), Fingerabdruck 03030303 03030303 03030303 03030303 03030303
- Organisation unlisted (0000000000000000000000000000000d), Fingerabdruck 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: Dieses Gerät ist nicht bei https://new.example angemeldet. Führen Sie 'pasejo server login https://new.example --org 0000000000000000000000000000000a' aus.

$ pasejo org devices --org unlisted
? 1
Error: Diese Maschine meldet sich nicht bei der Organisation 0000000000000000000000000000000d an. Führen Sie 'pasejo server login https://bound.example --org 0000000000000000000000000000000d' aus.

$ pasejo server login https://bound.example
? 1
Error: Diese Maschine meldet sich bei mehreren Organisationen auf https://bound.example an. Nennen Sie eine mit --org.

$ pasejo audit account --server https://bound.example
? 1
Error: Diese Maschine meldet sich bei https://bound.example nur bei einzelnen Organisationen an, und eine solche Sitzung erreicht das Konto nicht. Der Befehl benötigt ein anderes Gerät.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: Eine Maschine, die sich mit ihrer SPIFFE-ID anmeldet, ist bereits Mitglied und löst keine Einladung ein. Lassen Sie --invitation weg.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: Die Anmeldung bei einer einzelnen Organisation benötigt ein Workload-Token. Übergeben Sie --workload-token oder --workload-token-command.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin gilt nur für eine Maschine, die sich bei einer Organisation anmeldet. Übergeben Sie auch --org.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example nennt keinen Ursprung eines Servers, wie es https://pasejo.example tut.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' ist keine SPIFFE-Vertrauensdomäne: 1 bis 255 Kleinbuchstaben, Ziffern, Punkte, Bindestriche und Unterstriche, ohne spiffe://.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' ist keine SPIFFE-ID eines Workloads, wie etwa spiffe://example.org/ci.

$ pasejo org workload create ""
? 1
Error: Der Name der Maschine ist leer.

```
