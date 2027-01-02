```
$ pasejo recipient list
? 1
Error: Der Speicher 'team' ist ein entfernter Speicher; Empfänger, Hooks und Zusammenführungen gelten für ihn nicht.

$ pasejo hook get
? 1
Error: Der Speicher 'team' ist ein entfernter Speicher; Empfänger, Hooks und Zusammenführungen gelten für ihn nicht.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' ist kein Datum im Format JJJJ-MM-TT.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: Der Speicher 'files' ist kein entfernter Speicher.

$ pasejo org devices --org nope
? 1
Error: Keine registrierte Organisation passt zu 'nope'.

$ pasejo org plan --org nope
? 1
Error: Keine registrierte Organisation passt zu 'nope'.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: Unter https://other.example ist kein Server registriert. Führen Sie 'pasejo server login https://other.example' aus.

$ pasejo audit account --server https://other.example
? 1
Error: Unter https://other.example ist kein Server registriert. Führen Sie 'pasejo server login https://other.example' aus.

$ pasejo org devices
? 1
Error: Dieses Gerät ist nicht bei https://pasejo.example angemeldet. Führen Sie 'pasejo server login https://pasejo.example' aus.

$ pasejo server login https://other.example --emergency
? 1
Error: Die Notfall-Anmeldung braucht ein Gerät, das bereits bei https://other.example registriert ist.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed hat nicht die Form KEY=VALUE.

$ pasejo org policy set org_future=1
? 1
Error: Dieses pasejo kennt die Richtlinie org_future nicht. Gib --server für eine Richtlinie an, die der Server durchsetzt.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 ist kein gültiger Wert für die Richtlinie unlock_max_seconds.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key ist kein Richtlinienname: Namen bestehen aus Kleinbuchstaben, Ziffern und Unterstrichen und beginnen mit einem Buchstaben.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem enthält keine PEM-Zertifikate.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem muss genau zwei Zertifikate enthalten: die Attestierung des YubiKey-Slots, dann das eigene Zertifikat des YubiKeys aus Slot f9.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem enthält keine PEM-Zertifikate.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: Dieses pasejo wurde ohne YubiKey-Unterstützung gebaut. Erstelle die Attestierung mit ykman und übergib sie mit --attestation.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p ist kein Empfänger von age-plugin-yubikey, daher kann ihn kein YubiKey attestieren.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem existiert bereits; ein Papierschlüssel überschreibt nie eine andere Datei.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem ist keine Papierschlüsseldatei.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' ist keine http- oder https-URL.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml existiert. Übergeben Sie --force, um die Datei zu ersetzen.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Der Empfänger 'age1ql3z7hjy54pw3hyw…aqmcac8p' ist klassisch: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte jeden Speicherschlüssel entschlüsseln, den dieses Gerät erhält. Verwenden Sie eine Post-Quanten-Identität oder einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...) oder akzeptieren Sie ein klassisches Gerät mit '--allow-classic'.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Der Wiederherstellungsempfänger 'age1ql3z7hjy54pw3hyw…aqmcac8p' ist klassisch: Wer dessen Schlüssel mit einem Quantencomputer bricht, könnte jeden Speicher der Organisation entschlüsseln. Verwenden Sie einen Post-Quanten-Empfänger (age1pq1..., age1tagpq1...) oder akzeptieren Sie einen klassischen Wiederherstellungsempfänger mit '--allow-classic'.

$ pasejo org create founded
? 1
Error: Der Empfänger dieses Geräts 'age1ql3z7hjy54pw3hyw…aqmcac8p' ist klassisch, und eine neue Organisation nimmt nur Post-Quanten-Geräte auf. Ändern Sie die Schlüssel dieses Geräts mit 'pasejo server keys --recipient age1pq1...' oder gründen Sie mit '--pq-wrappings false' eine Organisation, die klassische Schlüssel zulässt.

```
