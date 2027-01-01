```
$ pasejo recipient list
? 1
Error: L'archivio 'team' è remoto; destinatari, hook e unioni non si applicano.

$ pasejo hook get
? 1
Error: L'archivio 'team' è remoto; destinatari, hook e unioni non si applicano.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' non è una data nel formato AAAA-MM-GG.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: L'archivio 'files' non è un archivio remoto.

$ pasejo org devices --org nope
? 1
Error: Nessuna organizzazione registrata corrisponde a 'nope'.

$ pasejo org plan --org nope
? 1
Error: Nessuna organizzazione registrata corrisponde a 'nope'.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: Nessun server è registrato su https://other.example. Esegui 'pasejo server login https://other.example'.

$ pasejo audit account --server https://other.example
? 1
Error: Nessun server è registrato su https://other.example. Esegui 'pasejo server login https://other.example'.

$ pasejo org devices
? 1
Error: Questo dispositivo non ha effettuato l'accesso a https://pasejo.example. Esegui 'pasejo server login https://pasejo.example'.

$ pasejo server login https://other.example --emergency
? 1
Error: L'accesso di emergenza richiede un dispositivo già registrato presso https://other.example.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed non ha la forma KEY=VALUE.

$ pasejo org policy set org_future=1
? 1
Error: Questo pasejo non conosce la policy org_future. Usa --server per una policy applicata dal server.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 non è un valore valido per la policy unlock_max_seconds.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key non è un nome di policy: i nomi sono lettere minuscole, cifre e trattini bassi, e iniziano con una lettera.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem non contiene certificati PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem deve contenere esattamente due certificati: l'attestazione dello slot della YubiKey, poi il certificato della YubiKey stessa dallo slot f9.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem non contiene certificati PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: Questo pasejo è stato compilato senza supporto YubiKey. Registra l'attestazione con ykman e passala con --attestation.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p non è un destinatario di age-plugin-yubikey, quindi nessuna YubiKey può attestarlo.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem esiste già; una chiave cartacea non sovrascrive mai un altro file.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem non è un file di chiave cartacea.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' non è un URL http o https.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml esiste già. Passa --force per sostituirlo.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Il destinatario 'age1ql3z7hjy54pw3hyw…aqmcac8p' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare ogni chiave di archivio che questo dispositivo riceve. Usare un'identità o un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un dispositivo classico con '--allow-classic'.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Il destinatario di recupero 'age1ql3z7hjy54pw3hyw…aqmcac8p' è classico: chi ne rompe la chiave con un computer quantistico potrebbe decifrare ogni archivio dell'organizzazione. Usare un destinatario post-quantistico (age1pq1..., age1tagpq1...) oppure accettare un destinatario di recupero classico con '--allow-classic'.

$ pasejo org create founded
? 1
Error: Il destinatario di questo dispositivo 'age1ql3z7hjy54pw3hyw…aqmcac8p' è classico, e una nuova organizzazione accetta solo dispositivi post-quantistici. Cambiare le chiavi di questo dispositivo con 'pasejo server keys --recipient age1pq1...' oppure fondare un'organizzazione che ammette chiavi classiche con '--pq-wrappings false'.

```
