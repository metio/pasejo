```
$ pasejo recipient list
? 1
Error: El almacén 'team' es remoto; los destinatarios, hooks y fusiones no se aplican a él.

$ pasejo hook get
? 1
Error: El almacén 'team' es remoto; los destinatarios, hooks y fusiones no se aplican a él.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' no es una fecha con el formato AAAA-MM-DD.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: El almacén 'files' no es un almacén remoto.

$ pasejo org devices --org nope
? 1
Error: Ninguna organización registrada coincide con 'nope'.

$ pasejo org plan --org nope
? 1
Error: Ninguna organización registrada coincide con 'nope'.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: No hay ningún servidor registrado en https://other.example. Ejecute 'pasejo server login https://other.example'.

$ pasejo audit account --server https://other.example
? 1
Error: No hay ningún servidor registrado en https://other.example. Ejecute 'pasejo server login https://other.example'.

$ pasejo org devices
? 1
Error: Este dispositivo no ha iniciado sesión en https://pasejo.example. Ejecute 'pasejo server login https://pasejo.example'.

$ pasejo server login https://other.example --emergency
? 1
Error: El inicio de sesión de emergencia necesita un dispositivo ya registrado en https://other.example.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed no tiene la forma KEY=VALUE.

$ pasejo org policy set org_future=1
? 1
Error: Este pasejo no conoce la política org_future. Usa --server para una política que aplica el servidor.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 no es un valor válido para la política unlock_max_seconds.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key no es un nombre de política: los nombres son letras minúsculas, dígitos y guiones bajos, y empiezan por una letra.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem no contiene certificados PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem debe contener exactamente dos certificados: la atestación de la ranura de la YubiKey y después el certificado propio de la YubiKey de la ranura f9.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem no contiene certificados PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: Este pasejo se compiló sin soporte para YubiKey. Registra la atestación con ykman y pásala con --attestation.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p no es un destinatario de age-plugin-yubikey, así que ninguna YubiKey puede atestarlo.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem ya existe; una clave de papel nunca se escribe sobre otro archivo.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem no es un archivo de clave de papel.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' no es una URL http o https.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml ya existe. Pase --force para reemplazarlo.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: El destinatario 'age1ql3z7hjy54pw3hyw…aqmcac8p' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar cada clave de almacén que reciba este dispositivo. Use una identidad o un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un dispositivo clásico con '--allow-classic'.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: El destinatario de recuperación 'age1ql3z7hjy54pw3hyw…aqmcac8p' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar cada almacén de la organización. Use un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un destinatario de recuperación clásico con '--allow-classic'.

$ pasejo org create founded
? 1
Error: El destinatario de este dispositivo 'age1ql3z7hjy54pw3hyw…aqmcac8p' es clásico, y una organización nueva solo acepta dispositivos poscuánticos. Cambie las claves de este dispositivo con 'pasejo server keys --recipient age1pq1...' o funde una organización que admita claves clásicas con '--pq-wrappings false'.

```
