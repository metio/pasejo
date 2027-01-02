```
$ pasejo recipient list
? 1
Error: Le coffre 'team' est distant ; les destinataires, hooks et fusions ne s'y appliquent pas.

$ pasejo hook get
? 1
Error: Le coffre 'team' est distant ; les destinataires, hooks et fusions ne s'y appliquent pas.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' n'est pas une date au format AAAA-MM-JJ.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: Le coffre 'files' n'est pas un coffre distant.

$ pasejo org devices --org nope
? 1
Error: Aucune organisation enregistrée ne correspond à 'nope'.

$ pasejo org plan --org nope
? 1
Error: Aucune organisation enregistrée ne correspond à 'nope'.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: Aucun serveur n'est enregistré à https://other.example. Lancez 'pasejo server login https://other.example'.

$ pasejo audit account --server https://other.example
? 1
Error: Aucun serveur n'est enregistré à https://other.example. Lancez 'pasejo server login https://other.example'.

$ pasejo org devices
? 1
Error: Cet appareil n'est pas connecté à https://pasejo.example. Lancez 'pasejo server login https://pasejo.example'.

$ pasejo server login https://other.example --emergency
? 1
Error: La connexion d'urgence nécessite un appareil déjà enregistré auprès de https://other.example.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed n'a pas la forme KEY=VALUE.

$ pasejo org policy set org_future=1
? 1
Error: Ce pasejo ne connaît pas la politique org_future. Passez --server pour une politique appliquée par le serveur.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 n'est pas une valeur valide pour la politique unlock_max_seconds.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key n'est pas un nom de politique : les noms sont faits de lettres minuscules, de chiffres et de tirets bas, et commencent par une lettre.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem ne contient aucun certificat PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem doit contenir exactement deux certificats : l'attestation de l'emplacement de la YubiKey, puis le certificat propre à la YubiKey de l'emplacement f9.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem ne contient aucun certificat PEM.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: Ce pasejo a été compilé sans prise en charge des YubiKey. Enregistrez l'attestation avec ykman et passez-la avec --attestation.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p n'est pas un destinataire age-plugin-yubikey, aucune YubiKey ne peut donc l'attester.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem existe déjà ; une clé papier n'écrase jamais un autre fichier.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem n'est pas un fichier de clé papier.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' n'est pas une URL http ou https.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml existe. Passez --force pour le remplacer.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Le destinataire 'age1ql3z7hjy54pw3hyw…aqmcac8p' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer chaque clé de coffre que reçoit cet appareil. Utilisez une identité ou un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un appareil classique avec '--allow-classic'.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: Le destinataire de récupération 'age1ql3z7hjy54pw3hyw…aqmcac8p' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer chaque coffre de l'organisation. Utilisez un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un destinataire de récupération classique avec '--allow-classic'.

$ pasejo org create founded
? 1
Error: Le destinataire de cet appareil 'age1ql3z7hjy54pw3hyw…aqmcac8p' est classique, et une nouvelle organisation n'accepte que des appareils post-quantiques. Changez les clés de cet appareil avec 'pasejo server keys --recipient age1pq1...' ou fondez une organisation qui admet les clés classiques avec '--pq-wrappings false'.

```
