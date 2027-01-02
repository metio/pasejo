```
$ pasejo server status
https://new.example : appareil 0123456789abcdef0123456789abcdef (ci), empreinte 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, non connecté
Clés d’accès et codes de récupération : https://new.example/auth/account
- connexion à l'organisation 0000000000000000000000000000000a : non connecté
Audience du jeton : https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Empreinte complète de cet appareil : 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example : appareil 0123456789abcdef0123456789abcdef (ci), empreinte 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, non connecté
Clés d’accès et codes de récupération : https://bound.example/auth/account
- connexion à l'organisation 0000000000000000000000000000000b : non connecté
- connexion à l'organisation 0000000000000000000000000000000c : non connecté
Audience du jeton : https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Empreinte complète de cet appareil : 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- organisation bound (0000000000000000000000000000000b), empreinte 03030303 03030303 03030303 03030303 03030303
- organisation unlisted (0000000000000000000000000000000d), empreinte 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: Cet appareil n'est pas connecté à https://new.example. Lancez 'pasejo server login https://new.example --org 0000000000000000000000000000000a'.

$ pasejo org devices --org unlisted
? 1
Error: Cette machine ne se connecte pas à l'organisation 0000000000000000000000000000000d. Lancez 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'.

$ pasejo server login https://bound.example
? 1
Error: Cette machine se connecte à plusieurs organisations sur https://bound.example. Nommez-en une avec --org.

$ pasejo audit account --server https://bound.example
? 1
Error: Cette machine se connecte à des organisations précises sur https://bound.example, et une telle session n'atteint pas le compte. La commande nécessite un autre appareil.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: Une machine qui se connecte par son SPIFFE ID est déjà membre et n'utilise aucune invitation. Omettez --invitation.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: La connexion à une seule organisation nécessite un jeton de charge de travail. Passez --workload-token ou --workload-token-command.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin ne concerne qu'une machine qui se connecte à une organisation. Passez aussi --org.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example ne nomme pas l'origine d'un serveur, comme le fait https://pasejo.example.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' n'est pas un domaine de confiance SPIFFE : 1 à 255 lettres minuscules, chiffres, points, tirets et tirets bas, sans spiffe://.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' n'est pas le SPIFFE ID d'une charge de travail, comme spiffe://example.org/ci.

$ pasejo org workload create ""
? 1
Error: Le nom de la machine est vide.

```
