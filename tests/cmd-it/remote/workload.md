```
$ pasejo server status
https://new.example: dispositivo 0123456789abcdef0123456789abcdef (ci), impronta 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, accesso non effettuato
Passkey e codici di recupero: https://new.example/auth/account
- accesso all'organizzazione 0000000000000000000000000000000a: accesso non effettuato
Audience del token: https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest di questo dispositivo: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: dispositivo 0123456789abcdef0123456789abcdef (ci), impronta 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, accesso non effettuato
Passkey e codici di recupero: https://bound.example/auth/account
- accesso all'organizzazione 0000000000000000000000000000000b: accesso non effettuato
- accesso all'organizzazione 0000000000000000000000000000000c: accesso non effettuato
Audience del token: https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Digest di questo dispositivo: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- organizzazione bound (0000000000000000000000000000000b), impronta 03030303 03030303 03030303 03030303 03030303
- organizzazione unlisted (0000000000000000000000000000000d), impronta 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: Questo dispositivo non ha effettuato l'accesso a https://new.example. Esegui 'pasejo server login https://new.example --org 0000000000000000000000000000000a'.

$ pasejo org devices --org unlisted
? 1
Error: Questa macchina non accede all'organizzazione 0000000000000000000000000000000d. Esegui 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'.

$ pasejo server login https://bound.example
? 1
Error: Questa macchina accede a più organizzazioni su https://bound.example. Indicane una con --org.

$ pasejo audit account --server https://bound.example
? 1
Error: Questa macchina accede a singole organizzazioni su https://bound.example, e una sessione simile non raggiunge l'account. Il comando richiede un altro dispositivo.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: Una macchina che accede con il proprio SPIFFE ID è già membro e non riscatta alcun invito. Ometti --invitation.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: L'accesso a una singola organizzazione richiede un token del workload. Passa --workload-token o --workload-token-command.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin vale solo per una macchina che accede a un'organizzazione. Passa anche --org.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example non indica l'origine di un server, come fa https://pasejo.example.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' non è un dominio di attendibilità SPIFFE: da 1 a 255 lettere minuscole, cifre, punti, trattini e trattini bassi, senza spiffe://.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' non è lo SPIFFE ID di un workload, come spiffe://example.org/ci.

$ pasejo org workload create ""
? 1
Error: Il nome della macchina è vuoto.

```
