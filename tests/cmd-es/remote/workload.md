```
$ pasejo server status
https://new.example: dispositivo 0123456789abcdef0123456789abcdef (ci), huella 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, sin sesión
Claves de acceso y códigos de recuperación: https://new.example/auth/account
- inicio de sesión en la organización 0000000000000000000000000000000a: sin sesión
Audiencia del token: https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Resumen de este dispositivo: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: dispositivo 0123456789abcdef0123456789abcdef (ci), huella 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, sin sesión
Claves de acceso y códigos de recuperación: https://bound.example/auth/account
- inicio de sesión en la organización 0000000000000000000000000000000b: sin sesión
- inicio de sesión en la organización 0000000000000000000000000000000c: sin sesión
Audiencia del token: https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
Resumen de este dispositivo: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- organización bound (0000000000000000000000000000000b), huella 03030303 03030303 03030303 03030303 03030303
- organización unlisted (0000000000000000000000000000000d), huella 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: Este dispositivo no ha iniciado sesión en https://new.example. Ejecute 'pasejo server login https://new.example --org 0000000000000000000000000000000a'.

$ pasejo org devices --org unlisted
? 1
Error: Esta máquina no inicia sesión en la organización 0000000000000000000000000000000d. Ejecute 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'.

$ pasejo server login https://bound.example
? 1
Error: Esta máquina inicia sesión en varias organizaciones de https://bound.example. Indique una con --org.

$ pasejo audit account --server https://bound.example
? 1
Error: Esta máquina inicia sesión en organizaciones concretas de https://bound.example, y una sesión así no alcanza la cuenta. El comando necesita otro dispositivo.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: Una máquina que inicia sesión con su SPIFFE ID ya es miembro y no canjea ninguna invitación. Omita --invitation.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: Para iniciar sesión en una sola organización se necesita un token de carga de trabajo. Pase --workload-token o --workload-token-command.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin solo se aplica a una máquina que inicia sesión en una organización. Pase también --org.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example no nombra el origen de un servidor, como lo hace https://pasejo.example.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' no es un dominio de confianza SPIFFE: de 1 a 255 letras minúsculas, dígitos, puntos, guiones y guiones bajos, sin spiffe://.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' no es el SPIFFE ID de una carga de trabajo, como spiffe://example.org/ci.

$ pasejo org workload create ""
? 1
Error: El nombre de la máquina está vacío.

```
