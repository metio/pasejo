```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
El almacén no tiene ajuste de llaves de acceso y las acepta mientras una sola persona lo lee.

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo passkey setting
El almacén no tiene ajuste de llaves de acceso y las rechaza porque más de una persona lo lee.

$ pasejo import bitwarden vault.json
? failed
Error: El almacén rechaza llaves de acceso, así que no se escribió nada: work/Mail, Forge. Una llave de acceso en un almacén es una credencial que tiene cada lector; ejecuta 'pasejo passkey setting allow' solo si cada lector puede tenerla.

$ pasejo passkey setting allow
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.
El almacén acepta llaves de acceso.

$ pasejo import bitwarden vault.json
Advertencia: más de una persona lee este almacén, y cada una puede iniciar sesión con estas llaves de acceso: work/Mail, Forge. Quitar a un lector no recupera una llave de acceso; solo lo hace registrar una nueva en la parte que confía y eliminar allí la anterior. Cada lector obtiene además los mismos resultados PRF de una llave de acceso, así que los datos que un sitio cifró con ella se abren para todos ellos.
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.
Secretos importados: 3
Advertencia: estos inicios de sesión se importaron sin sus llaves de acceso, que no son llaves ES256 únicas: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
Advertencia: la exportación contiene todos los secretos en texto plano.
Estas llaves de acceso no forman parte de la exportación; usa --passkeys para exportarlas con sus claves privadas: Forge, work/Mail
Exportación escrita en 'export.json'

$ pasejo export bitwarden --passkeys --out export.json
Advertencia: la exportación contiene todos los secretos en texto plano.
Advertencia: la exportación contiene las claves privadas de 2 llaves de acceso. Quien la tenga puede iniciar sesión con ellas.
Exportación escrita en 'export.json'

$ pasejo export google-csv --out export.csv
Advertencia: la exportación contiene todos los secretos en texto plano.
Advertencia: el formato CSV de Google no tiene llaves de acceso, así que estas no forman parte de la exportación: Forge, work/Mail
Exportación escrita en 'export.csv'

$ pasejo passkey remove Forge --force
Se eliminó la llave de acceso 'Forge'. La parte que confía la sigue aceptando hasta que la elimines en tu cuenta allí.
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo passkey remove Forge --force
? failed
Error: No se encontró ninguna llave de acceso en 'Forge'

$ pasejo passkey setting refuse
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.
El almacén rechaza nuevas llaves de acceso.

```
