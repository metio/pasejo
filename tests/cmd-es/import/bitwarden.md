```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: El archivo es una exportación cifrada de Bitwarden. Exporte de nuevo la caja fuerte en el formato JSON sin cifrar.

$ pasejo import bitwarden not-json.json
? 1
Error: El archivo no es una exportación JSON de Bitwarden legible.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: Estas entradas no tienen contraseña: blank. No se ha importado nada.

$ pasejo import bitwarden line-break.json
? 1
Error: Estas entradas tienen un salto de línea en el nombre, la URL, el usuario, la contraseña o la contraseña de un solo uso: #1. No se ha importado nada.

$ pasejo import bitwarden no-name.json
? 1
Error: Estas entradas no tienen ni nombre ni una URL con host: #1. No se ha importado nada.

$ pasejo import bitwarden bad-otp.json
? 1
Error: Estos secretos tienen una contraseña de un solo uso que no es una URL otpauth válida: game. No se ha importado nada.

$ pasejo import bitwarden vault.json
Secretos importados: 2
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.
Advertencia: estos elementos no son inicios de sesión y se han omitido: Wi-Fi
Advertencia: estos inicios de sesión no tienen contraseña y se han omitido: Passkey only

```
