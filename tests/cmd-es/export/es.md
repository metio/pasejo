```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo export bitwarden --out backup.json
Advertencia: la exportación contiene todos los secretos en texto plano.
Advertencia: Bitwarden no puede almacenar contraseñas de un solo uso HOTP, por lo que estas no forman parte de la exportación: bank
Advertencia: estas contraseñas de un solo uso no tienen un secreto con el mismo nombre y no forman parte de la exportación: orphan
Exportación escrita en 'backup.json'

$ pasejo secret generate github
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo export google-csv --out google.csv
Advertencia: la exportación contiene todos los secretos en texto plano.
Advertencia: estos secretos no tienen URL, y el Gestor de contraseñas de Google omite esas filas al importar el archivo: github
Advertencia: el Gestor de contraseñas de Google no puede guardar contraseñas de un solo uso, por lo que estas no forman parte de la exportación: bank, orphan
Exportación escrita en 'google.csv'

```
