```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: El archivo no tiene una columna username.

$ pasejo import google-csv two-passwords.csv
? 1
Error: El archivo tiene más de una columna password.

$ pasejo import google-csv no-password.csv
? 1
Error: Estas filas no tienen contraseña (líneas 2, 4). No se ha importado nada.

$ pasejo import google-csv line-break.csv
? 1
Error: Estas filas tienen un salto de línea en el nombre, la URL, el usuario o la contraseña (líneas 2). No se ha importado nada.

$ pasejo import google-csv no-name.csv
? 1
Error: Estas filas no tienen ni nombre ni una URL con host (líneas 2). No se ha importado nada.

$ pasejo import google-csv not-utf8.csv
? 1
Error: El archivo no es un archivo CSV legible.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo import google-csv passwords.csv
? 1
Error: Estos secretos ya existen: example.com. Use --force para sobrescribirlos o --skip-existing para conservarlos. No se ha importado nada.

$ pasejo import google-csv --skip-existing passwords.csv
Estos secretos ya existen y se han conservado: example.com
Secretos importados: 1
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

```
