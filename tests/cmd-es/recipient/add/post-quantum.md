```
$ pasejo store add --path store --name something
Almacén 'something' añadido en '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identidad con archivo '[CWD]/some-identity' añadida

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: El destinatario 'age1fdalwkzzv0vztxm0…qssxx8qd' es clásico: quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Use un destinatario poscuántico (age1pq1..., age1tagpq1...) o acepte un almacén clásico con '--allow-classic'.

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo secret generate some-secret
Secreto generado en 'some-secret'
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub
? 1
Error: No se puede cifrar el almacén

Caused by:
    El destinatario poscuántico 'age1pq1evmz72j3n53tc…vycgfst0' no se puede combinar con el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa la clave del destinatario clásico podría descifrar el almacén. Sustituya todos los destinatarios a la vez con 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: Ninguna identidad del almacén puede descifrar el almacén cifrado para los nuevos destinatarios, así que el almacén no se ha modificado. Añada primero la identidad de uno de los nuevos destinatarios con 'pasejo identity add ...'.

Caused by:
    No matching keys found

```
