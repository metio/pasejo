```
$ pasejo store add --path store --name s
Almacén 's' añadido en '[CWD]/store'

$ pasejo identity add --file some-identity --store s
Identidad con archivo '[CWD]/some-identity' añadida

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Destinatario para 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' añadido

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
Secreto generado en 'some-secret'
El almacén 's' está cifrado para el destinatario clásico 'me': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: El almacén 's' cambió de formas que este dispositivo no hizo, así que pasejo no lo lee ni lo escribe:
  volvió de la generación 2 a la 1
Si confía en el cambio, ejecute 'pasejo store ack --store s'. Si no, restaure el archivo del almacén desde su historial, por ejemplo con 'git revert'.

$ pasejo store ack
? 1
El almacén 's' cambió desde la última vez que este dispositivo lo vio:
  volvió de la generación 2 a la 1
Error: Sin terminal, pase --yes para confiar en el almacén 's'

$ pasejo store ack --yes
El almacén 's' cambió desde la última vez que este dispositivo lo vio:
  volvió de la generación 2 a la 1
Se confía en el almacén 's' tal como se muestra

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
Almacén 't' añadido en '[CWD]/other'
El archivo del almacén ya existe: confirme sus destinatarios con 'pasejo store ack --store t' antes de usarlo

$ pasejo identity add --file some-identity --store t
Identidad con archivo '[CWD]/some-identity' añadida

$ pasejo secret list --store t
? 1
Error: El almacén 't' se añadió desde un archivo existente y nadie ha confirmado todavía sus destinatarios en este dispositivo. Ejecute 'pasejo store ack --store t' para revisarlos.

$ pasejo store ack --store t --yes
El almacén 't' está cifrado para:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
Se confía en el almacén 't' tal como se muestra

```
