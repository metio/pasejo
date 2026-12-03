```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU --counter 18446744073709551615 exhausted
[..]
El almacén 'something' está cifrado para el destinatario clásico 'age1fdalwkzzv0vztxm0…qssxx8qd': quien rompa su clave con un ordenador cuántico podría descifrar el almacén. Cambie el almacén a destinatarios poscuánticos con 'pasejo recipient add --replace ...'.

$ pasejo otp show exhausted
? 1
Error: El contador HOTP ha alcanzado su valor máximo y no puede avanzar

```
