```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU --counter 18446744073709551615 exhausted
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo otp show exhausted
? 1
Error: Le compteur HOTP a atteint sa valeur maximale et ne peut plus avancer

```
