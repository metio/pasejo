```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo secret generate --length 0 zero
? 1
Error: La longueur du mot de passe ne doit pas être 0

$ pasejo secret generate --length 2 short
? 1
Error: La longueur du mot de passe est trop courte pour les types de caractères requis

$ pasejo secret generate --no-numbers --no-lowercase-letters --no-uppercase-letters none
? 1
Error: Au moins un type de caractère doit être activé

$ pasejo secret generate edited
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo secret edit edited
? 1
...
Error: Impossible de lire le secret pour edited

Caused by:
    L'éditeur 'false' ne s'est pas terminé correctement, le secret n'a donc pas été modifié

```
