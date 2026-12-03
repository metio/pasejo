```
$ pasejo store add --path store --name something
Coffre 'something' ajouté à '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identité avec le fichier '[CWD]/some-identity' ajoutée

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: Le destinataire 'age1fdalwkzzv0vztxm0…qssxx8qd' est classique : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Utilisez un destinataire post-quantique (age1pq1..., age1tagpq1...) ou acceptez un coffre classique avec '--allow-classic'.

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo secret generate some-secret
Secret généré à 'some-secret'
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub
? 1
Error: Impossible de chiffrer le coffre

Caused by:
    Le destinataire post-quantique 'age1pq1evmz72j3n53tc…vycgfst0' ne peut pas être combiné avec le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse la clé du destinataire classique pourrait déchiffrer le coffre. Remplacez tous les destinataires en une fois avec 'pasejo recipient add --replace ...'.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: Aucune identité du coffre ne peut déchiffrer le coffre chiffré pour les nouveaux destinataires, le coffre n'a donc pas été modifié. Ajoutez d'abord l'identité de l'un des nouveaux destinataires avec 'pasejo identity add ...'.

Caused by:
    No matching keys found

```
