```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU bank
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo otp add --secret JEQDYMZAN5YGK3RAONXXK4TDMU orphan
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo export bitwarden --out backup.json
Avertissement : l'export contient tous les secrets en clair.
Avertissement : Bitwarden ne peut pas stocker de mots de passe à usage unique HOTP, ceux-ci ne font donc pas partie de l'export : bank
Avertissement : ces mots de passe à usage unique n'ont pas de secret du même nom et ne font pas partie de l'export : orphan
Export écrit dans 'backup.json'

$ pasejo secret generate github
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo export google-csv --out google.csv
Avertissement : l'export contient tous les secrets en clair.
Avertissement : ces secrets n'ont pas d'URL, et le Gestionnaire de mots de passe de Google ignore ces lignes lors de l'importation du fichier : github
Avertissement : le Gestionnaire de mots de passe de Google ne peut pas stocker de mots de passe à usage unique, ceux-ci ne font donc pas partie de l'export : bank, orphan
Export écrit dans 'google.csv'

```
