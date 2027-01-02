```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
Le coffre n'a pas de réglage des clés d'accès et les accepte tant qu'une seule personne le lit.

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo passkey setting
Le coffre n'a pas de réglage des clés d'accès et les refuse parce que plus d'une personne le lit.

$ pasejo import bitwarden vault.json
? failed
Error: Le coffre refuse les clés d'accès, rien n'a donc été écrit : work/Mail, Forge. Une clé d'accès dans un coffre est un identifiant que chaque lecteur détient ; n'exécutez 'pasejo passkey setting allow' que si chaque lecteur peut la détenir.

$ pasejo passkey setting allow
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
Le coffre accepte les clés d'accès.

$ pasejo import bitwarden vault.json
Attention : plus d'une personne lit ce coffre, et chacune peut se connecter avec ces clés d'accès : work/Mail, Forge. Retirer un lecteur ne reprend pas une clé d'accès ; seul l'enregistrement d'une nouvelle clé auprès de la partie de confiance et la suppression de l'ancienne là-bas le font. Chaque lecteur obtient aussi les mêmes résultats PRF d'une clé d'accès ; les données qu'un site a chiffrées avec une telle clé s'ouvrent donc pour chacun d'eux.
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
Secrets importés : 3
Attention : ces identifiants ont été importés sans leurs clés d'accès, qui ne sont pas des clés ES256 uniques : Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
Avertissement : l'export contient tous les secrets en clair.
Ces clés d'accès ne font pas partie de l'export ; passez --passkeys pour les exporter avec leurs clés privées : Forge, work/Mail
Export écrit dans 'export.json'

$ pasejo export bitwarden --passkeys --out export.json
Avertissement : l'export contient tous les secrets en clair.
Attention : l'export contient les clés privées de 2 clés d'accès. Quiconque le détient peut se connecter avec elles.
Export écrit dans 'export.json'

$ pasejo export google-csv --out export.csv
Avertissement : l'export contient tous les secrets en clair.
Attention : le format CSV de Google n'a pas de clés d'accès, celles-ci ne font donc pas partie de l'export : Forge, work/Mail
Export écrit dans 'export.csv'

$ pasejo passkey remove Forge --force
Clé d'accès 'Forge' supprimée. La partie de confiance l'accepte encore tant que vous ne la supprimez pas dans votre compte chez elle.
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo passkey remove Forge --force
? failed
Error: Aucune clé d'accès trouvée à 'Forge'

$ pasejo passkey setting refuse
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
Le coffre refuse les nouvelles clés d'accès.

```
