```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: Le fichier n'a pas de colonne username.

$ pasejo import google-csv two-passwords.csv
? 1
Error: Le fichier a plus d'une colonne password.

$ pasejo import google-csv no-password.csv
? 1
Error: Ces lignes n'ont pas de mot de passe (lignes 2, 4). Rien n'a été importé.

$ pasejo import google-csv line-break.csv
? 1
Error: Ces lignes contiennent un saut de ligne dans le nom, l'URL, le nom d'utilisateur ou le mot de passe (lignes 2). Rien n'a été importé.

$ pasejo import google-csv no-name.csv
? 1
Error: Ces lignes n'ont ni nom ni URL avec un hôte (lignes 2). Rien n'a été importé.

$ pasejo import google-csv not-utf8.csv
? 1
Error: Le fichier n'est pas un fichier CSV lisible.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo import google-csv passwords.csv
? 1
Error: Ces secrets existent déjà : example.com. Utilisez --force pour les écraser ou --skip-existing pour les conserver. Rien n'a été importé.

$ pasejo import google-csv --skip-existing passwords.csv
Ces secrets existent déjà et ont été conservés : example.com
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
Secrets importés : 1

```
