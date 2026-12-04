```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: Le fichier est un export Bitwarden chiffré. Exportez de nouveau le coffre au format JSON non chiffré.

$ pasejo import bitwarden not-json.json
? 1
Error: Le fichier n'est pas un export JSON Bitwarden lisible.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: Ces entrées n'ont pas de mot de passe : blank. Rien n'a été importé.

$ pasejo import bitwarden line-break.json
? 1
Error: Ces entrées contiennent un saut de ligne dans le nom, l'URL, le nom d'utilisateur, le mot de passe ou le mot de passe à usage unique : #1. Rien n'a été importé.

$ pasejo import bitwarden no-name.json
? 1
Error: Ces entrées n'ont ni nom ni URL avec un hôte : #1. Rien n'a été importé.

$ pasejo import bitwarden bad-otp.json
? 1
Error: Ces secrets ont un mot de passe à usage unique qui n'est pas une URL otpauth valide : game. Rien n'a été importé.

$ pasejo import bitwarden vault.json
Le coffre 'something' est chiffré pour le destinataire classique 'age1fdalwkzzv0vztxm0…qssxx8qd' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.
Secrets importés : 2
Avertissement : ces éléments ne sont pas des identifiants et ont été ignorés : Wi-Fi
Avertissement : ces identifiants n'ont pas de mot de passe et ont été ignorés : Passkey only

```
