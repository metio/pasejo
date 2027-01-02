```
$ pasejo store add --path store --name s
Coffre 's' ajouté à '[CWD]/store'

$ pasejo identity add --file some-identity --store s
Identité avec le fichier '[CWD]/some-identity' ajoutée

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
Destinataire pour 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' ajouté

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
Secret généré à 'some-secret'
Le coffre 's' est chiffré pour le destinataire classique 'me' : quiconque casse sa clé avec un ordinateur quantique pourrait déchiffrer le coffre. Passez le coffre à des destinataires post-quantiques avec 'pasejo recipient add --replace ...'.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: Le coffre 's' a été modifié d'une manière qui ne vient pas de cet appareil, donc pasejo ne le lit ni ne l'écrit :
  il est revenu de la génération 2 à 1
Si vous faites confiance à la modification, exécutez 'pasejo store ack --store s'. Sinon, restaurez le fichier du coffre depuis son historique, par exemple avec 'git revert'.

$ pasejo store ack
? 1
Le coffre 's' a changé depuis la dernière fois que cet appareil l'a vu :
  il est revenu de la génération 2 à 1
Error: Sans terminal, passez --yes pour faire confiance au coffre 's'

$ pasejo store ack --yes
Le coffre 's' a changé depuis la dernière fois que cet appareil l'a vu :
  il est revenu de la génération 2 à 1
Le coffre 's' est approuvé tel qu'affiché

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
Coffre 't' ajouté à '[CWD]/other'
Le fichier du coffre existe déjà : confirmez ses destinataires avec 'pasejo store ack --store t' avant de l'utiliser

$ pasejo identity add --file some-identity --store t
Identité avec le fichier '[CWD]/some-identity' ajoutée

$ pasejo secret list --store t
? 1
Error: Le coffre 't' a été ajouté depuis un fichier existant et personne n'a encore confirmé ses destinataires sur cet appareil. Exécutez 'pasejo store ack --store t' pour les vérifier.

$ pasejo store ack --store t --yes
Le coffre 't' est chiffré pour :
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
Le coffre 't' est approuvé tel qu'affiché

```
