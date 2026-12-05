```
$ pasejo server logout https://old-key.example
? 1
Error: La clé de signature de l'appareil à data/pasejo/servers/00000000000000000000000000000001/signing.key n'est pas une clé composite ML-DSA-87 et ECDSA P-384, que ce pasejo exige. Enregistrez à nouveau l'appareil : exécutez 'pasejo server logout --forget' puis 'pasejo server login'.

$ pasejo server logout https://old-pin.example
? 1
Error: La clé de checkpoint épinglée pour https://old-pin.example n'est pas une clé composite ML-DSA-87 et ECDSA P-384, que ce pasejo exige. Enregistrez à nouveau l'appareil : exécutez 'pasejo server logout --forget https://old-pin.example' puis 'pasejo server login https://old-pin.example'.

$ pasejo server logout --forget https://old-pin.example
Déconnecté de https://old-pin.example.

$ pasejo server status
? 1
Error: La clé de signature de l'appareil à data/pasejo/servers/00000000000000000000000000000001/signing.key n'est pas une clé composite ML-DSA-87 et ECDSA P-384, que ce pasejo exige. Enregistrez à nouveau l'appareil : exécutez 'pasejo server logout --forget' puis 'pasejo server login'.

```
