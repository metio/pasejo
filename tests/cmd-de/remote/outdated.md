```
$ pasejo server logout https://old-key.example
? 1
Error: Der Signaturschlüssel des Geräts unter data/pasejo/servers/00000000000000000000000000000001/signing.key ist kein zusammengesetzter ML-DSA-87- und ECDSA-P-384-Schlüssel, wie ihn dieses pasejo verlangt. Registrieren Sie das Gerät neu: Führen Sie 'pasejo server logout --forget' und danach 'pasejo server login' aus.

$ pasejo server logout https://old-pin.example
? 1
Error: Der für https://old-pin.example gespeicherte Checkpoint-Schlüssel ist kein zusammengesetzter ML-DSA-87- und ECDSA-P-384-Schlüssel, wie ihn dieses pasejo verlangt. Registrieren Sie das Gerät neu: Führen Sie 'pasejo server logout --forget https://old-pin.example' und danach 'pasejo server login https://old-pin.example' aus.

$ pasejo server logout --forget https://old-pin.example
Von https://old-pin.example abgemeldet.

$ pasejo server status
? 1
Error: Der Signaturschlüssel des Geräts unter data/pasejo/servers/00000000000000000000000000000001/signing.key ist kein zusammengesetzter ML-DSA-87- und ECDSA-P-384-Schlüssel, wie ihn dieses pasejo verlangt. Registrieren Sie das Gerät neu: Führen Sie 'pasejo server logout --forget' und danach 'pasejo server login' aus.

```
