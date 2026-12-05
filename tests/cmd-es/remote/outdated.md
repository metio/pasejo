```
$ pasejo server logout https://old-key.example
? 1
Error: La clave de firma del dispositivo en data/pasejo/servers/00000000000000000000000000000001/signing.key no es una clave compuesta ML-DSA-87 y ECDSA P-384, que este pasejo requiere. Registre el dispositivo de nuevo: ejecute 'pasejo server logout --forget' y después 'pasejo server login'.

$ pasejo server logout https://old-pin.example
? 1
Error: La clave de checkpoint fijada para https://old-pin.example no es una clave compuesta ML-DSA-87 y ECDSA P-384, que este pasejo requiere. Registre el dispositivo de nuevo: ejecute 'pasejo server logout --forget https://old-pin.example' y después 'pasejo server login https://old-pin.example'.

$ pasejo server logout --forget https://old-pin.example
Sesión cerrada en https://old-pin.example.

$ pasejo server status
? 1
Error: La clave de firma del dispositivo en data/pasejo/servers/00000000000000000000000000000001/signing.key no es una clave compuesta ML-DSA-87 y ECDSA P-384, que este pasejo requiere. Registre el dispositivo de nuevo: ejecute 'pasejo server logout --forget' y después 'pasejo server login'.

```
