```
$ pasejo server logout https://old-key.example
? 1
Error: La chiave di firma del dispositivo in data/pasejo/servers/00000000000000000000000000000001/signing.key non è una chiave composita ML-DSA-87 ed ECDSA P-384, richiesta da questo pasejo. Registra di nuovo il dispositivo: esegui 'pasejo server logout --forget' e poi 'pasejo server login'.

$ pasejo server logout https://old-pin.example
? 1
Error: La chiave di checkpoint fissata per https://old-pin.example non è una chiave composita ML-DSA-87 ed ECDSA P-384, richiesta da questo pasejo. Registra di nuovo il dispositivo: esegui 'pasejo server logout --forget https://old-pin.example' e poi 'pasejo server login https://old-pin.example'.

$ pasejo server logout --forget https://old-pin.example
Disconnesso da https://old-pin.example.

$ pasejo server status
? 1
Error: La chiave di firma del dispositivo in data/pasejo/servers/00000000000000000000000000000001/signing.key non è una chiave composita ML-DSA-87 ed ECDSA P-384, richiesta da questo pasejo. Registra di nuovo il dispositivo: esegui 'pasejo server logout --forget' e poi 'pasejo server login'.

```
