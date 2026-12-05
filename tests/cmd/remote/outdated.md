```
$ pasejo server logout https://old-key.example
? 1
Error: The device's signing key at data/pasejo/servers/00000000000000000000000000000001/signing.key is not a composite ML-DSA-87 and ECDSA P-384 key, which this pasejo requires. Register the device again: run 'pasejo server logout --forget' and then 'pasejo server login'.

$ pasejo server logout https://old-pin.example
? 1
Error: The checkpoint key pinned for https://old-pin.example is not a composite ML-DSA-87 and ECDSA P-384 key, which this pasejo requires. Register the device again: run 'pasejo server logout --forget https://old-pin.example' and then 'pasejo server login https://old-pin.example'.

$ pasejo server logout --forget https://old-pin.example
Signed out of https://old-pin.example.

$ pasejo server status
? 1
Error: The device's signing key at data/pasejo/servers/00000000000000000000000000000001/signing.key is not a composite ML-DSA-87 and ECDSA P-384 key, which this pasejo requires. Register the device again: run 'pasejo server logout --forget' and then 'pasejo server login'.

```
