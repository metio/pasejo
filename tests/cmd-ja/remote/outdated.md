```
$ pasejo server logout https://old-key.example
? 1
Error: data/pasejo/servers/00000000000000000000000000000001/signing.key にあるデバイスの署名鍵は、この pasejo が必要とする ML-DSA-87 と ECDSA P-384 の複合鍵ではありません。デバイスを登録し直してください: 'pasejo server logout --forget' を実行してから 'pasejo server login' を実行します。

$ pasejo server logout https://old-pin.example
? 1
Error: https://old-pin.example に固定されたチェックポイント鍵は、この pasejo が必要とする ML-DSA-87 と ECDSA P-384 の複合鍵ではありません。デバイスを登録し直してください: 'pasejo server logout --forget https://old-pin.example' を実行してから 'pasejo server login https://old-pin.example' を実行します。

$ pasejo server logout --forget https://old-pin.example
https://old-pin.example からサインアウトしました。

$ pasejo server status
? 1
Error: data/pasejo/servers/00000000000000000000000000000001/signing.key にあるデバイスの署名鍵は、この pasejo が必要とする ML-DSA-87 と ECDSA P-384 の複合鍵ではありません。デバイスを登録し直してください: 'pasejo server logout --forget' を実行してから 'pasejo server login' を実行します。

```
