```
$ pasejo server logout https://old-key.example
? 1
Error: 位于 data/pasejo/servers/00000000000000000000000000000001/signing.key 的设备签名密钥不是此 pasejo 所需的 ML-DSA-87 与 ECDSA P-384 复合密钥。请重新注册设备：先运行 'pasejo server logout --forget'，再运行 'pasejo server login'。

$ pasejo server logout https://old-pin.example
? 1
Error: 为 https://old-pin.example 固定的检查点密钥不是此 pasejo 所需的 ML-DSA-87 与 ECDSA P-384 复合密钥。请重新注册设备：先运行 'pasejo server logout --forget https://old-pin.example'，再运行 'pasejo server login https://old-pin.example'。

$ pasejo server logout --forget https://old-pin.example
已从 https://old-pin.example 注销。

$ pasejo server status
? 1
Error: 位于 data/pasejo/servers/00000000000000000000000000000001/signing.key 的设备签名密钥不是此 pasejo 所需的 ML-DSA-87 与 ECDSA P-384 复合密钥。请重新注册设备：先运行 'pasejo server logout --forget'，再运行 'pasejo server login'。

```
