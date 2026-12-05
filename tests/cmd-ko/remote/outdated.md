```
$ pasejo server logout https://old-key.example
? 1
Error: data/pasejo/servers/00000000000000000000000000000001/signing.key에 있는 기기 서명 키는 이 pasejo가 요구하는 ML-DSA-87 및 ECDSA P-384 복합 키가 아닙니다. 기기를 다시 등록하세요: 'pasejo server logout --forget'을 실행한 다음 'pasejo server login'을 실행합니다.

$ pasejo server logout https://old-pin.example
? 1
Error: https://old-pin.example에 고정된 체크포인트 키는 이 pasejo가 요구하는 ML-DSA-87 및 ECDSA P-384 복합 키가 아닙니다. 기기를 다시 등록하세요: 'pasejo server logout --forget https://old-pin.example'을 실행한 다음 'pasejo server login https://old-pin.example'을 실행합니다.

$ pasejo server logout --forget https://old-pin.example
https://old-pin.example에서 로그아웃했습니다.

$ pasejo server status
? 1
Error: data/pasejo/servers/00000000000000000000000000000001/signing.key에 있는 기기 서명 키는 이 pasejo가 요구하는 ML-DSA-87 및 ECDSA P-384 복합 키가 아닙니다. 기기를 다시 등록하세요: 'pasejo server logout --forget'을 실행한 다음 'pasejo server login'을 실행합니다.

```
