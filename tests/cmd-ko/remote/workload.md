```
$ pasejo server status
https://new.example: 기기 0123456789abcdef0123456789abcdef (ci), 지문 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, 로그인 안 됨
패스키와 복구 코드: https://new.example/auth/account
- 조직 0000000000000000000000000000000a 로그인: 로그인되지 않음
토큰의 대상(audience): https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
이 기기의 다이제스트: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: 기기 0123456789abcdef0123456789abcdef (ci), 지문 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51, 로그인 안 됨
패스키와 복구 코드: https://bound.example/auth/account
- 조직 0000000000000000000000000000000b 로그인: 로그인되지 않음
- 조직 0000000000000000000000000000000c 로그인: 로그인되지 않음
토큰의 대상(audience): https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
이 기기의 다이제스트: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- 조직 bound (0000000000000000000000000000000b), 지문 03030303 03030303 03030303 03030303 03030303
- 조직 unlisted (0000000000000000000000000000000d), 지문 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: 이 기기는 https://new.example에 로그인되어 있지 않습니다. 'pasejo server login https://new.example --org 0000000000000000000000000000000a'을 실행하세요.

$ pasejo org devices --org unlisted
? 1
Error: 이 머신은 조직 0000000000000000000000000000000d에 로그인하지 않습니다. 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'을 실행하세요.

$ pasejo server login https://bound.example
? 1
Error: 이 머신은 https://bound.example의 여러 조직에 로그인합니다. --org로 하나를 지정하세요.

$ pasejo audit account --server https://bound.example
? 1
Error: 이 머신은 https://bound.example의 개별 조직에 로그인하며, 이런 세션으로는 계정에 접근할 수 없습니다. 이 명령에는 다른 기기가 필요합니다.

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: SPIFFE ID로 로그인하는 머신은 이미 구성원이므로 초대를 사용하지 않습니다. --invitation을 빼세요.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: 조직 하나에 로그인하려면 워크로드 토큰이 필요합니다. --workload-token 또는 --workload-token-command를 전달하세요.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin은 조직에 로그인하는 머신에만 적용됩니다. --org도 함께 전달하세요.

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example은(는) https://pasejo.example처럼 서버의 오리진을 나타내지 않습니다.

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org'은(는) SPIFFE 신뢰 도메인이 아닙니다. 소문자, 숫자, 점, 하이픈, 밑줄 1~255자여야 하며 spiffe://는 붙이지 않습니다.

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci'은(는) spiffe://example.org/ci와 같은 워크로드의 SPIFFE ID가 아닙니다.

$ pasejo org workload create ""
? 1
Error: 머신 이름이 비어 있습니다.

```
