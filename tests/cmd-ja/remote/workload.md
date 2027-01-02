```
$ pasejo server status
https://new.example: デバイス 0123456789abcdef0123456789abcdef (ci)、フィンガープリント 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51、未サインイン
パスキーとリカバリーコード: https://new.example/auth/account
- 組織 0000000000000000000000000000000a へのサインイン: 未サインイン
トークンのオーディエンス: https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
このデバイスのダイジェスト: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example: デバイス 0123456789abcdef0123456789abcdef (ci)、フィンガープリント 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51、未サインイン
パスキーとリカバリーコード: https://bound.example/auth/account
- 組織 0000000000000000000000000000000b へのサインイン: 未サインイン
- 組織 0000000000000000000000000000000c へのサインイン: 未サインイン
トークンのオーディエンス: https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
このデバイスのダイジェスト: 1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- 組織 bound (0000000000000000000000000000000b)、フィンガープリント 03030303 03030303 03030303 03030303 03030303
- 組織 unlisted (0000000000000000000000000000000d)、フィンガープリント 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: このデバイスは https://new.example にサインインしていません。'pasejo server login https://new.example --org 0000000000000000000000000000000a' を実行してください。

$ pasejo org devices --org unlisted
? 1
Error: このマシンは組織 0000000000000000000000000000000d にサインインしません。'pasejo server login https://bound.example --org 0000000000000000000000000000000d' を実行してください。

$ pasejo server login https://bound.example
? 1
Error: このマシンは https://bound.example の複数の組織にサインインします。--org で 1 つを指定してください。

$ pasejo audit account --server https://bound.example
? 1
Error: このマシンは https://bound.example の個々の組織にサインインしており、そのセッションはアカウントには届きません。このコマンドには別のデバイスが必要です。

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: SPIFFE ID でサインインするマシンは既にメンバーであり、招待を使用しません。--invitation を省略してください。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: 1 つの組織にサインインするにはワークロードトークンが必要です。--workload-token または --workload-token-command を指定してください。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin は組織にサインインするマシンにのみ適用されます。--org も指定してください。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example は https://pasejo.example のようなサーバーのオリジンを示していません。

$ pasejo org workload trust spiffe://example.org
? 1
Error: 'spiffe://example.org' は SPIFFE 信頼ドメインではありません。英小文字、数字、ドット、ハイフン、アンダースコアを 1 ～ 255 文字で、spiffe:// を付けずに指定してください。

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: 'example.org/ci' は spiffe://example.org/ci のようなワークロードの SPIFFE ID ではありません。

$ pasejo org workload create ""
? 1
Error: マシンの名前が空です。

```
