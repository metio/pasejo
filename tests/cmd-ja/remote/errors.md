```
$ pasejo recipient list
? 1
Error: ストア 'team' はリモートストアです。受信者、フック、マージは適用されません。

$ pasejo hook get
? 1
Error: ストア 'team' はリモートストアです。受信者、フック、マージは適用されません。

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' は YYYY-MM-DD 形式の日付ではありません。

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: ストア 'files' はリモートストアではありません。

$ pasejo org devices --org nope
? 1
Error: 'nope' に一致する登録済みの組織はありません。

$ pasejo org plan --org nope
? 1
Error: 'nope' に一致する登録済みの組織はありません。

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: https://other.example にはサーバーが登録されていません。'pasejo server login https://other.example' を実行してください。

$ pasejo audit account --server https://other.example
? 1
Error: https://other.example にはサーバーが登録されていません。'pasejo server login https://other.example' を実行してください。

$ pasejo org devices
? 1
Error: このデバイスは https://pasejo.example にサインインしていません。'pasejo server login https://pasejo.example' を実行してください。

$ pasejo server login https://other.example --emergency
? 1
Error: 緊急サインインには https://other.example に登録済みのデバイスが必要です。

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed は KEY=VALUE の形式ではありません。

$ pasejo org policy set org_future=1
? 1
Error: この pasejo はポリシー org_future を認識しません。サーバーが適用するポリシーには --server を指定してください。

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 はポリシー unlock_max_seconds の有効な値ではありません。

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key はポリシー名ではありません。名前は英小文字、数字、アンダースコアからなり、英字で始まります。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem に PEM 証明書がありません。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem には証明書がちょうど 2 つ必要です。YubiKey のスロットの構成証明、続いてスロット f9 にある YubiKey 自身の証明書です。

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem に PEM 証明書がありません。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: この pasejo は YubiKey 対応なしでビルドされています。ykman で構成証明を記録し、--attestation で渡してください。

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p は age-plugin-yubikey の受信者ではないため、YubiKey で構成証明できません。

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem は既に存在します。紙の鍵が他のファイルを上書きすることはありません。

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem は紙の鍵ファイルではありません。

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' は http または https の URL ではありません。

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml は既に存在します。置き換えるには --force を指定してください。

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 受信者 'age1ql3z7hjy54pw3hyw…aqmcac8p' は従来型です。量子コンピュータでその鍵を破った者は、このデバイスが受け取るすべてのストアの鍵を復号できる可能性があります。ポスト量子のアイデンティティまたは受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型のデバイスを受け入れてください。

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 復旧用の受信者 'age1ql3z7hjy54pw3hyw…aqmcac8p' は従来型です。量子コンピュータでその鍵を破った者は、組織のすべてのストアを復号できる可能性があります。ポスト量子の受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型の復旧用受信者を受け入れてください。

$ pasejo org create founded
? 1
Error: このデバイスの受信者 'age1ql3z7hjy54pw3hyw…aqmcac8p' は従来型ですが、新しい組織はポスト量子のデバイスしか受け入れません。'pasejo server keys --recipient age1pq1...' でこのデバイスの鍵を変更するか、'--pq-wrappings false' で従来型の鍵を受け入れる組織を設立してください。

```
