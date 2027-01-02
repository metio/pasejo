```
$ pasejo recipient list
? 1
Error: 存储 'team' 是远程存储；接收者、钩子和合并不适用于它。

$ pasejo hook get
? 1
Error: 存储 'team' 是远程存储；接收者、钩子和合并不适用于它。

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30' 不是 YYYY-MM-DD 格式的日期。

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: 存储 'files' 不是远程存储。

$ pasejo org devices --org nope
? 1
Error: 没有已注册的组织与 'nope' 匹配。

$ pasejo org plan --org nope
? 1
Error: 没有已注册的组织与 'nope' 匹配。

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: https://other.example 处没有已注册的服务器。请运行 'pasejo server login https://other.example'。

$ pasejo audit account --server https://other.example
? 1
Error: https://other.example 处没有已注册的服务器。请运行 'pasejo server login https://other.example'。

$ pasejo org devices
? 1
Error: 此设备未登录 https://pasejo.example。请运行 'pasejo server login https://pasejo.example'。

$ pasejo server login https://other.example --emergency
? 1
Error: 紧急登录需要已在 https://other.example 注册的设备。

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed 不是 KEY=VALUE 格式。

$ pasejo org policy set org_future=1
? 1
Error: 此 pasejo 不认识策略 org_future。对于由服务器执行的策略，请传入 --server。

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5 不是策略 unlock_max_seconds 的有效值。

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key 不是策略名称：名称由小写字母、数字和下划线组成，并以字母开头。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem 中没有 PEM 证书。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem 必须恰好包含两个证书：先是 YubiKey 插槽的认证，然后是插槽 f9 中 YubiKey 自身的证书。

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem 中没有 PEM 证书。

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: 此 pasejo 构建时未包含 YubiKey 支持。请用 ykman 记录认证，并通过 --attestation 传入。

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p 不是 age-plugin-yubikey 接收者，因此没有 YubiKey 能认证它。

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem 已存在；纸质密钥从不覆盖其他文件。

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem 不是纸质密钥文件。

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url' 不是 http 或 https URL。

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml 已存在。传入 --force 以替换它。

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 接收者 'age1ql3z7hjy54pw3hyw…aqmcac8p' 是传统接收者：任何用量子计算机破解其密钥的人都可能解密此设备收到的每个存储密钥。请使用后量子身份或接收者（age1pq1...、age1tagpq1...），或使用 '--allow-classic' 接受传统设备。

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 恢复接收者 'age1ql3z7hjy54pw3hyw…aqmcac8p' 是传统接收者：任何用量子计算机破解其密钥的人都可能解密该组织的每个存储。请使用后量子接收者（age1pq1...、age1tagpq1...），或使用 '--allow-classic' 接受传统恢复接收者。

$ pasejo org create founded
? 1
Error: 此设备的接收者 'age1ql3z7hjy54pw3hyw…aqmcac8p' 是传统接收者，而新组织只接受后量子设备。请用 'pasejo server keys --recipient age1pq1...' 更改此设备的密钥，或用 '--pq-wrappings false' 创建一个接受传统密钥的组织。

```
