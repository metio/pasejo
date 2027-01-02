```
$ pasejo server status
https://new.example：设备 0123456789abcdef0123456789abcdef（ci），指纹 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51，未登录
通行密钥和恢复码：https://new.example/auth/account
- 登录组织 0000000000000000000000000000000a：未登录
令牌的受众：https://new.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
此设备的摘要：1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
https://bound.example：设备 0123456789abcdef0123456789abcdef（ci），指纹 1d5cd2fa be0dec4c 0d3138e5 2a185a76 1f452d51，未登录
通行密钥和恢复码：https://bound.example/auth/account
- 登录组织 0000000000000000000000000000000b：未登录
- 登录组织 0000000000000000000000000000000c：未登录
令牌的受众：https://pasejo.example#pasejo-key-a465ebed9fde4c2bf0792e44b8fb0070004ae54b4740ce634d076c7e0d8861ed
此设备的摘要：1d5cd2fabe0dec4c0d3138e52a185a761f452d516f860d70d42118209c5ee3ea
- 组织 bound（0000000000000000000000000000000b），指纹 03030303 03030303 03030303 03030303 03030303
- 组织 unlisted（0000000000000000000000000000000d），指纹 03030303 03030303 03030303 03030303 03030303

$ pasejo org join https://new.example 0000000000000000000000000000000a
? 1
Error: 此设备未登录 https://new.example。请运行 'pasejo server login https://new.example --org 0000000000000000000000000000000a'。

$ pasejo org devices --org unlisted
? 1
Error: 此机器不登录组织 0000000000000000000000000000000d。请运行 'pasejo server login https://bound.example --org 0000000000000000000000000000000d'。

$ pasejo server login https://bound.example
? 1
Error: 此机器登录 https://bound.example 上的多个组织。请用 --org 指定一个。

$ pasejo audit account --server https://bound.example
? 1
Error: 此机器在 https://bound.example 上登录的是单个组织，这种会话无法访问账户。该命令需要在其他设备上运行。

$ pasejo org join https://bound.example 0000000000000000000000000000000b --invitation pasejo-invite-x
? 1
Error: 通过 SPIFFE ID 登录的机器已经是成员，不使用邀请。请去掉 --invitation。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --org 0000000000000000000000000000000b
? 1
Error: 登录单个组织需要工作负载令牌。请传入 --workload-token 或 --workload-token-command。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --public-origin https://pasejo.example
? 1
Error: --public-origin 仅适用于登录组织的机器。请同时传入 --org。

$ pasejo server login https://other.example --allow-classic --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --workload-token token --org 0000000000000000000000000000000b --public-origin https://me@pasejo.example
? 1
Error: https://me@pasejo.example 不是像 https://pasejo.example 那样的服务器源。

$ pasejo org workload trust spiffe://example.org
? 1
Error: “spiffe://example.org”不是 SPIFFE 信任域：应为 1 到 255 个小写字母、数字、点、连字符和下划线，不带 spiffe://。

$ pasejo org workload bind example.org/ci machine:ci
? 1
Error: “example.org/ci”不是工作负载的 SPIFFE ID，例如 spiffe://example.org/ci。

$ pasejo org workload create ""
? 1
Error: 机器名称为空。

```
