```
$ pasejo secret add some-secret
? 1
Error: 配置中找不到存储。请先运行 'pasejo store add ...' 添加一个

$ pasejo store add --path store --name primary
已在 '[CWD]/store' 添加存储 'primary'

$ pasejo store add --path other --name primary
? 1
Error: 存储名称已存在。请使用其他名称。

$ pasejo store set-default missing
? 2
error: invalid value 'missing' for '<NAME>': 名为 'missing' 的存储在配置中不存在

For more information, try '--help'.

$ pasejo config set ignore-missing-identities tru
? 1
Error: 选项 'ignore-missing-identities' 的值 'tru' 无效：应为 true、false、1、0、yes、no、y、n 之一

$ pasejo store decrypt
? 1
Error: 拒绝解密:这会将每个密钥以明文形式打印到 stdout。请传递 --yes-i-know 以确认。

$ pasejo browser install-manifest --browser chrome --print --binary /usr/local/bin/pasejo
? 1
Error: Chromium 系浏览器的扩展 ID 由解压扩展的公钥派生，因此浏览器 'chrome' 需要 --extension-id。

$ pasejo browser install-manifest --browser firefox --print --binary /usr/local/bin/pasejo --host-name ../escape
? 1
Error: --host-name '../escape' 不是 firefox 的有效原生消息主机名：它必须由以点分隔的字母、数字和下划线部分组成，除 firefox 外的所有浏览器都必须使用小写。

$ pasejo browser install-manifest --browser firefox --extension-id 'evil" & calc' --print --binary /usr/local/bin/pasejo
? 1
Error: --extension-id 'evil" & calc' 不是有效的扩展 ID：只能包含 ASCII 字母、数字、'@'、'.'、'_'、'-' 和花括号。

$ pasejo otp add --type totp --secret JBSWY3DPEHPK3PX0 not-base32
? 1
Error: 一次性密码的密钥必须是非空的 base32 字符串（字母 A-Z 和数字 2-7）

$ pasejo otp add --url otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PX0 not-base32-url
? 1
Error: otpauth URL 未描述有效的一次性密码

$ pasejo exec --env 1TOKEN=api/token -- true
? 2
error: invalid value '1TOKEN=api/token' for '--env <VARIABLE=SECRET>': '1TOKEN' 不是有效的环境变量名。请使用字母、数字和下划线,且不要以数字开头

For more information, try '--help'.

$ pasejo exec --env-field USER=database -- true
? 2
error: invalid value 'USER=database' for '--env-field <VARIABLE=SECRET=FIELD>': 'USER=database' 不是 VARIABLE=SECRET=FIELD 的形式

For more information, try '--help'.

$ pasejo provider register --scheme Pasejo --print
? 1
Error: 'Pasejo' 不是有效的 secretspec 提供程序方案：必须以小写字母开头，并且只能包含小写字母、数字和 '-'。

```
