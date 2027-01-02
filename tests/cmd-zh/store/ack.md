```
$ pasejo store add --path store --name s
已在 '[CWD]/store' 添加存储 's'

$ pasejo identity add --file some-identity --store s
已添加使用文件 '[CWD]/some-identity' 的身份

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
已添加接收者 'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd'

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
已在 'some-secret' 生成密文
存储 's' 是为传统接收者 'me' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: 存储 's' 以本设备未做过的方式被更改，因此 pasejo 既不读取也不写入它：
  它从第 2 代回退到了第 1 代
如果你信任此更改，请运行 'pasejo store ack --store s'。否则请从历史记录中恢复存储文件，例如使用 'git revert'。

$ pasejo store ack
? 1
自本设备上次查看以来，存储 's' 已更改：
  它从第 2 代回退到了第 1 代
Error: 没有终端时，请传入 --yes 以信任存储 's'

$ pasejo store ack --yes
自本设备上次查看以来，存储 's' 已更改：
  它从第 2 代回退到了第 1 代
已按所示内容信任存储 's'

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
已在 '[CWD]/other' 添加存储 't'
存储文件已存在：使用前请用 'pasejo store ack --store t' 确认其接收者

$ pasejo identity add --file some-identity --store t
已添加使用文件 '[CWD]/some-identity' 的身份

$ pasejo secret list --store t
? 1
Error: 存储 't' 是从现有文件添加的，本设备上尚无人确认其接收者。请运行 'pasejo store ack --store t' 进行检查。

$ pasejo store ack --store t --yes
存储 't' 加密给：
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
已按所示内容信任存储 't'

```
