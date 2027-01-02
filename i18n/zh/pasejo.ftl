# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## 接收者

recipient-added = 已添加接收者 '{ $public_key }'
recipient-removed = 已移除接收者 '{ $public_key }'
recipient-does-not-exist-ignored = 接收者 '{ $public_key }' 在存储中不存在 - 忽略
recipient-unsupported-key-skipped = 跳过 { $provider } 用户 '{ $username }' 的 '{ $key_type }' 类型密钥：age 无法向其加密

## 密文

secret-added = 已在 '{ $secret_path }' 添加密文
secret-edited = 已在 '{ $secret_path }' 编辑密文
secret-unchanged = '{ $secret_path }' 的密钥未被更改
secret-generated = 已在 '{ $secret_path }' 生成密文
secret-copied = 已将密文从 '{ $source_path }' 复制到 '{ $target_path }'
secret-moved = 已将密文从 '{ $source_path }' 移动到 '{ $target_path }'
secret-removed = 已移除 '{ $secret_path }' 的密文
secret-show-as-qrcode = 以二维码显示 '{ $secret_path }' 的密文
secret-show-as-text = 以文本显示 '{ $secret_path }' 的密文
secret-copy-into-clipboard = 密文 '{ $secret_path }' 已复制到剪贴板 — 将在 { $duration } 后清除（按 Ctrl-C 立即清除）

## 一次性密码

one-time-password-added = 已在 '{ $password_path }' 添加一次性密码
one-time-password-copied = 已将一次性密码从 '{ $source_path }' 复制到 '{ $target_path }'
one-time-password-moved = 已将一次性密码从 '{ $source_path }' 移动到 '{ $target_path }'
one-time-password-removed = 已移除 '{ $password_path }' 的一次性密码
one-time-password-show = 显示 '{ $password_path }' 的一次性密码
one-time-password-copy-into-clipboard = 一次性密码 '{ $password_path }' 已复制到剪贴板 — 将在 { $duration } 后清除（按 Ctrl-C 立即清除）

## 身份

identity-added = 已添加使用文件 '{ $identity_file }' 的身份
identity-removed = 已移除使用文件 '{ $identity_file }' 的身份
no-identities-exist-yet = 存储 '{ $store_name }' 中尚未有身份。请使用 'pasejo identity add ...' 添加。

## 存储

store-add-success = 已在 '{ $store_path }' 添加存储 '{ $store_name }'
store-set-default = 存储 '{ $store_name }' 现在是默认存储
store-remove-success = 已移除存储 '{ $store_name }'
store-remove-success-with-data = 已移除存储 '{ $store_name }' 并删除其加密数据文件

## 钩子执行

execute-pull-hooks = 正在执行存储 '{ $store_name }' 的拉取钩子
execute-push-hooks = 正在执行存储 '{ $store_name }' 的推送钩子
hook-run-nothing-selected = 没有可执行的内容：请使用 --pull 和/或 --push 选择要执行的钩子。
export-plaintext-warning = 警告：导出内容包含所有明文密钥。
store-has-classic-recipients = 存储 '{ $store_name }' 是为传统接收者 '{ $recipient }' 加密的：任何用量子计算机破解其密钥的人都可能解密该存储。请使用 'pasejo recipient add --replace ...' 将存储迁移到后量子接收者。
export-hotp-omitted = 警告：Bitwarden 无法存储 HOTP 一次性密码，因此以下条目不包含在导出中：{ $names }
export-orphaned-otp-omitted = 警告：以下一次性密码没有同名的密文，不包含在导出中：{ $names }
export-written-to-file = 已将导出写入 '{ $path }'
export-google-csv-no-password-omitted = 警告：这些密钥没有密码，不在导出内容中：{ $names }
export-google-csv-no-url = 警告：这些密钥没有 URL，Google 密码管理工具导入文件时会跳过这些行：{ $names }
export-google-csv-otp-omitted = 警告：Google 密码管理工具无法存储一次性密码，因此这些不在导出内容中：{ $names }
import-finished = 已导入的密钥：{ $count }
import-skipped-existing = 这些密钥已存在，已保留：{ $names }
import-bitwarden-not-logins = 警告：这些条目不是登录信息，已被跳过：{ $names }
import-bitwarden-no-password = 警告：这些登录信息没有密码，已被跳过：{ $names }
import-store-nested-recipients = 警告：这些目录有自己的接收者，但未被沿用，因此存储的所有接收者现在都能读取其中的密钥：{ $directories }
import-store-recipients-not-carried = 警告：该存储位于 pasejo 服务器上，因此未沿用 '{ $path }' 中的接收者。

## 合并冲突

merge-conflict-recipient-names = 公钥 '{ $public_key }' 的接收者合并冲突：名称 '{ $first_name }' 与 '{ $second_name }' 不同
merge-conflict-recipient-removed-and-renamed = 公钥 '{ $public_key }' 的接收者合并冲突：一个版本中已移除，另一个版本中重命名为 '{ $new_name }'
merge-conflict-values = '{ $secret_path }' 的 { $value_type } 合并冲突：两个版本中的值不同
merge-conflict-removed-and-modified = '{ $secret_path }' 的 { $value_type } 合并冲突：一个版本中已移除，另一个版本中已修改

## 列表输出 (stdout)

list-global-identity = 全局: { $identity_file }
list-store-identity = 存储: { $identity_file }
list-store-identity-also-global = 存储: { $identity_file }（也已全局注册）
list-global-pull-hook = 全局拉取: { $command }
list-global-push-hook = 全局推送: { $command }
list-store-pull-hook = 存储拉取: { $command }
list-store-push-hook = 存储推送: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path }（默认）
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## 剪贴板

clipboard-read-for-compare-failed = 读取剪贴板进行比较失败: { $error }
clipboard-ctrlc-handler-install-failed = 安装 Ctrl-C 处理程序失败: { $error }。剪贴板将仅在配置的超时后清除。
clipboard-clear-failed = 清除剪贴板失败: { $error }
clipboard-manual-clear-required = 剪贴板无法自动清除 — 请立即手动清除。
clipboard-notification-dispatch-failed = 显示剪贴板清除通知失败: { $error }
clipboard-drop-clear-failed = 清理期间清除剪贴板失败: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] 剪贴板已清除（已取消）
   *[false] 剪贴板已清除
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] 剪贴板保持不变（您复制了其他内容）（已取消）
   *[false] 剪贴板保持不变（您复制了其他内容）
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] 剪贴板已清除（无法验证内容）（已取消）
   *[false] 剪贴板已清除（无法验证内容）
  }
clipboard-notification-failed = { $cancelled ->
    [true] 剪贴板清除失败！请手动清除。（已取消）
   *[false] 剪贴板清除失败！请手动清除。
  }

## 提示

prompt-enter-secret = 输入 { $secret_path } 的密钥：
prompt-could-not-read-secret = 无法读取 { $secret_path } 的密钥
error-editor-launch-failed = 无法启动编辑器 '{ $editor }'
error-editor-exited-unsuccessfully = 编辑器 '{ $editor }' 未成功退出，因此密钥保持不变
error-editor-file-not-utf8 = 编辑后的密钥不是有效的 UTF-8
error-editor-file-create-failed = 无法在 '{ $path }' 中为编辑器创建临时文件
editor-file-in-temp-dir = $XDG_RUNTIME_DIR 和 /dev/shm 均不可用，因此编辑器运行期间密钥会写入 '{ $path }' 中的文件。该目录可能位于磁盘上。
editor-file-cleanup-failed = 无法覆盖并删除编辑器临时文件 '{ $path }'：{ $error }
error-editor-exited-with-status = 编辑器 '{ $editor }' 以状态 { $code } 退出，因此密钥保持不变
error-editor-killed-by-signal = 编辑器 '{ $editor }' 被信号 { $signal } 终止，因此密钥保持不变
error-editor-interrupted = 编辑器 '{ $editor }' 打开期间 pasejo 被中断，因此密钥保持不变
error-editor-file-missing = 编辑器删除了保存密钥的文件，因此密钥保持不变
error-editor-file-replaced = 编辑器把保存密钥的文件替换成了非普通文件，因此密钥保持不变
error-editor-file-read-failed = 无法从 '{ $path }' 读取编辑后的密钥
error-editor-secret-empty = 编辑后的密钥为空，因此未保存任何内容。使用 'pasejo secret remove' 删除密钥。
editor-ctrlc-handler-install-failed = 安装 Ctrl-C 处理程序失败: { $error }。编辑器打开时按 Ctrl-C 会结束 pasejo，且不会删除临时文件。
prompt-overwrite-secret = 是否覆盖现有密钥？
prompt-remove-secret = 是否删除现有密钥？
prompt-overwrite-one-time-password = 是否覆盖现有的一次性密码？
prompt-remove-one-time-password = 是否删除现有的一次性密码？

## 错误消息

error-cannot-get-user-confirmation = 无法获取用户确认
error-no-confirmation-from-non-terminal = 无法从非终端输入获取用户确认。使用 --force 跳过确认。
error-could-not-load-configuration = 无法加载配置
error-store-does-not-exist = 名为 '{ $store_name }' 的存储在配置中不存在
error-invalid-line-number = '{ $input }' 不是有效的行号
error-line-number-must-not-be-zero = 行号不能为 0。第一行使用 1,最后一行使用 -1
error-invalid-count = '{ $input }' 不是有效的计数
error-count-must-not-be-zero = 计数不能为 0。使用 1 跳过第一行
error-file-does-not-exist = 文件 '{ $input }' 不存在
error-secret-already-exists = 密钥已存在于 { $secret_path }。使用 --force 覆盖。
error-secret-already-exists-overwrite-or-inplace = 密钥已存在于 { $secret_path }。使用 --force 完全覆盖,或 --inplace 仅修改第一行。
error-password-length-zero = 密码长度不能为 0
error-password-length-too-short = 密码长度对于所需的字符类型来说太短
error-password-no-character-kinds = 必须至少启用一种字符类型
error-password-generation-failed = 无法生成密码：{ $reason }
error-no-secret-found = 在 '{ $secret_path }' 找不到密钥
error-not-allowed-to-remove-secret = 不允许删除 { $secret_path } 的密钥。使用 --force 覆盖。
error-secret-does-not-exist-for-edit = 密钥在 { $secret_path } 不存在。使用 'pasejo secret add' 创建。
error-one-time-password-already-exists = 一次性密码已存在于 { $password_path }。使用 --force 覆盖。
error-not-allowed-to-remove-one-time-password = 不允许删除 { $password_path } 的一次性密码。使用 --force 覆盖。
error-no-one-time-password-found = 在 '{ $password_path }' 找不到一次性密码
error-invalid-one-time-password-secret = 一次性密码的密钥必须是非空的 base32 字符串（字母 A-Z 和数字 2-7）
error-invalid-otpauth-url = otpauth URL 未描述有效的一次性密码
error-hotp-counter-exhausted = HOTP 计数器已达到最大值，无法继续递增
error-no-store-in-configuration = 配置中找不到存储。请先运行 'pasejo store add ...' 添加一个
error-unknown-store = 配置中不存在存储 '{ $store_name }'。运行 'pasejo store list' 查看已配置的存储。
error-decrypt-requires-yes-i-know = 拒绝解密:这会将每个密钥以明文形式打印到 stdout。请传递 --yes-i-know 以确认。
error-no-store-or-global = 配置中找不到存储,且未指定 --global 标志。请先运行 'pasejo store add ...' 添加一个
error-store-name-already-exists = 存储名称已存在。请使用其他名称。
error-store-path-is-directory = 不能将目录用作存储路径。请使用文件路径。
error-cannot-create-store-path = 无法创建存储路径。请检查路径并重试。
error-cannot-get-store-parent = 无法获取存储路径的父目录。请检查路径并重试。
error-cannot-identify-store = 无法识别存储。设置默认存储、使用 --store 指定存储,或使用 --global 全局设置身份。
error-identity-file-already-added = '--file <FILE>' 的值 '{ $file }' 无效：该文件已添加为身份
error-identity-file-not-known = '--file <FILE>' 的值 '{ $file }' 无效：该文件不匹配任何已知身份
error-identity-did-you-mean = 您是指 '{ $stored }' 吗？身份路径按精确匹配进行比较。
error-no-identity-files-to-decrypt = 没有可用于解密的身份文件。请至少添加一个身份以完成存储初始化。
error-invalid-ssh-public-key-format = 无效的 SSH 公钥格式
error-username-empty = 用户名不能为空
error-username-contains-dotdot = 无效的用户名 '{ $username }':不能包含 '..'
error-username-invalid-character = 无效的用户名 '{ $username }':必须以 ASCII 字母或数字开头,并且只能包含 ASCII 字母、数字、'-'、'_' 和 '.'
error-no-public-key-found-in-file = 在 '{ $filename }' 找不到公钥
error-no-public-keys-for-user = { $provider } 用户 '{ $username }' 没有可添加为接收者的公开 SSH 密钥
error-no-public-key-source = 必须为公钥指定至少一个来源
error-no-qrcode-found = 在 '{ $qrcode }' 找不到 QR 码
error-failed-to-decode-qrcode = 无法解码 '{ $qrcode }' 中的 QR 码
error-qr-sandbox-failed = 无法在沙箱中运行 QR 码解码器
error-qr-sandbox-child-signal = QR 码解码器被信号 { $signal } 终止
error-qr-sandbox-not-enforced = 无法应用 QR 码解码器沙箱；运行中的内核不支持 Landlock
error-cannot-determine-store-name = 无法确定存储名称
error-cannot-parse-hook-command = 无法解析命令:{ $command }
error-empty-hook-command = 空的钩子命令:{ $command }
error-failed-to-run-hook = 无法运行钩子 { $command }
error-hook-failed-no-detail = 钩子 { $command } 失败(退出 { $exit })
error-hook-failed-with-detail = 钩子 { $command } 失败(退出 { $exit }):{ $detail }
error-cannot-determine-store-parent-path = 无法确定存储路径 { $path } 的父目录
error-store-path-not-utf8 = 无法替换标记 { $token } 中的 %p:存储路径 { $path } 不是有效的 UTF-8
error-merge-conflict-recipients = 在收件人中检测到合并冲突。请手动解决。
error-merge-conflict = 在 { $value_type }s 中检测到合并冲突。请手动解决。
error-recipient-not-found-in-store = 在存储中找不到收件人
error-cannot-remove-last-recipient = 无法从存储中移除最后一个接收者。请先添加新的接收者，再移除此接收者。
error-recipients-mix-post-quantum-and-classic = 后量子接收者 '{ $post_quantum }' 不能与传统接收者 '{ $classic }' 组合：破解传统接收者密钥的人即可解密存储。请使用 'pasejo recipient add --replace ...' 一次性替换所有接收者。
error-replacement-locks-identities-out = 存储的任何身份都无法解密为新接收者加密的存储，因此存储未被更改。请先使用 'pasejo identity add ...' 添加其中一个新接收者的身份。
error-classic-recipient-needs-allow-classic = 接收者 '{ $recipient }' 是传统接收者：任何用量子计算机破解其密钥的人都可能解密该存储。请使用后量子接收者（age1pq1...、age1tagpq1...），或使用 '--allow-classic' 接受传统存储。
error-cannot-decrypt-common-ancestor-store = 无法解密公共祖先存储
error-cannot-decrypt-current-version-store = 无法解密当前版本存储
error-cannot-decrypt-other-version-store = 无法解密其他版本存储
error-cannot-read-file = 无法读取 '{ $path }' 的文件
error-import-csv-unreadable = 该文件不是可读的 CSV 文件。
error-import-csv-missing-column = 该文件没有 { $column } 列。
error-import-csv-duplicate-column = 该文件有多个 { $column } 列。
error-import-csv-missing-password = 这些行没有密码（第 { $lines } 行）。未导入任何内容。
error-import-csv-line-break = 这些行的名称、URL、用户名或密码中含有换行符（第 { $lines } 行）。未导入任何内容。
error-import-csv-missing-name = 这些行既没有名称，也没有带主机的 URL（第 { $lines } 行）。未导入任何内容。
error-import-secrets-exist = 这些密钥已存在：{ $names }。使用 --force 覆盖它们，或使用 --skip-existing 保留它们。未导入任何内容。
error-import-bitwarden-unreadable = 该文件不是可读的 Bitwarden JSON 导出文件。
error-import-bitwarden-encrypted = 该文件是加密的 Bitwarden 导出文件。请以未加密的 JSON 格式重新导出密码库。
error-import-missing-password = 这些条目没有密码：{ $entries }。未导入任何内容。
error-import-line-break = 这些条目的名称、URL、用户名、密码或一次性密码中含有换行符：{ $entries }。未导入任何内容。
error-import-missing-name = 这些条目既没有名称，也没有带主机的 URL：{ $entries }。未导入任何内容。
error-import-invalid-otp = 这些密钥的一次性密码不是有效的 otpauth URL：{ $names }。未导入任何内容。
error-import-store-empty = '{ $path }' 中没有 { $extension } 文件。未导入任何内容。
error-import-store-cannot-decrypt = 无法解密 '{ $path }'。未导入任何内容。
error-import-store-not-text = '{ $path }' 解密后的内容不是 UTF-8 文本。未导入任何内容。
error-import-gpg-not-started = 无法运行 '{ $program }'。请安装 GnuPG，或用 --gpg 指定其程序。未导入任何内容。
error-import-gpg-failed = gpg 无法解密 '{ $path }'（退出代码 { $code }）。未导入任何内容。
error-downloading-public-key-failed = 从 { $provider } 下载公钥失败
error-download-user-not-found = { $provider } 上没有用户 '{ $username }'
error-download-rate-limited = { $provider } 限制了请求频率；请稍候再试
error-download-server-error = { $provider } 返回了错误 (HTTP { $status })
error-download-timeout = 从 { $provider } 下载公钥超时；请检查网络连接或增大 key-download-timeout-seconds
error-cannot-determine-parent-directory = 无法确定 { $path } 的父目录
error-failed-to-create-directory = 无法创建目录 { $path }
error-failed-to-write-file = 无法写入 { $path }
error-failed-to-fsync-file = 在 { $path } 上 fsync 失败
error-failed-to-rename-file = 无法将 { $from } 重命名为 { $to }
error-failed-to-create-file = 无法创建 { $path }
error-could-not-resolve-config-path = 无法解析配置的绝对路径
error-could-not-determine-config-path = 无法确定配置路径
error-could-not-resolve-store-path = 无法解析存储的绝对路径
error-could-not-create-config-dir = 无法创建配置目录
error-could-not-migrate-legacy-config = 无法迁移旧版配置文件
error-could-not-move-file = 无法移动文件
error-could-not-copy-file = 无法复制文件
error-could-not-remove-source-after-copy = 复制后无法删除源文件
error-could-not-read-configuration = 无法读取配置
error-could-not-serialize-migrated-config = 无法序列化迁移后的配置
error-could-not-store-configuration = 无法保存配置
error-could-not-load-migrated-config = 无法加载迁移后的配置
error-could-not-serialize-configuration = 无法序列化配置
error-config-not-valid-toml = { $path } 的配置文件不是有效的 TOML
error-config-invalid-integer = 选项 '{ $option }' 的值 '{ $value }' 无效：应为非负整数
error-config-invalid-boolean = 选项 '{ $option }' 的值 '{ $value }' 无效：应为 true、false、1、0、yes、no、y、n 之一
error-could-not-open-store-for-lock = 无法打开存储文件进行锁定:{ $path }
error-could-not-acquire-store-lock = 无法获取存储文件的锁:{ $path }
error-store-lock-wait-timed-out = 等待存储文件的锁超时:{ $path }
error-cannot-encrypt-store = 无法加密存储
error-failed-to-run-command = 无法运行命令 { $binary }
error-command-exited-with = 命令 { $binary } 以 { $exit } 退出
error-no-field-found = 密钥 '{ $secret_path }' 没有字段 '{ $field }'
error-no-line-found = 密钥 '{ $secret_path }' 没有第 { $line } 行
error-value-unresolved = 无法解析 '{ $name }' 的值
error-env-assignment-invalid = '{ $input }' 不是 VARIABLE=SECRET 的形式
error-env-field-assignment-invalid = '{ $input }' 不是 VARIABLE=SECRET=FIELD 的形式
error-env-variable-name-invalid = '{ $variable }' 不是有效的环境变量名。请使用字母、数字和下划线,且不要以数字开头
error-env-variable-duplicate = 环境变量 { $variable } 被赋值了多次
error-env-reference-line-and-field = { $variable } 的引用同时设置了 'line' 和 'field'
error-resolve-input-invalid = 无法从标准输入读取密钥引用
exec-value-too-short-to-redact = { $variable } 的值短于 { $length } 个字符,不会被遮盖
exec-value-short-may-match-other-output = { $variable } 的值短于 { $length } 个字符,可能与无关的输出匹配并在那里被替换
error-browser-host-requires-pipe = 浏览器主机需要来自连接的浏览器扩展的管道标准输入。请通过浏览器的原生消息传递清单运行此命令，而不是直接从终端运行。
error-browser-store-file-missing = 存储文件不存在:{ $path }
error-browser-identity-passphrase-protected = 浏览器主机无法请求加密身份的密码短语。请为此存储使用未加密或基于插件的身份。
prompt-browser-host-pinentry = PIN 或密码短语
prompt-passkey-verify-sign-in = 使用通行密钥“{ $name }”登录 { $rp_id }
prompt-passkey-verify-create = 为 { $rp_id } 创建通行密钥
error-browser-message-too-large = { $length } 字节的消息超出了 { $limit } 字节的原生消息限制
error-browser-response-too-large = { $length } 字节的响应超出了 { $limit } 字节的原生消息限制
error-browser-install-manifest-no-browser = 请至少指定一个 --browser 以安装其原生消息传递清单。
error-browser-install-manifest-needs-extension-id = Chromium 系浏览器的扩展 ID 由解压扩展的公钥派生，因此浏览器 '{ $browser }' 需要 --extension-id。
error-browser-install-manifest-extension-id-multiple-browsers = --extension-id 不能与多个 --browser 一起使用，因为每个浏览器都需要各自的扩展 ID。请为每个浏览器分别运行一次命令。
error-browser-install-manifest-unsupported-os = '{ $os }' 不支持安装原生消息传递清单。
error-browser-install-manifest-registry-failed = 无法写入本地消息注册表项 '{ $key }'
error-browser-install-manifest-no-home-dir = 无法确定用户的主目录。
error-browser-install-manifest-no-data-dir = 无法确定用户的数据目录。
error-browser-install-manifest-no-current-exe = 无法确定正在运行的 pasejo 二进制文件的路径。
browser-install-manifest-written = 已将 '{ $browser }' 的原生消息传递清单写入 '{ $path }'
browser-install-manifest-print-wrapper-note = 注意：打印的清单引用了位于 '{ $path }' 的包装脚本，但此命令并未安装它。请改用 --binary 引用现有的可执行文件。
error-browser-install-manifest-invalid-env = --env 条目 '{ $entry }' 不是 KEY=VALUE 形式。
error-browser-install-manifest-invalid-env-name = --env 名称 '{ $name }' 不是有效的 POSIX 环境变量名（必须以字母或下划线开头，且仅包含字母、数字和下划线）。
error-browser-install-manifest-invalid-env-value-windows = 无法将 '{ $name }' 的 --env 值写入 Windows 包装脚本：它包含双引号或换行符。
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' 不是 { $browser } 的有效原生消息主机名：它必须由以点分隔的字母、数字和下划线部分组成，除 firefox 外的所有浏览器都必须使用小写。
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' 不是有效的扩展 ID：只能包含 ASCII 字母、数字、'@'、'.'、'_'、'-' 和花括号。
error-provider-requires-pipe = pasejo provider 通过标准输入和标准输出与 secretspec 通信，由 secretspec 启动。请先运行一次 'pasejo provider register'，然后在 secretspec 中使用 pasejo:// 提供程序 URI 选择 pasejo。
error-provider-session-failed = secretspec 提供程序会话失败。
error-provider-register-invalid-scheme = '{ $scheme }' 不是有效的 secretspec 提供程序方案：必须以小写字母开头，并且只能包含小写字母、数字和 '-'。
error-provider-register-no-directory = 无法确定 secretspec 读取提供程序注册信息的目录。
error-provider-register-write-failed = 无法写入 secretspec 提供程序注册文件 { $path }
provider-register-writable-directory = 只要同组用户或其他用户可以写入 { $path }，secretspec 就会拒绝此注册；运行 'chmod go-w "{ $path }"' 即可解决。
provider-register-foreign-directory = 只要 { $path } 属于您和 root 以外的用户，secretspec 就会拒绝此注册。
provider-register-writable-executable = 只要同组用户或其他用户可以写入 { $path }，secretspec 就会拒绝启动它；运行 'chmod go-w "{ $path }"' 即可解决。
provider-registered = 已在 secretspec 中为 { $scheme }:// 提供程序 URI 注册 pasejo：{ $path }
error-identity-passphrase-needs-terminal = 此存储的所有身份都受密码短语保护，而此处无法询问密码短语。请为此存储使用未加密或基于插件的身份。
error-identity-passphrase-needs-pinentry = 此存储的所有身份都受密码短语保护。stderr 不是终端时，pasejo 通过 pinentry 询问密码短语，但未找到 pinentry。请安装 pinentry、设置 PINENTRY_PROGRAM，或在终端中运行该命令。
error-browser-release-log-lock = 无法锁定浏览器发放日志：{ $path }
error-browser-release-log-no-data-dir = 无法确定浏览器发放日志的数据目录。
error-browser-release-log-failed = 无法在浏览器发放日志中记录本次发放，因此未发送凭据。
error-browser-caller-not-allowed = 浏览器扩展 '{ $caller }' 不允许使用此 pasejo 主机。请为该扩展运行 `pasejo browser install-manifest`，或使用 --allowed-caller 添加它。
error-browser-caller-unnamed = 浏览器未指明启动此 pasejo 主机的扩展，因此无法与 --allowed-caller 进行核对。
browser-log-empty = 尚未向浏览器发放任何凭据。
browser-log-unreadable-lines = 已跳过浏览器发放日志中 { $count } 行无法读取的内容。
browser-log-header-time = 时间
browser-log-header-domain = 域名
browser-log-header-store = 存储
browser-log-header-secret = 密钥
browser-log-header-caller = 调用方
browser-log-header-kind = 类型
browser-log-kind-password = 密码
browser-log-kind-passkey = 通行密钥
browser-log-kind-passkey-prf = 通行密钥 (PRF)

## Remote stores
error-invalid-date = '{ $value }' 不是 YYYY-MM-DD 格式的日期。
error-invalid-webhook-url = '{ $value }' 不是 http 或 https URL。
error-remote-actions-failed = 部分待处理操作失败。
error-remote-bad-request = 服务器未接受该请求。
error-remote-checkpoint-key-changed = { $url } 的检查点密钥与首次登录时固定的密钥不同。服务器可能已被替换；请在再次登录前询问其运维人员。
error-remote-concurrent-change = 其他人同时修改了 '{ $name }'。请重新运行该命令，将您的更改应用到新版本。
error-remote-conflict = 服务器上有更新的版本。请重新运行该命令。
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } 中没有 PEM 证书。
        [length] { $file } 必须恰好包含两个证书：先是 YubiKey 插槽的认证，然后是插槽 f9 中 YubiKey 自身的证书。
        [foreign] { $file } 中的认证针对的不是接收者 { $recipient } 的密钥。
       *[invalid] { $file } 中的认证无法用 Yubico 的 PIV 锚点验证。
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } 不是 age-plugin-yubikey 接收者，因此没有 YubiKey 能认证它。
        [unsupported] 此 pasejo 构建时未包含 YubiKey 支持。请用 ykman 记录认证，并通过 --attestation 传入。
        [no-yubikey] 无法通过 PC/SC 连接到任何 YubiKey 来认证 { $recipient }。
        [no-slot] 已连接的 YubiKey 中没有持有 { $recipient } 密钥的。
        [refused] 持有 { $recipient } 的 YubiKey 没有认证其槽位。
        [foreign] YubiKey 认证的密钥不是接收者 { $recipient } 的密钥。
       *[invalid] YubiKey 对 { $recipient } 的认证无法通过 Yubico 的 PIV 锚点验证。
    }
error-remote-device-attestation = { $device } 不满足组织要求的认证:{ $reason ->
        [missing] 它没有提供密钥的认证。
        [invalid] 它的认证无法验证。
        [foreign] 它的认证指向的不是它自己的密钥。
        [unbound] 它的认证没有绑定其 X-Wing 密钥的 ML-KEM 部分。
        [software] 它的认证表明密钥不在安全硬件中。
       *[boot] 它启动的操作系统不被组织接受。
    }
error-remote-device-user-not-member = { $email } 不是该组织的成员。请先使用 'pasejo org role { $email } member' 添加。
error-remote-approval-no-match = 没有待批准的设备具有此批准码或指纹。
error-remote-fingerprint-mismatch = 指纹不匹配。服务器报告的是 { $expected }。
error-remote-fingerprint-not-confirmed = 指纹未被确认。
error-remote-fingerprint-required = 请通过其他渠道核对指纹 { $expected }，然后使用 --fingerprint 传入。
error-remote-forbidden = 服务器拒绝：您没有执行此操作的权限。
error-remote-invalid-id = '{ $value }' 不是有效的标识符。
error-remote-invalid-recipient = '{ $recipient }' 不是服务器可以加密到的 age 接收者。
error-remote-login-denied = 登录在浏览器中被拒绝。
error-remote-login-expired = 登录未在规定时间内获批。请重新运行 'pasejo server login'。
error-remote-needs-second-admin = 此更改需要第二位管理员的签名。
error-remote-no-data-dir = 没有可存放此设备密钥的本地数据目录。请设置 PASEJO_DATA_DIR。
error-remote-no-org = 尚未注册任何组织。请运行 'pasejo org create' 或 'pasejo org join'。
error-remote-no-recovery-recipient = 组织 { $org } 没有恢复接收者。
error-remote-no-server = 尚未注册任何服务器。请运行 'pasejo server login URL'。
error-remote-no-session = 此设备未登录。
error-remote-not-found = 服务器不认识所请求的内容。
error-remote-outdated = 该组织使用的 pasejo 比此版本更新。请升级 pasejo 以使用该组织。
error-remote-server-outdated = 此服务器版本过旧，无法安全保存存储的新密钥，因此未作任何更改。服务器的运营者需要先升级 pasejo-server。
error-remote-rotating-device = 此设备无法打开它将创建的密钥，因此未作任何更改。请使用 'pasejo server keys' 为其设置另一个密钥，或使用该存储另一位管理员的设备。
error-remote-recovery-recipient = 无法为组织的恢复接收者加密存储的密钥，因此未作任何更改。请在安装了其 age 插件的环境中运行，或使用 'pasejo org recovery set' 替换它。
error-remote-policy = 组织的策略 { $policy } 禁止此操作。
error-remote-plan-limit = 组织的套餐不允许再增加。管理员可以更改套餐。
error-remote-plan-lapsed = 组织的订阅已失效。在重新付款之前为只读，只能撤销和移除访问权限，以及逐个更新现有条目。
error-remote-plan-lapsed-limit = 组织的订阅已失效，今天更新现有条目的次数已用完。明天或重新付款后即可再次更新。
error-remote-plan-disabled = 由于订阅失效，组织已被停用。在重新付款之前，其管理员只能使用 'pasejo org plan'、'pasejo org billing'、'pasejo org export' 和 'pasejo org recover'。
error-remote-plan-not-reported = { $url } 处的服务器不提供组织的套餐信息。
error-remote-billing-no-portal = { $url } 处的服务器不提供客户门户。
error-remote-billing-no-subscription = 没有为此组织付费的订阅。
error-remote-billing-unavailable = 无法打开客户门户。请稍后重试。
remote-billing-overview = 客户门户：{ $url }
remote-billing-subscription = 订阅：{ $url }
remote-billing-payment-method = 更改付款方式：{ $url }
remote-billing-cancel = 取消订阅：{ $url }
remote-billing-notice = 这些链接无需密码即可登录支付服务商的门户，并且很快会过期。请立即打开其中一个，不要与任何人分享。
remote-plan-name = 套餐：{ $plan }
remote-plan-none = 没有套餐：服务器未对此组织设置限制。
remote-plan-unknown = 服务器的目录中没有此套餐，因此在服务器运营者更正之前无法添加任何内容。
remote-plan-phase = 状态：{ $phase ->
    [active] 有效
    [past_due] 付款逾期。续订付款失败；目前尚无任何限制。
    [lapsed] 已于 { $lapsed } 失效。组织为只读，只能撤销和移除访问权限，以及逐个更新现有条目。如不付款，将从 { $disabled } 起停用，其数据从 { $deletable } 起可能被删除。
   *[disabled] 自 { $disabled } 起停用，因为订阅已于 { $lapsed } 失效。只能导出数据和付款。数据从 { $deletable } 起可能被删除。
}
remote-plan-usage = { $what }：{ $used } / { $limit }
remote-plan-usage-unlimited = { $what }：{ $used }，无限制
remote-plan-seats = 席位
remote-plan-devices = 单人持有的最多设备数
remote-plan-stores = 存储
remote-plan-storage = 存储空间
remote-plan-at-device-limit = 已达设备上限：{ $users }
error-remote-invitation-other-org = 该邀请属于组织 { $invited }，而不是 { $org }。
error-remote-not-logged-in = 此设备未登录 { $url }。请运行 'pasejo server login { $url }'。
error-remote-org-ambiguous = 有多个组织与 '{ $org }' 匹配。请传入组织的标识符。
error-remote-org-required = 已注册多个组织。请使用 --org 选择一个。
error-remote-pending-device = 此设备正在等待组织的管理员或审批人批准。
error-remote-rate-limited = 服务器要求稍后再试。
error-remote-recipient-required = 没有全局身份可为此设备提供 age 接收者。请使用 --recipient 传入。
error-remote-rejected = 组织的成员日志拒绝了此更改。
error-remote-device-not-listed = 没有管理员将此设备列入其机器用户的清单。管理员须先列入其摘要：{ $digest }
error-remote-device-keys-refused = 组织 { $org } 拒绝新密钥，因此未在任何组织中更改密钥。
error-remote-workload-role = 此用户被记录为机器，而被记录的机器只能是成员。
error-remote-server-ambiguous = 已注册多个服务器。请指定服务器的 URL。
error-remote-server-failed = 服务器未能响应该请求。
error-remote-session-rejected = 服务器不再接受此设备的会话。请重新运行 'pasejo server login'。
error-remote-signing-key-unreadable = 无法读取位于 { $path } 的设备签名密钥。
error-remote-signing-key-outdated = 位于 { $path } 的设备签名密钥不是此 pasejo 所需的 ML-DSA-87 与 ECDSA P-384 复合密钥。请重新注册设备：先运行 'pasejo server logout --forget'，再运行 'pasejo server login'。
error-remote-checkpoint-key-outdated = 为 { $url } 固定的检查点密钥不是此 pasejo 所需的 ML-DSA-87 与 ECDSA P-384 复合密钥。请重新注册设备：先运行 'pasejo server logout --forget { $url }'，再运行 'pasejo server login { $url }'。
error-remote-device-keys-retired = 组织 { $org } 拒绝登记此设备：其签名密钥或标识符属于组织已知的设备（例如已撤销的设备），而已撤销的密钥永远不会恢复。请创建新的设备密钥：先运行 'pasejo server logout --forget { $url }'，再运行 'pasejo server login { $url }'，然后重新加入。
error-remote-store-command-not-applicable = 存储 '{ $store_name }' 是远程存储；接收者、钩子和合并不适用于它。
error-remote-store-name-taken = 名为 '{ $name }' 的存储已存在。
error-remote-store-not-created = 存储未创建，也没有留下任何内容。解决原因后，请运行：{ $command }
error-remote-store-deletion-proposed = 存储未能完成。留下的 { $store } 无法使用，删除它的提案 { $proposal } 正在等待第二位管理员。请先让其用 'pasejo org cosign' 联署：在此之前对组织的任何其他更改都会使该提案失效。删除获得联署且原因解决后，请运行：{ $command }
error-remote-store-left-over = 存储未能完成，组织中可能仍有留下的 { $store }。它不包含任何内容，重新尝试不会将其完成，并且它会计入组织套餐的存储数量。'{ $list }' 会列出它。解决原因后，请运行：{ $command }
error-remote-store-not-registered = 存储已创建，但无法在此处注册。解决原因后，请运行：{ $command }
error-remote-org-created-without-store = 组织 { $org } 已创建并已在此处注册。请勿再次运行 'pasejo org create'，否则会创建第二个组织。
error-remote-store-required = 存储 '{ $store_name }' 不是远程存储。
error-remote-team-exists = 名为 '{ $name }' 的团队已存在。
error-remote-too-large = 请求超出了服务器可接受的大小。
error-remote-unavailable = 此设备缺少该请求所需的内容。
error-remote-unknown-device = 没有此设备：{ $device }。
error-remote-unknown-org = 没有已注册的组织与 '{ $org }' 匹配。
error-remote-unknown-proposal = 没有标识符为 { $proposal } 的待处理提案。
error-remote-unknown-server = { $url } 处没有已注册的服务器。请运行 'pasejo server login { $url }'。
error-remote-unknown-store = 该组织没有存储 { $store }。
error-remote-unknown-team = 该组织没有名为 '{ $name }' 的团队。
error-remote-store-delete-needs-force = 删除存储 '{ $name }' 需要确认；未连接终端时请使用 --force。
error-remote-store-delete-not-confirmed = 存储 '{ $name }' 未被删除。
error-remote-unknown-user = 组织中没有人使用电子邮件地址 { $email }。
error-remote-unreachable = 无法连接到服务器。
error-remote-verification-failed = 服务器返回的内容无法通过验证。在其运维人员解释原因之前，请勿信任此服务器。
error-remote-workload-token-command-empty = 工作负载令牌命令 { $program } 没有输出令牌。
error-remote-workload-token-command-ended = 工作负载令牌命令 { $program } 被信号终止。
error-remote-workload-token-command-failed = 工作负载令牌命令 { $program } 失败，退出码为 { $code }。
error-remote-workload-token-command-malformed = 工作负载令牌命令“{ $command }”没有指定程序，或其引号不配对。
error-remote-workload-token-command-not-text = 工作负载令牌命令 { $program } 输出的内容不是文本。
error-remote-workload-token-command-timed-out = 工作负载令牌命令 { $program } 未在 { $seconds } 秒内完成。
error-remote-workload-token-command-unstartable = 无法启动工作负载令牌命令 { $program }。
error-remote-workload-token-sources-conflict = { $url } 的注册同时指定了工作负载令牌文件和工作负载令牌命令；请删除其中之一。
error-remote-workload-token-unreadable = 无法读取位于 { $path } 的工作负载令牌。
error-remote-workload-source-required = 登录单个组织需要工作负载令牌。请传入 --workload-token 或 --workload-token-command。
error-remote-workload-refused = 服务器未接受用于此组织的令牌，也未说明原因。令牌必须带有以下受众：{ $audience }
error-remote-workload-unbound = 组织没有将任何机器绑定到此工作负载。管理员可用 'pasejo org workload bind' 进行绑定。
error-remote-workload-origin = { $url } 不是像 https://pasejo.example 那样的服务器源。
error-remote-workload-account = 此机器在 { $url } 上登录的是单个组织，这种会话无法访问账户。该命令需要在其他设备上运行。
error-remote-workload-invitation = 通过 SPIFFE ID 登录的机器已经是成员，不使用邀请。请去掉 --invitation。
error-remote-workload-org-unlisted = 此机器不登录组织 { $org }。请运行 'pasejo server login { $url } --org { $org }'。
error-remote-workload-not-signed-in = 此设备未登录 { $url }。请运行 'pasejo server login { $url } --org { $org }'。
error-remote-workload-org-required = 此机器登录 { $url } 上的多个组织。请用 --org 指定一个。
error-remote-public-origin-needs-org = --public-origin 仅适用于登录组织的机器。请同时传入 --org。
error-remote-untrusted-domain = 组织不信任域 { $domain }。请先运行 'pasejo org workload trust { $domain }'。
error-remote-spiffe-id-in-use = 此 SPIFFE ID 已绑定到另一台机器。请先解除绑定。
error-remote-invalid-trust-domain = “{ $domain }”不是 SPIFFE 信任域：应为 1 到 255 个小写字母、数字、点、连字符和下划线，不带 spiffe://。
error-remote-invalid-spiffe-id = “{ $id }”不是工作负载的 SPIFFE ID，例如 spiffe://example.org/ci。
error-remote-device-listed = 该设备已在机器的清单中：{ $digest }
error-remote-device-digest-revoked = 具有此摘要的设备已被吊销，其密钥不会恢复：{ $digest }
error-remote-not-workload = 此用户未被记录为机器。
error-remote-unknown-fingerprint = “{ $fingerprint }”与此机器的任何已启用或待批准设备都不匹配。在设备申请注册之前，请使用该设备上 'pasejo server status' 输出的 64 位摘要。
error-remote-user-ambiguous = 有多个用户名为“{ $name }”。请改为传入以下标识符之一：{ $ids }
error-remote-unknown-machine = 组织中没有机器“{ $name }”。请用 'pasejo org workload create' 创建，并以 machine:NAME 或其标识符指定。
error-remote-machine-not-member = { $machine } 还不是组织的成员。请先用其名称运行 'pasejo org workload create'。
error-remote-machine-name-empty = 机器名称为空。
error-remote-machines-not-offered = 位于 { $url } 的服务器不提供组织的机器用户。
error-remote-spiffe-id-unbound = 组织没有将任何机器绑定到 { $id }。
error-remote-trust-not-confirmed = 未做任何更改。
error-remote-trust-needs-yes = 这是组织关于 SPIFFE 的第一条记录。此后，任何设备上 2026.12.31 及更早版本的 pasejo 都会拒绝整个组织，且之后的记录无法撤销。请先更新设备，然后传入 --yes。
error-remote-wrong-object-kind = 条目 '{ $name }' 包含意外类型的数据。
prompt-remote-confirm-fingerprint = { $code ->
        [none] 指纹 { $fingerprint } 是否与另一方显示的一致？
       *[other] 指纹 { $fingerprint }（批准码 { $code }）是否与另一方显示的一致？
    }
prompt-remote-delete-store = 要在服务器上为所有设备删除存储 '{ $name }' 吗？
remote-action-approve-device = 批准 { $user } 的设备 '{ $label }'（指纹 { $fingerprint }）
remote-action-cosign-checkpoint = 联署审计检查点 { $seq }
remote-action-join-member = 将 { $user } 添加为成员
remote-action-remove-member = 将 { $user } 移出组织
remote-action-revoke-grant = 撤销 { $principal } 对存储 { $store } 的授权
remote-action-rotate-epoch = 轮换存储 { $store } 的密钥
remote-action-replace-device = { $reason ->
        [attestation-age] 替换 { $user } 的设备 { $device },其加入时间已超过 attestation_max_age_seconds 策略允许的期限
       *[key-protection] 替换 { $user } 的设备 { $device },其密钥保护未达到 key_protection 策略
    }
remote-action-sync-team = 更新团队 { $team } 的成员
remote-action-wrap-keys = 向 { $count } 台设备提供存储 { $store } 的密钥
remote-device-state-active = 已启用
remote-device-state-pending = 待批准
remote-action-done = 已完成：{ $action }
remote-action-skipped = 已跳过：{ $action }（{ $reason }）
remote-action-unlisted-device = 没有管理员将摘要为 { $digest } 的设备列入其机器用户的清单
remote-action-failed = 失败：{ $action }：{ $error }
remote-action-pending = 待处理：{ $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (账户 { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }：设备 { $device }（{ $label }），指纹 { $fingerprint }，{ $session ->
    [yes] 已登录
   *[other] 未登录
}
remote-status-account = 通行密钥和恢复码：{ $url }
remote-status-org = - 组织 { $name }（{ $org }），指纹 { $fingerprint }
remote-audit-verified = 已验证 { $events } 条审计事件和 { $checkpoints } 个检查点。
remote-audit-anchored = 截至事件 { $seq } 的链包含在审计树头 { $tree } 中。
remote-audit-not-anchored = 服务器尚未签署包含此链的审计树头。
remote-change-proposed = 更改 { $kind } 需要第二位管理员。提案 { $proposal } 正在等待 'pasejo org cosign'。
remote-change-recorded = 已在成员日志中记录 { $kind }。
prompt-remote-trust-older-releases = 这是组织关于 SPIFFE 的第一条记录。此后，任何设备上 2026.12.31 及更早版本的 pasejo 都会拒绝整个组织，且之后的记录无法撤销。要继续吗？
remote-workload-audience = 令牌的受众：{ $audience }
remote-device-digest = 此设备的摘要：{ $digest }
remote-device-fingerprint = 此设备的指纹：{ $fingerprint }
remote-status-workload = - 登录组织 { $org }：{ $session ->
    [yes] 已登录
   *[other] 未登录
}
remote-no-second-admin = 此更改需要第二位管理员的签名，而没有其他管理员拥有可签名的设备。
remote-drops-workload = 移除 { $machine } 也会移除其包含 SPIFFE ID 和设备清单的记录。如果它再次加入，将是普通用户。
remote-distrust-unbinds = { $machine } 将失去与 { $id } 的绑定。
remote-machine-created = 机器用户 { $machine } 的标识符是 { $id }。
remote-machine-is-member = { $machine } 已经是成员。
remote-workload-unchanged = 成员日志中已是如此；未做任何更改。
remote-change-waiting = 相同的更改 { $kind } 已被提议。提案 { $proposal } 正在等待 'pasejo org cosign'。
remote-no-workloads = 组织不信任任何 SPIFFE 域，也没有记录任何机器。
remote-trusted-domain-line = 受信任的域 { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = 未绑定
remote-workload-device-line = - 设备 { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = 此设备在 { $org } 中已启用。
remote-device-pending = 此设备正在 { $org } 中等待批准。请将其标识符 { $device } 和指纹 { $fingerprint } 提供给管理员或审批人。
remote-device-approval-code = 此设备的批准码为 { $code }。请在您的另一台设备上使用 'pasejo org approve --fingerprint { $code }' 批准它，或将此码提供给管理员或审批人。
remote-enrollment-refused = 已拒绝待批准的设备 { $device }。
remote-own-device-pending = 您的设备 '{ $label }' 自 { $requested } 起在 { $org } 中等待批准。如果它显示批准码 { $code }，请使用 'pasejo org approve --org { $id } --fingerprint { $code }' 批准它。如果它不是您的设备，则有他人以您的身份登录：请使用 'pasejo org refuse --org { $id } { $device }' 拒绝它。
remote-own-device-pending-automatic = 您的设备 '{ $label }'（批准码 { $code }）于 { $requested } 请求加入 { $org }。由于组织自动批准设备，它将在无人比较其指纹的情况下被批准。如果它不是您的设备，则有他人以您的身份登录：请使用 'pasejo org refuse --org { $id } { $device }' 拒绝它。
remote-own-devices-more = 您还有 { $count } 台设备在 { $org } 中等待批准。请使用 'pasejo org devices --org { $id }' 列出它们。
remote-own-devices-unchecked = 无法查询待批准的设备：{ $error }
remote-logged-in = 已以 { $user } 身份登录 { $url }。
remote-next-create-with-store = 您在此服务器上还不属于任何组织。要创建自己的组织及其第一个存储，请运行：{ $command }
remote-next-change-keys = 此服务器只接受具有后量子密钥的设备，而此设备的密钥是传统密钥。在创建或加入组织之前，请为此设备设置后量子身份的接收者。为此，请运行：{ $command }
remote-next-create = 您在此服务器上还不属于任何组织。要创建自己的组织，请运行：{ $command }
remote-next-buy = 您在此服务器上还不属于任何组织。您可以在控制台中购买一个：{ $url }
remote-next-request-access = 此服务器上的组织需受邀创建。请在控制台中申请抢先体验：{ $url }
remote-next-request-again = 您的抢先体验申请被拒绝了。您可以在控制台中再次申请：{ $url }
remote-next-request-pending = 您的抢先体验申请正在等待服务器运营者处理。获批后，请重新登录以了解如何创建您的组织。
remote-next-ask-operator = 此服务器不允许您的账户创建组织。请向其运营者申请许可，并提供您的账户：{ $account }
remote-next-join-invited = 如果有人邀请您加入其组织，请向对方索取该组织的标识符和指纹。仅当令牌尚未使用时才添加 '--invitation TOKEN'；使用令牌注册会将其用掉。请运行：{ $command }
remote-next-join = 如果有人希望您加入其组织，请向对方索取该组织的标识符和指纹，然后运行：{ $command }
remote-org-only-device = 此设备是该组织唯一的设备：如果丢失，您将无法访问该组织。要在纸上保留重新进入的途径，请运行：{ $command }
remote-logged-out = 已从 { $url } 注销。
remote-login-key-fingerprint = 仅当批准页面显示登录密钥的指纹 { $fingerprint } 时才批准。
remote-login-visit = 请在浏览器中打开 { $url } 并确认代码 { $code }。
remote-no-actions = 没有待处理的操作。
remote-no-proposals = 没有待处理的提案。
remote-no-servers = 尚未注册任何服务器。
remote-no-stores = 该组织没有此设备可见的存储。
remote-no-teams = 该组织没有团队。
remote-org-created = 已创建组织 { $name }，标识符为 { $org }，指纹为 { $fingerprint }。
remote-rotation-access-continues = { $user } 仍可访问该存储。
remote-rotation-nothing = { $user } 获取的内容中没有仍需轮换的条目。
remote-settings-unchanged = 设置已经是这些值。
remote-recovery-unchanged = 这已经是组织的恢复接收者。
remote-automatic-approval-warning = 启用自动批准后，`pasejo org actions --run` 会添加组织成员注册的每台设备，而无人比较其指纹。被攻破的服务器或身份提供商随后可以注册自己的设备并获得存储密钥。请定期检查 `pasejo org devices`。
remote-offline-reads-warning = 允许离线读取后，设备可以保留机密的副本并在没有服务器的情况下读取。这种读取只有在设备重新连接后报告时才会进入审计日志；丢失或被入侵的设备不会报告任何内容，移除成员后其设备上的副本仍会保留。仅在无网络读取比完整的审计日志更重要时才允许。
remote-audit-offline-reads-open = 自 { $from } 起允许离线读取。从离线副本进行的读取仅在设备已报告的范围内显示在此日志中。
remote-audit-offline-reads-closed = 从 { $from } 到 { $until } 曾允许离线读取。该期间从离线副本进行的读取仅在设备已报告的范围内显示在此日志中。
remote-device-approved-automatically = 由于组织自动批准设备，设备 '{ $label }' 在无人比较其指纹的情况下被批准。
remote-store-added = 已将远程存储 { $label } 注册为 '{ $name }'。
remote-store-created = 已创建远程存储 '{ $name }'，标识符为 { $store }。
remote-store-deleted = 已删除远程存储 '{ $name }' 并移除其注册。
remote-store-migrated = 已将 '{ $name }' 的 { $count } 个条目复制到服务器。该存储现在指向远程副本；文件 { $path } 未更改。
remote-store-recovered = 已将 { $label } 的 { $count } 个条目恢复到 { $path }。
remote-store-rekeyed = 已使用当前密钥重写 { $count } 个条目。
remote-pq-wrappings-classic-devices = { $count } 台活动设备使用经典接收者，在用 'pasejo server keys --recipient age1pq1...' 更换密钥之前不会收到存储密钥。
remote-classic-key-exchange = 服务器 '{ $server }' 协商了经典密钥交换 { $group }：记录该连接的人可以用量子计算机解密它。请其运营者提供 X25519MLKEM768，或使用 'pasejo config set require-post-quantum-tls true' 拒绝此类连接。
remote-store-has-classic-wrappings = 服务器仍保存着远程存储 '{ $store_name }' 的密钥包装，经典密钥即可打开：用量子计算机破解该密钥的人可能解密此存储。请用 'pasejo store purge' 删除它们。
remote-store-purged = 已删除存储 '{ $store_name }' 的 { $wrappings } 个经典包装和 { $objects } 个对象版本。
remote-device-keys-changed = 此设备在组织 '{ $org }' 中的存储密钥现在发往新的接收者；它曾持有密钥的存储将在其待处理操作运行后获得新密钥。
remote-recovery-recipient-label = 恢复接收者
error-remote-purge-classic-devices = 存储 '{ $store_name }' 仍为经典接收者包装其密钥：{ $devices }。在清除此存储之前，这些设备需用 'pasejo server keys' 更换密钥，或组织用 'pasejo org settings --pq-wrappings true' 要求后量子包装。
error-remote-classic-recipient = 组织要求后量子包装：请使用后量子接收者（age1pq1...、age1tagpq1...）。
error-classic-device-recipient-needs-allow-classic = 接收者 '{ $recipient }' 是传统接收者：任何用量子计算机破解其密钥的人都可能解密此设备收到的每个存储密钥。请使用后量子身份或接收者（age1pq1...、age1tagpq1...），或使用 '--allow-classic' 接受传统设备。
error-classic-recovery-recipient-needs-allow-classic = 恢复接收者 '{ $recipient }' 是传统接收者：任何用量子计算机破解其密钥的人都可能解密该组织的每个存储。请使用后量子接收者（age1pq1...、age1tagpq1...），或使用 '--allow-classic' 接受传统恢复接收者。
error-founder-classic-recipient-needs-pq-wrappings-false = 此设备的接收者 '{ $recipient }' 是传统接收者，而新组织只接受后量子设备。请用 'pasejo server keys --recipient age1pq1...' 更改此设备的密钥，或用 '--pq-wrappings false' 创建一个接受传统密钥的组织。
remote-org-classic-keys = 组织 '{ $org }' 仍向设备或其恢复接收者的 { $count } 个传统密钥提供存储密钥：用量子计算机破解其中之一的人可能解密它收到的存储。请用 'pasejo server keys --recipient age1pq1...' 迁移设备，用 'pasejo org recovery set age1pq1...' 迁移恢复接收者，然后用 'pasejo org settings --pq-wrappings true' 要求后量子包装，并用 'pasejo store purge' 删除旧包装。
remote-org-admits-classic-keys = 组织 '{ $org }' 仍接受使用传统密钥的设备和恢复接收者。请用 'pasejo org settings --pq-wrappings true' 要求后量子包装。
error-org-export-output-exists = { $path } 已存在。传入 --force 以替换它。
error-org-export-admin-only = 只有组织 { $org } 的管理员才能导出它。
error-org-export-download-failed = 从服务器读取归档失败。
error-org-export-not-an-archive = 服务器返回的内容不是 pasejo 组织归档。
error-org-export-key-mismatch = 归档中的服务器密钥与为 { $url } 固定的密钥不同。
org-exported = 已将组织 { $org } 导出到 { $path }。'pasejo-server import' 需要下面打印的源密钥。

## Remote administration
error-remote-emergency-unregistered = 紧急登录需要已在 { $url } 注册的设备。
error-remote-unknown-review = 没有标识符为 { $review } 的访问审查。
error-remote-not-under-review = { $principal } 在审查 { $review } 中没有授权。
remote-emergency-logged-in = 已通过紧急窗口以 { $user } 身份登录 { $url }，有效期至 { $expires }。
remote-paper-device-created = 已将指纹为 { $fingerprint } 的纸质设备 { $device } 写入 { $path }，并为其封装了 { $count } 个存储的密钥。请打印该文件，离线保存，并从这台计算机上删除它。
remote-paper-device-approved = 已用纸质设备批准 { $device }，并为其封装了 { $count } 个存储的密钥。
remote-paper-device-revoked = 已用纸质设备吊销 { $device }。
remote-device-keys-waiting = { $count } 个存储尚未将其密钥交给 { $device }；请在持有这些密钥的设备上运行 'pasejo org actions --run'。
remote-device-left-out = { $device } 未收到存储的密钥： { $reason ->
        [plugin] 此处未安装其接收者的 age 插件。请在装有该插件的设备上运行 'pasejo org actions --run'。
        [classic] 其接收者是经典接收者，而要求使用后量子接收者。其所有者可使用 'pasejo server keys' 设置另一个接收者。
       *[unusable] pasejo 无法为其接收者加密。其所有者可使用 'pasejo server keys' 设置另一个接收者。
    }
remote-recovery-left-out = 组织的恢复接收者未收到存储的密钥，因此 'pasejo org recover' 无法打开此存储： { $reason ->
        [plugin] 此处未安装其 age 插件。请在装有该插件的设备上运行 'pasejo org actions --run'。
        [classic] 它是经典接收者，而要求使用后量子接收者。请使用 'pasejo org recovery set' 替换它。
       *[unusable] pasejo 无法为其加密。请使用 'pasejo org recovery set' 替换它。
    }
remote-paper-keys-not-wrapped = 存储 { $store } 的密钥未为 { $device } 封装；请在持有这些密钥的设备上运行 'pasejo org actions --run'。
remote-paper-keys-excluded = 纸质设备没有存储 { $store } 的当前密钥，因为策略 key_protection 排除纸质设备。当持有这些密钥的设备运行 'pasejo org actions --run' 时，{ $device } 会收到它们。如果没有这样的设备，管理员可用恢复身份解密该存储：'pasejo org recover'。
error-remote-paper-key-exists = { $path } 已存在；纸质密钥从不覆盖其他文件。
error-remote-paper-key-unwritable = 无法写入纸质密钥文件 { $path }。
error-remote-paper-key-unreadable = 无法读取纸质密钥文件 { $path }。
error-remote-paper-key-invalid = { $path } 不是纸质密钥文件。
error-remote-paper-requires-admin = 只有 { $org } 的管理员可以添加纸质设备。
error-remote-paper-device-inactive = 纸质设备 { $device } 在 { $org } 中未激活。
error-remote-paper-other-user = 设备 { $device } 属于其他人；纸质设备只能批准和吊销其所有者的设备。
error-remote-paper-outcome-unknown = 无法确定纸质设备 { $device } 是否已添加。{ $path } 已保留：如果 'pasejo org devices' 列出该设备，则该文件包含其密钥；否则请删除该文件。
remote-scim-token-created = 已创建 SCIM 令牌 { $id }。它仅在下方显示一次，之后无法再次显示。
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = 没有有效的 SCIM 令牌。
remote-scim-token-revoked = 已吊销 SCIM 令牌 { $id }。
remote-webhook-set = 组织的 Webhook 发送到 { $url }。
remote-webhook-secret = 请立即保存下面打印的签名密钥；它无法再次显示。
remote-webhook-line = { $url }  创建于 { $created }  密钥生成于 { $rotated }
remote-no-webhook = 该组织没有 Webhook。
remote-webhook-removed = 已移除组织的 Webhook；不会再向其发送事件。
remote-webhook-rotated = 已生成新的签名密钥，并在下方仅打印一次；之前的密钥不再为投递签名。
remote-invitation-created = 已创建邀请 { $id }，有效期至 { $expires }。其令牌仅在下方显示一次，之后无法再次显示。
remote-invitation-usage = 请将令牌连同指纹 { $fingerprint } 一起转交。已有账户的人打开 { $url }/console/#invitation=TOKEN 或运行：pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN 。新用户在 { $url }/auth/signup?invitation=TOKEN 注册（这会用掉令牌），之后在 { $url }/console/ 的控制台中打开组织或运行：pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = 没有邀请。
remote-invitation-revoked = 已撤销邀请 { $id }。
remote-invitation-open = 有效
remote-invitation-used = 已使用
remote-invitation-revoked-state = 已撤销
remote-invitation-expired = 已过期
remote-invitation-redeemed = 已使用加入 { $org } 的邀请；管理员会将你添加为成员。
remote-review-opened = 已为存储 { $store } 开启访问审查 { $review }，截止日期 { $due }。
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = 进行中
remote-review-state-complete = 已完成
remote-review-decision-keep = 保留
remote-review-decision-revoke = 撤销
remote-review-decision-pending = 待定
remote-no-reviews = 没有访问审查。
remote-review-decided = 已在审查 { $review } 中为 { $principal } 记录“{ $decision }”。
remote-review-revokes-pending = 撤销决定在组织或存储的管理员运行 'pasejo org actions --run' 后生效。

error-policy-device-file = 无法读取设备策略 { $path }。
error-policy-unsupported = { $org } 使用了此 pasejo 不认识的策略 { $policy }。请升级 pasejo 以再次读取 { $org } 的机密。
error-policy-min-client-version = { $org } 要求 pasejo { $version } 或更高版本，而当前为 pasejo { $current }。请升级 pasejo。
error-policy-key-protection-hardware = { $org } 要求身份保存在硬件密钥上，而此设备的身份并非如此。
error-policy-key-protection-verified = { $org } 要求身份受口令或硬件密钥保护，而此设备的身份是未受保护的文件。
error-policy-unlock-max-seconds = { $org } 最多允许解锁 { $seconds } 秒。
error-policy-device-approval = { $org } 要求在批准设备前比对其指纹。
error-policy-clipboard-allowed = { $org } 不允许将机密复制到剪贴板。
error-policy-export-allowed = { $org } 不允许导出或解密其存储库。
error-policy-file-stores-allowed = { $org } 不允许在持有其存储库的安装上使用文件存储库。
error-policy-stdout-reveal-allowed = { $org } 不允许打印机密值；请改用 `pasejo secret show --clip` 复制。
error-policy-offline-reads = { $org } 不允许机密值的离线副本。
error-policy-forbidden = { $org } 的策略 { $policy } 禁止此操作。
policy-source-organization = 管理员于 { $date } 在日志条目 { $seq } 中设置了此项。
policy-source-device = 此计算机的管理员设置了此项。
policy-source-operator = 服务器运营方设置了此项。
error-policy-assignment = { $setting } 不是 KEY=VALUE 格式。
error-policy-invalid-key = { $policy } 不是策略名称：名称由小写字母、数字和下划线组成，并以字母开头。
error-policy-invalid-value = { $value } 不是策略 { $policy } 的有效值。
error-policy-unknown-key = 此 pasejo 不认识策略 { $policy }。对于由服务器执行的策略，请传入 --server。
error-policy-repeated-key = 策略 { $policy } 被指定了多次。
policy-source-short-organization = 日志条目 { $seq }，{ $date }
policy-source-short-device = 此计算机
policy-source-short-operator = 服务器运营方
policy-source-short-default = 默认
policy-value-none = 无
policy-direction-tightened = 收紧
policy-direction-loosened = 放宽
policy-direction-unchanged = 未变
policy-direction-unknown = 无法比较
policy-show-value = { $policy } = { $value }（{ $source }）
policy-show-unsupported = { $policy }：此 pasejo 不认识该策略，因此在升级前拒绝提供机密
policy-show-server = { $policy } = { $value }（由服务器执行）
policy-history-change = 日志条目 { $seq }，{ $date }，签名者 { $signers }：
policy-history-set =   设置 { $policy } = { $value }（{ $direction }）
policy-history-unset =   取消 { $policy }（{ $direction }）
error-systemd-credential-not-a-socket = 标准输入不是已连接的 Unix 套接字。请从设置了 Accept=yes 的套接字单元运行 'pasejo systemd-credential serve'。
error-systemd-credential-output-is-connection = 标准输出或标准错误就是该连接本身，日志行会作为凭据送达单元。请在服务单元中设置 StandardOutput=journal 和 StandardError=journal。
error-systemd-credential-unsupported-os = systemd 凭据只能在 Linux 上提供。
error-systemd-credential-address-absent = 对端未绑定抽象地址，因此不是 systemd 在加载凭据。
error-systemd-credential-address-malformed = 对端的地址 '{ $address }' 不是 systemd 加载凭据时绑定的地址。
error-systemd-credential-peer-unverifiable = 无法验证对端进程运行在哪个单元中。
error-systemd-credential-peer-user = 对端以用户 { $peer } 而不是用户 { $own } 运行。
error-systemd-credential-cgroup-not-a-unit = 对端的控制组 '{ $cgroup }' 不是此用户服务管理器的单元。
error-systemd-credential-cgroup-mismatch = 对端请求 { $unit } 的凭据，却运行在控制组 '{ $cgroup }' 中。
error-systemd-credential-not-allowed = { $unit } 的凭据 '{ $credential }' 不在允许列表中。
error-systemd-credential-ambiguous = 允许列表多次列出了 { $unit } 的凭据 '{ $credential }'。
error-systemd-credential-remote-store = 存储 '{ $store }' 位于服务器上；systemd 凭据只从文件存储提供。
error-systemd-credential-identity-passphrase-protected = 没有人能为 systemd 凭据输入加密身份的口令。请为此存储使用未加密或基于插件的身份。
error-systemd-credential-write-failed = 无法将凭据 '{ $credential }' 发送给 { $unit }。
error-systemd-credential-empty-secret = { $unit } 的凭据 '{ $credential }' 的密钥为空，单元无法区分空凭据和缺失的凭据。
systemd-credential-released = 已将凭据 '{ $credential }' 发送给 { $unit }。

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = 已删除通行密钥 '{ $name }'。在你于依赖方账户中删除它之前，依赖方仍会接受它。
prompt-remove-passkey = 删除该通行密钥？
error-no-passkey-found = 在 '{ $name }' 未找到通行密钥
error-not-allowed-to-remove-passkey = 不允许删除 '{ $name }' 的通行密钥
passkey-setting-allowed = 此存储接受通行密钥。
passkey-setting-allowed-prf = 每位读者还会从通行密钥得到相同的 PRF 结果，因此网站用这种通行密钥加密的数据，每位读者都能打开。
passkey-setting-refused = 此存储拒绝新的通行密钥。
passkey-setting-default-accepts = 此存储没有通行密钥设置，在只有一个人读取时接受通行密钥。
passkey-setting-default-refuses = 此存储没有通行密钥设置，因为有多人读取而拒绝通行密钥。
error-passkeys-refused = 此存储拒绝通行密钥，因此未写入任何内容：{ $names }。存储中的通行密钥是每位读者都持有的凭据；仅当每位读者都可以持有它时才运行 'pasejo passkey setting allow'。
passkey-shared-warning = 警告：多人读取此存储，每人都能用这些通行密钥登录：{ $names }。移除读者无法收回通行密钥；只有在依赖方注册新的通行密钥并在那里删除旧的才行。每位读者还会从通行密钥得到相同的 PRF 结果，因此网站用这种通行密钥加密的数据，每位读者都能打开。
error-invalid-passkey = 通行密钥 '{ $name }' 不可用：{ $reason ->
    [rp-id] 其依赖方不是域名。
    [credential-id] 其凭据 ID 不是 1 到 1023 字节的 base64url。
    [user-handle] 其用户句柄不是 1 到 64 字节的 base64url。
    [user-name] 用户名包含控制字符或超过 1024 个字符。
    [algorithm] 其算法不是 ML-DSA-87、ML-DSA-65、ES256 或 EdDSA 中的任何一种。
    [prf] PRF 密钥不是 32 字节的 base64url。
   *[key] 其密钥不是该算法的私钥。
}
error-store-format = 此存储使用的格式此版本的 pasejo 无法识别，或其内容与格式矛盾。请更新 pasejo。
import-bitwarden-unreadable-passkeys = 警告：这些登录项在导入时未带通行密钥，因为它们不是单个 ES256 通行密钥：{ $names }
export-passkeys-not-requested = 这些通行密钥不在导出中；传入 --passkeys 可连同私钥一起导出：{ $names }
export-passkeys-unsupported = 警告：Bitwarden 只存储 ES256 通行密钥，因此这些不在导出中：{ $names }
export-passkeys-prf-omitted = 警告：Bitwarden 不存储 PRF 密钥，因此这些通行密钥导出时未带 PRF 密钥：{ $names }。网站用其中某个加密的数据无法用导出的副本打开。
export-passkeys-warning = 警告：导出包含 { $count } 个通行密钥的私钥。任何持有它的人都能用它们登录。
export-google-csv-passkeys-omitted = 警告：Google 的 CSV 格式没有通行密钥，因此这些不在导出中：{ $names }
remote-rotation-passkey = { $name }：{ $rp_id } 的通行密钥。请在那里注册新的通行密钥并删除这个；pasejo 无法收回它。

## Secret Service
error-secret-service-no-collections = 没有任何存储导出到 Secret Service。请在配置的 [[secret_service.collections]] 下列出要导出的存储，并在 [secret_service] 表中将其中一个指定为 default。
error-secret-service-no-default = [secret_service] 表没有指定默认集合。请将 default 设置为 [[secret_service.collections]] 下列出的某个存储。
error-secret-service-default-not-listed = 默认集合 '{ $store }' 未列在 [[secret_service.collections]] 下。
error-secret-service-duplicate-collection = 存储 '{ $store }' 在 [[secret_service.collections]] 下列出了不止一次。
error-secret-service-remote-store = 存储 '{ $store }' 位于服务器上。Secret Service 只导出存储文件。
error-secret-service-unsupported-platform = Secret Service 仅在 Linux 上可用。
error-secret-service-name-taken = 另一个进程拥有 org.freedesktop.secrets：{ $owner }。请停止它，或使用 --replace 启动以接管该名称。
error-secret-service-replace-refused = 另一个进程拥有 org.freedesktop.secrets，且不允许接管：{ $owner }。请停止该进程，然后重新启动 Secret Service。
secret-service-owner-unknown = 未知进程
error-secret-service-name-lost = 另一个进程接管了 org.freedesktop.secrets，因此 Secret Service 已停止。
error-secret-service-bus = 无法在 D-Bus 会话总线上提供服务。
error-secret-service-signal-handler = 无法安装在中断时停止 Secret Service 的处理程序。
error-secret-service-release-log-lock = 无法锁定 Secret Service 的发放日志：{ $path }
error-secret-service-release-log-no-data-dir = 无法确定 Secret Service 发放日志的数据目录。
error-secret-service-release-log-failed = 无法在 Secret Service 发放日志中记录此次访问，因此已拒绝。
error-secret-service-identity-passphrase-protected = Secret Service 无法询问已加密身份的密码短语。请为此存储使用未加密或基于插件的身份。
error-secret-service-current-exe = 无法确定此 pasejo 程序的路径；请指定 --binary。
error-secret-service-no-home = 无法确定用于安装 Secret Service 文件的主目录。
secret-service-serving = 正在会话总线上提供 org.freedesktop.secrets。
secret-service-unlocked = 已解锁集合 '{ $collection }'。
secret-service-unlock-failed = 无法解锁集合 '{ $collection }'：{ $reason }
secret-service-locked-requested = 已按请求锁定集合 '{ $collection }'。
secret-service-locked-idle = 集合 '{ $collection }' 闲置后已锁定。
secret-service-locked-screen-lock = 屏幕已锁定，因此已锁定集合 '{ $collection }'。
secret-service-locked-sleep = 系统进入睡眠前已锁定集合 '{ $collection }'。
secret-service-locked-shutdown = Secret Service 停止，因此已锁定集合 '{ $collection }'。
secret-service-push-failed = 存储 '{ $store }' 的推送钩子失败：{ $error }
secret-service-install-written = 已写入 '{ $path }'
secret-service-install-hint = 两个文件均未启用。D-Bus 文件会在第一个应用程序请求时启动 Secret Service；改用 'systemctl --user enable { $unit }' 则会随图形会话启动它。
secret-service-log-empty = Secret Service 尚未发放或更改任何值。
secret-service-log-unreadable-lines = 已跳过 Secret Service 发放日志中无法读取的行：{ $count }
secret-service-log-header-time = 时间
secret-service-log-header-action = 操作
secret-service-log-header-store = 存储
secret-service-log-header-secret = 密钥
secret-service-log-header-label = 标签
secret-service-log-header-process = 进程
secret-service-log-action-read = 读取
secret-service-log-action-create = 创建
secret-service-log-action-write = 写入
secret-service-log-action-delete = 删除

transfer-secret-copied = 已将密文 '{ $source_path }' 从存储 '{ $source_store }' 复制到存储 '{ $target_store }' 中的 '{ $target_path }'
transfer-secret-moved = 已将密文 '{ $source_path }' 从存储 '{ $source_store }' 移动到存储 '{ $target_store }' 中的 '{ $target_path }'
transfer-one-time-password-copied = 已将一次性密码 '{ $source_path }' 从存储 '{ $source_store }' 复制到存储 '{ $target_store }' 中的 '{ $target_path }'
transfer-one-time-password-moved = 已将一次性密码 '{ $source_path }' 从存储 '{ $source_store }' 移动到存储 '{ $target_store }' 中的 '{ $target_path }'
transfer-target-readers = 存储 '{ $target_store }' 的读取者与存储 '{ $source_store }' 不同：{ $readers }
error-transfer-same-store-file = 存储 '{ $source_store }' 和 '{ $target_store }' 使用同一个文件 '{ $path }'。要在一个存储内复制，请省略 --to-store。
error-transfer-source-kept = 已将 '{ $target_path }' 写入存储 '{ $target_store }'，但无法从存储 '{ $source_store }' 中删除 '{ $source_path }'：该条目现在同时存在于两个存储中。

docker-credential-refused = pasejo 未提供镜像仓库的登录信息；原因见标准错误输出。
docker-credential-read-only = pasejo 不保存也不删除镜像仓库的登录信息。请改用 pasejo 编辑密文。
docker-credential-failed = 无法从存储 '{ $store }' 应答镜像仓库的登录请求：{ $error }
docker-credential-several-matches = 存储 '{ $store }' 中有多个密文指定了镜像仓库 '{ $registry }'：{ $names }。请只在其中一个密文中保留该 pasejo-registry 字段。
docker-credential-needs-confirmation = 存储 '{ $store }' 中的密文 '{ $name }' 要求在填充前确认，而镜像仓库登录无法进行确认。
docker-credential-no-username = 存储 '{ $store }' 中的密文 '{ $name }' 指定了镜像仓库，但没有镜像仓库登录所需的用户名。
docker-credential-store-in-pull-hook = 存储 '{ $store }' 的拉取钩子正在请求同一存储中的镜像仓库登录信息，而该存储在钩子运行期间保持锁定。请将该登录信息保存在另一个存储中。

git-credential-store-in-pull-hook = 存储 '{ $store }' 的拉取钩子正通过 git 请求同一存储中的凭据，而该存储在钩子运行期间保持锁定。请将该远程仓库的凭据保存在另一个存储中。
git-credential-failed = 无法从存储 '{ $store }' 应答 git：{ $error }
git-credential-several-matches = 存储 '{ $store }' 中有多个密文与 '{ $host }' 匹配：{ $names }。请在远程仓库的 URL 或 credential.<url>.username 中指定用户名以选择其中一个。
git-credential-needs-confirmation = 存储 '{ $store }' 中的密文 '{ $name }' 要求在填充前确认，而 git 无法进行确认。
git-credential-unsafe-value = 存储 '{ $store }' 中的密文 '{ $name }' 的用户名或密码包含 git 无法接收的换行符或 NUL 字符。

# File-store integrity
error-store-changed = 存储 '{ $store }' 以本设备未做过的方式被更改，因此 pasejo 既不读取也不写入它：
error-store-changed-in-merge = 存储 '{ $store }' 的另一个版本以本设备未做过的方式被更改，因此合并已停止：
error-store-changed-hint = 如果你信任此更改，请运行 'pasejo store ack --store { $store }'。否则请从历史记录中恢复存储文件，例如使用 'git revert'。
error-store-unconfirmed = 存储 '{ $store }' 是从现有文件添加的，本设备上尚无人确认其接收者。请运行 'pasejo store ack --store { $store }' 进行检查。
store-changed-recipient-added = 新增接收者：{ $recipient }
store-changed-recipient-removed = 移除的接收者：{ $recipient }
store-changed-store-key-missing = 其存储密钥缺失：比本版本更旧的 pasejo 重写了该存储，或有人从头写了它
store-changed-store-key-replaced = 其存储密钥已被替换：从未读取过此存储的人写入了它，或另一台设备移除了一个接收者
store-changed-rolled-back = 它从第 { $pinned } 代回退到了第 { $found } 代
error-pin-unreadable = 无法读取存储的固定状态：{ $path }
error-pin-unwritable = 无法写入存储的固定状态：{ $path }
store-ack-recipients = 存储 '{ $store }' 加密给：
store-ack-changes = 自本设备上次查看以来，存储 '{ $store }' 已更改：
store-ack-other-version = 一次合并拒绝了存储 '{ $store }' 的另一个版本，其更改为：
prompt-store-ack = 按所示内容信任存储 '{ $store }' 吗？
store-ack-success = 已按所示内容信任存储 '{ $store }'
store-ack-nothing = 存储 '{ $store }' 与本设备上次看到的一致；无需确认
error-store-ack-declined = 存储 '{ $store }' 仍不受信任
error-store-ack-needs-yes = 没有终端时，请传入 --yes 以信任存储 '{ $store }'
store-add-unconfirmed = 存储文件已存在：使用前请用 'pasejo store ack --store { $store }' 确认其接收者
error-file-store-not-a-store = 此处没有文件存储。
error-file-store-unknown-format = 此文件存储的格式是当前 pasejo 版本无法识别的格式。请升级 pasejo。
error-file-store-format-changed = 自此设备上次打开以来，此存储的 FORMAT 文件被删除或替换。可能有人篡改了存储：请从备份或其他设备恢复该文件。
error-file-store-occupied = { $path } 已存在且不是空目录。请为存储选择其他位置。
error-file-store-missing-keys = 此设备没有该存储的密钥{ $known ->
        [yes] （密钥纪元 { $epoch }）
       *[no] { "" }
    }。请等待存储的所有文件到达。如果仍无法解决，请让授予您访问权限的人再次向此设备提供密钥。
error-file-store-genesis-mismatch = 该存储的创建者与此设备所预期的不同。在与创建者核对指纹之前，请勿使用它。
error-file-store-ambiguous-genesis = 这些文件包含多个存储的起始记录。请向创建者索取正确存储的指纹。
error-file-store-forked = 该存储的访问权限记录有 { $count } 个相互矛盾的分支。请询问最近更改访问权限的人哪个分支正确，并在该分支上继续。
error-file-store-pin-gone = 此设备上次打开存储时存在的访问权限记录条目 { $seq } 已消失。要么是其作者撤回了它，要么是有人将存储恢复到了旧状态。在按现状接受存储之前，请先询问。
error-file-store-pinned-version-gone = 此设备见过的一个存储版本已消失。可能有人将存储恢复到了旧状态：请恢复缺失的文件，或在询问其他使用者之后按现状接受存储。
error-file-store-withheld = 访问权限记录中条目 { $seq } 之前的条目缺失。请等待所有文件到达。如果仍无法解决，使用设备 { $device } 的人需要提供缺失的文件。
error-file-store-newer-log = 访问权限记录中的条目 { $seq } 由更新版本的 pasejo 写入，或位于此类条目之后，因此当前版本无法打开该存储。请升级 pasejo。
error-file-store-keys-differ = 纪元 { $epoch } 的密钥与访问权限记录所指明的不一致。请让该存储的管理员再次向此设备提供密钥。
error-file-store-not-entitled = 此设备已无法访问该存储。该存储的管理员可以重新授予访问权限。
error-file-store-read-only = { $reason ->
        [keyholder] 这些密钥只能读取该存储。要更改它，请使用拥有写入权限的人的设备。
        [names] 此设备可以读取存储中的名称，但不能读取任何值。要更改存储，请使用其他设备。
        [paper] 纸质密钥不能更改存储。请使用其他设备。
       *[role] 您可以读取此存储，但不能更改它。该存储的管理员可以授予您写入权限。
    }
error-file-store-foreign-branch = 其他人同时更改了该存储的访问权限，且两项更改相互矛盾。该存储可以读取，但在其中一项更改被撤回之前，任何人都不应写入。
error-file-store-files-missing = 该存储的文件尚未全部到达。请等待同步完成后重试。
error-file-store-rotation-due = 失去该存储访问权限的人可能仍持有其密钥，因此在密钥更换之前不会写入任何内容。以下人员可以更换密钥：{ $people }。
error-file-store-rotation-due-no-admin = 失去该存储访问权限的人可能仍持有其密钥，而该存储没有可以更换密钥的管理员。以下人员可以任命管理员：{ $people }。
error-file-store-unseen-rotation = 该存储有 { $count } 个文件属于此设备没有的密钥，因此不会写入任何内容：可能有人失去了访问权限而此设备并不知情，也可能有两位管理员同时更换了密钥。请等待所有文件到达，或让该存储的管理员向此设备提供密钥。
error-file-store-newer-release = 该存储的日志中有 { $count } 条记录由更新版本的 pasejo 写入，或位于此类记录之后，因此不会写入任何内容：当前版本无法判断谁有权访问该存储。请升级 pasejo。
error-file-store-only-waiting = 写入此存储的人已失去写入权限，且尚无人接手他们的版本。请选择要从哪个版本继续。
error-file-store-not-waiting = 所选版本并不在等待接手。请重新打开存储。
error-file-store-lookup-missing = '{ $name }' 的值尚未到达，现在写入会丢失其搜索字段。请等待同步完成后重试。
error-file-store-object-missing = '{ $name }' 的值尚未到达。请等待同步完成后重试。
error-file-store-open-again = 存储打开期间其密钥已被更换。请重新打开存储。
error-file-store-unsafe = 存储中的 { $path } 是链接或其他特殊文件。pasejo 不会跟随此类文件：请查明是谁放置的并将其删除。
error-file-store-too-many-files = 该存储包含的文件超过了 pasejo 读取的数量。其中 { $junk } 个永远不会生效，{ $unproven } 个此设备无法判断归属。请在查看后删除前者，并仅在询问所有使用该存储的人之后再删除后者。
error-file-store-outgrown = 该存储已超出当前 pasejo 版本可读取的规模。请升级 pasejo。
error-file-store-too-many-wrappings = 为此设备准备的密钥文件无法给出可用的密钥，且数量超过 pasejo 一次尝试的数量。其中 { $junk } 个永远无法给出密钥，{ $unproven } 个可能属于文件仍在途中的某人。请在查看后删除前者，并仅在无人能说明来源时删除后者，然后重试。
error-file-store-too-large = { $part } 将增长到 { $size } 字节，而存储在此处最多允许 { $limit } 字节。未写入任何内容。
error-file-store-io = 无法读取或写入存储的文件 { $path }：{ $reason }
