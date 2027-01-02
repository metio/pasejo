# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## 受信者

recipient-added = 受信者 '{ $public_key }' を追加しました
recipient-removed = 受信者 '{ $public_key }' を削除しました
recipient-does-not-exist-ignored = 受信者 '{ $public_key }' はストアに存在しません - 無視します
recipient-unsupported-key-skipped = { $provider } ユーザー '{ $username }' の種類 '{ $key_type }' の鍵をスキップします: age はこの鍵に暗号化できません

## シークレット

secret-added = '{ $secret_path }' にシークレットを追加しました
secret-edited = '{ $secret_path }' のシークレットを編集しました
secret-unchanged = '{ $secret_path }' のシークレットは変更されませんでした
secret-generated = '{ $secret_path }' にシークレットを生成しました
secret-copied = シークレットを '{ $source_path }' から '{ $target_path }' にコピーしました
secret-moved = シークレットを '{ $source_path }' から '{ $target_path }' に移動しました
secret-removed = '{ $secret_path }' のシークレットを削除しました
secret-show-as-qrcode = '{ $secret_path }' のシークレットをQRコードで表示します
secret-show-as-text = '{ $secret_path }' のシークレットをテキストで表示します
secret-copy-into-clipboard = シークレット '{ $secret_path }' をクリップボードにコピーしました — { $duration } 後に消去されます (今すぐ消去するには Ctrl-C)

## ワンタイムパスワード

one-time-password-added = '{ $password_path }' にワンタイムパスワードを追加しました
one-time-password-copied = ワンタイムパスワードを '{ $source_path }' から '{ $target_path }' にコピーしました
one-time-password-moved = ワンタイムパスワードを '{ $source_path }' から '{ $target_path }' に移動しました
one-time-password-removed = '{ $password_path }' のワンタイムパスワードを削除しました
one-time-password-show = '{ $password_path }' のワンタイムパスワードを表示します
one-time-password-copy-into-clipboard = ワンタイムパスワード '{ $password_path }' をクリップボードにコピーしました — { $duration } 後に消去されます (今すぐ消去するには Ctrl-C)

## アイデンティティ

identity-added = ファイル '{ $identity_file }' を使用するアイデンティティを追加しました
identity-removed = ファイル '{ $identity_file }' を使用するアイデンティティを削除しました
no-identities-exist-yet = ストア '{ $store_name }' にはまだアイデンティティがありません。'pasejo identity add ...' で追加してください。

## ストア

store-add-success = ストア '{ $store_name }' を '{ $store_path }' に追加しました
store-set-default = ストア '{ $store_name }' をデフォルトに設定しました
store-remove-success = ストア '{ $store_name }' を削除しました
store-remove-success-with-data = ストア '{ $store_name }' を削除し、暗号化されたデータファイルも削除しました

## フックの実行

execute-pull-hooks = ストア '{ $store_name }' のプルフックを実行しています
execute-push-hooks = ストア '{ $store_name }' のプッシュフックを実行しています
hook-run-nothing-selected = 実行するものがありません。--pull や --push を指定して実行するフックを選択してください。
export-plaintext-warning = 警告: エクスポートにはすべてのシークレットが平文で含まれます。
store-has-classic-recipients = ストア '{ $store_name }' は従来型の受信者 '{ $recipient }' 向けに暗号化されています。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。'pasejo recipient add --replace ...' でストアをポスト量子の受信者に移行してください。
export-hotp-omitted = 警告: Bitwarden は HOTP ワンタイムパスワードを保存できないため、次のものはエクスポートに含まれません: { $names }
export-orphaned-otp-omitted = 警告: 次のワンタイムパスワードには同名のシークレットがないため、エクスポートに含まれません: { $names }
export-written-to-file = エクスポートを '{ $path }' に書き込みました
export-google-csv-no-password-omitted = 警告: これらのシークレットにはパスワードがないため、エクスポートに含まれません: { $names }
export-google-csv-no-url = 警告: これらのシークレットには URL がなく、Google パスワード マネージャーはファイルのインポート時にそのような行をスキップします: { $names }
export-google-csv-otp-omitted = 警告: Google パスワード マネージャーはワンタイムパスワードを保存できないため、これらはエクスポートに含まれません: { $names }
import-finished = インポートしたシークレット: { $count }
import-skipped-existing = これらのシークレットは既に存在するため、保持しました: { $names }
import-bitwarden-not-logins = 警告: これらの項目はログインではないため、除外しました: { $names }
import-bitwarden-no-password = 警告: これらのログインにはパスワードがないため、除外しました: { $names }
import-store-nested-recipients = 警告: これらのディレクトリには独自の受信者がいますが、引き継がれていません。ストアのすべての受信者がそのシークレットを読めるようになりました: { $directories }
import-store-recipients-not-carried = 警告: ストアは pasejo サーバー上にあるため、'{ $path }' の受信者は引き継がれませんでした。

## マージ競合

merge-conflict-recipient-names = 公開鍵 '{ $public_key }' の受信者でマージ競合: 名前 '{ $first_name }' と '{ $second_name }' が異なります
merge-conflict-recipient-removed-and-renamed = 公開鍵 '{ $public_key }' の受信者でマージ競合: 一方のバージョンでは削除され、もう一方では '{ $new_name }' に名前変更されました
merge-conflict-values = '{ $secret_path }' の { $value_type } でマージ競合: 二つのバージョンで値が異なります
merge-conflict-removed-and-modified = '{ $secret_path }' の { $value_type } でマージ競合: 一方のバージョンでは削除され、もう一方では変更されました

## リスト出力 (stdout)

list-global-identity = グローバル: { $identity_file }
list-store-identity = ストア: { $identity_file }
list-store-identity-also-global = ストア: { $identity_file } (グローバルにも登録済み)
list-global-pull-hook = グローバルプル: { $command }
list-global-push-hook = グローバルプッシュ: { $command }
list-store-pull-hook = ストアプル: { $command }
list-store-push-hook = ストアプッシュ: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (デフォルト)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## クリップボード

clipboard-read-for-compare-failed = 比較のためのクリップボード読み取りに失敗: { $error }
clipboard-ctrlc-handler-install-failed = Ctrl-C ハンドラのインストールに失敗: { $error }。クリップボードは設定されたタイムアウト後にのみクリアされます。
clipboard-clear-failed = クリップボードのクリアに失敗: { $error }
clipboard-manual-clear-required = クリップボードを自動的にクリアできませんでした — 今すぐ手動でクリアしてください。
clipboard-notification-dispatch-failed = クリップボードクリア通知の表示に失敗: { $error }
clipboard-drop-clear-failed = クリーンアップ中のクリップボードのクリアに失敗: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] クリップボードをクリアしました (キャンセル)
   *[false] クリップボードをクリアしました
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] クリップボードはそのまま (他の内容がコピーされました) (キャンセル)
   *[false] クリップボードはそのまま (他の内容がコピーされました)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] クリップボードをクリア (内容を確認できませんでした) (キャンセル)
   *[false] クリップボードをクリア (内容を確認できませんでした)
  }
clipboard-notification-failed = { $cancelled ->
    [true] クリップボードのクリアに失敗しました！手動でクリアしてください。(キャンセル)
   *[false] クリップボードのクリアに失敗しました！手動でクリアしてください。
  }

## プロンプト

prompt-enter-secret = { $secret_path } のシークレットを入力:
prompt-could-not-read-secret = { $secret_path } のシークレットを読み込めませんでした
error-editor-launch-failed = エディター '{ $editor }' を起動できませんでした
error-editor-exited-unsuccessfully = エディター '{ $editor }' が正常に終了しなかったため、シークレットは変更されていません
error-editor-file-not-utf8 = 編集されたシークレットは有効な UTF-8 ではありません
error-editor-file-create-failed = '{ $path }' にエディター用の一時ファイルを作成できませんでした
editor-file-in-temp-dir = $XDG_RUNTIME_DIR も /dev/shm も利用できないため、エディターの実行中はシークレットが '{ $path }' 内のファイルに書き込まれます。このディレクトリはディスク上にある可能性があります。
editor-file-cleanup-failed = エディターの一時ファイル '{ $path }' を上書きして削除できませんでした: { $error }
error-editor-exited-with-status = エディター '{ $editor }' がステータス { $code } で終了したため、シークレットは変更されていません
error-editor-killed-by-signal = エディター '{ $editor }' がシグナル { $signal } で終了させられたため、シークレットは変更されていません
error-editor-interrupted = エディター '{ $editor }' が開いている間に pasejo が中断されたため、シークレットは変更されていません
error-editor-file-missing = エディターがシークレットを保持するファイルを削除したため、シークレットは変更されていません
error-editor-file-replaced = エディターがシークレットを保持するファイルを通常のファイルではないものに置き換えたため、シークレットは変更されていません
error-editor-file-read-failed = '{ $path }' から編集されたシークレットを読み取れませんでした
error-editor-secret-empty = 編集されたシークレットが空のため、何も保存されませんでした。シークレットを削除するには 'pasejo secret remove' を使用してください。
editor-ctrlc-handler-install-failed = Ctrl-C ハンドラのインストールに失敗: { $error }。エディターが開いている間に Ctrl-C を押すと、一時ファイルを削除せずに pasejo が終了します。
prompt-overwrite-secret = 既存のシークレットを上書きしますか？
prompt-remove-secret = 既存のシークレットを削除しますか？
prompt-overwrite-one-time-password = 既存のワンタイムパスワードを上書きしますか？
prompt-remove-one-time-password = 既存のワンタイムパスワードを削除しますか？

## エラーメッセージ

error-cannot-get-user-confirmation = ユーザーの確認を取得できません
error-no-confirmation-from-non-terminal = 端末以外の入力からはユーザー確認を取得できません。--force を使用して確認をスキップしてください。
error-could-not-load-configuration = 設定を読み込めませんでした
error-store-does-not-exist = 名前 '{ $store_name }' のストアは設定に存在しません
error-invalid-line-number = '{ $input }' は有効な行番号ではありません
error-line-number-must-not-be-zero = 行番号は 0 にできません。最初の行には 1、最後の行には -1 を使用してください
error-invalid-count = '{ $input }' は有効な件数ではありません
error-count-must-not-be-zero = 件数は 0 にできません。最初の行をスキップするには 1 を使用してください
error-file-does-not-exist = ファイル '{ $input }' は存在しません
error-secret-already-exists = シークレットは既に { $secret_path } に存在します。上書きするには --force を使用してください。
error-secret-already-exists-overwrite-or-inplace = シークレットは既に { $secret_path } に存在します。完全に上書きするには --force、最初の行のみを変更するには --inplace を使用してください。
error-password-length-zero = パスワードの長さを 0 にすることはできません
error-password-length-too-short = パスワードの長さが必要な文字の種類に対して短すぎます
error-password-no-character-kinds = 少なくとも 1 種類の文字を有効にする必要があります
error-password-generation-failed = パスワードを生成できません: { $reason }
error-no-secret-found = '{ $secret_path }' にシークレットが見つかりません
error-not-allowed-to-remove-secret = { $secret_path } のシークレットの削除は許可されていません。上書きするには --force を使用してください。
error-secret-does-not-exist-for-edit = { $secret_path } にシークレットが存在しません。作成するには 'pasejo secret add' を使用してください。
error-one-time-password-already-exists = ワンタイムパスワードは既に { $password_path } に存在します。上書きするには --force を使用してください。
error-not-allowed-to-remove-one-time-password = { $password_path } のワンタイムパスワードの削除は許可されていません。上書きするには --force を使用してください。
error-no-one-time-password-found = '{ $password_path }' にワンタイムパスワードが見つかりません
error-invalid-one-time-password-secret = ワンタイムパスワードのシークレットは空でない base32 文字列 (英字 A-Z と数字 2-7) である必要があります
error-invalid-otpauth-url = otpauth URL が有効なワンタイムパスワードを表していません
error-hotp-counter-exhausted = HOTP カウンターが最大値に達したため、これ以上進められません
error-no-store-in-configuration = 設定にストアが見つかりません。最初に 'pasejo store add ...' を実行して追加してください
error-unknown-store = ストア '{ $store_name }' は設定に存在しません。'pasejo store list' を実行して設定済みのストアを確認してください。
error-decrypt-requires-yes-i-know = 復号を拒否しました: すべてのシークレットが平文で stdout に出力されます。確認のため --yes-i-know を指定してください。
error-no-store-or-global = 設定にストアが見つからず、--global フラグも指定されていません。最初に 'pasejo store add ...' を実行して追加してください
error-store-name-already-exists = ストア名は既に存在します。別の名前を使用してください。
error-store-path-is-directory = ディレクトリをストアパスとして使用できません。ファイルパスを使用してください。
error-cannot-create-store-path = ストアパスを作成できません。パスを確認してやり直してください。
error-cannot-get-store-parent = ストアパスの親ディレクトリを取得できません。パスを確認してやり直してください。
error-cannot-identify-store = ストアを識別できません。デフォルトストアを設定するか、--store でストアを指定するか、--global でアイデンティティをグローバルに設定してください。
error-identity-file-already-added = '--file <FILE>' の値 '{ $file }' は無効です: ファイルは既にアイデンティティとして追加されています
error-identity-file-not-known = '--file <FILE>' の値 '{ $file }' は無効です: ファイルは既知のアイデンティティと一致しません
error-identity-did-you-mean = '{ $stored }' のことですか？アイデンティティのパスは完全一致で比較されます。
error-no-identity-files-to-decrypt = 復号するアイデンティティファイルがありません。ストアの初期化を完了するには、少なくとも 1 つのアイデンティティを追加してください。
error-invalid-ssh-public-key-format = 無効な SSH 公開鍵形式
error-username-empty = ユーザー名は空であってはなりません
error-username-contains-dotdot = 無効なユーザー名 '{ $username }': '..' を含めてはなりません
error-username-invalid-character = 無効なユーザー名 '{ $username }': ASCII の英字または数字で始まり、ASCII の英字、数字、'-'、'_'、'.' のみを含む必要があります
error-no-public-key-found-in-file = '{ $filename }' に公開鍵が見つかりません
error-no-public-keys-for-user = { $provider } ユーザー '{ $username }' には受信者として追加できる公開 SSH 鍵がありません
error-no-public-key-source = 公開鍵のソースを少なくとも 1 つ指定する必要があります
error-no-qrcode-found = '{ $qrcode }' に QR コードが見つかりません
error-failed-to-decode-qrcode = '{ $qrcode }' の QR コードのデコードに失敗しました
error-qr-sandbox-failed = QR コードデコーダーをサンドボックス内で実行できませんでした
error-qr-sandbox-child-signal = QR コードデコーダーがシグナル { $signal } によって終了しました
error-qr-sandbox-not-enforced = QR コードデコーダーのサンドボックスを適用できませんでした。実行中のカーネルが Landlock をサポートしていません
error-cannot-determine-store-name = ストア名を特定できません
error-cannot-parse-hook-command = コマンドを解析できません: { $command }
error-empty-hook-command = 空のフックコマンド: { $command }
error-failed-to-run-hook = フック { $command } の実行に失敗しました
error-hook-failed-no-detail = フック { $command } が失敗しました (終了 { $exit })
error-hook-failed-with-detail = フック { $command } が失敗しました (終了 { $exit }): { $detail }
error-cannot-determine-store-parent-path = ストアパス { $path } の親を特定できません
error-store-path-not-utf8 = トークン { $token } の %p を置換できません: ストアパス { $path } は有効な UTF-8 ではありません
error-merge-conflict-recipients = 受信者でマージ競合が検出されました。手動で解決してください。
error-merge-conflict = { $value_type }s でマージ競合が検出されました。手動で解決してください。
error-recipient-not-found-in-store = 受信者がストアに見つかりません
error-cannot-remove-last-recipient = ストアから最後の受信者を削除できません。これを削除する前に新しい受信者を追加してください。
error-recipients-mix-post-quantum-and-classic = ポスト量子受信者 '{ $post_quantum }' は従来型の受信者 '{ $classic }' と組み合わせられません。従来型の受信者の鍵を破った者がストアを復号できてしまうためです。'pasejo recipient add --replace ...' ですべての受信者を一度に置き換えてください。
error-replacement-locks-identities-out = ストアのどのアイデンティティも、新しい受信者向けに暗号化されたストアを復号できないため、ストアは変更されていません。先に 'pasejo identity add ...' で新しい受信者のいずれかのアイデンティティを追加してください。
error-classic-recipient-needs-allow-classic = 受信者 '{ $recipient }' は従来型です。量子コンピュータでその鍵を破った者はストアを復号できる可能性があります。ポスト量子の受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型のストアを受け入れてください。
error-cannot-decrypt-common-ancestor-store = 共通祖先ストアを復号できません
error-cannot-decrypt-current-version-store = 現在のバージョンのストアを復号できません
error-cannot-decrypt-other-version-store = 他のバージョンのストアを復号できません
error-cannot-read-file = '{ $path }' のファイルを読み取れません
error-import-csv-unreadable = このファイルは読み取り可能な CSV ファイルではありません。
error-import-csv-missing-column = ファイルに { $column } 列がありません。
error-import-csv-duplicate-column = ファイルに { $column } 列が複数あります。
error-import-csv-missing-password = これらの行にはパスワードがありません (行 { $lines })。何もインポートされませんでした。
error-import-csv-line-break = これらの行の名前、URL、ユーザー名、またはパスワードに改行が含まれています (行 { $lines })。何もインポートされませんでした。
error-import-csv-missing-name = これらの行には名前もホストを含む URL もありません (行 { $lines })。何もインポートされませんでした。
error-import-secrets-exist = これらのシークレットは既に存在します: { $names }。上書きするには --force、保持するには --skip-existing を使用してください。何もインポートされませんでした。
error-import-bitwarden-unreadable = このファイルは読み取り可能な Bitwarden の JSON エクスポートではありません。
error-import-bitwarden-encrypted = このファイルは暗号化された Bitwarden のエクスポートです。保管庫を暗号化されていない JSON 形式で再度エクスポートしてください。
error-import-missing-password = これらの項目にはパスワードがありません: { $entries }。何もインポートされませんでした。
error-import-line-break = これらの項目の名前、URL、ユーザー名、パスワード、またはワンタイムパスワードに改行が含まれています: { $entries }。何もインポートされませんでした。
error-import-missing-name = これらの項目には名前もホストを含む URL もありません: { $entries }。何もインポートされませんでした。
error-import-invalid-otp = これらのシークレットのワンタイムパスワードは有効な otpauth URL ではありません: { $names }。何もインポートされませんでした。
error-import-store-empty = '{ $path }' には { $extension } ファイルがありません。何もインポートされませんでした。
error-import-store-cannot-decrypt = '{ $path }' を復号できません。何もインポートされませんでした。
error-import-store-not-text = '{ $path }' を復号した内容は UTF-8 のテキストではありません。何もインポートされませんでした。
error-import-gpg-not-started = '{ $program }' を実行できません。GnuPG をインストールするか、--gpg でそのプログラムを指定してください。何もインポートされませんでした。
error-import-gpg-failed = gpg は '{ $path }' を復号できませんでした (終了コード { $code })。何もインポートされませんでした。
error-downloading-public-key-failed = { $provider } からの公開鍵のダウンロードに失敗しました
error-download-user-not-found = { $provider } にユーザー '{ $username }' は存在しません
error-download-rate-limited = { $provider } がリクエストを制限しました。少し待ってから再試行してください
error-download-server-error = { $provider } がエラーを返しました (HTTP { $status })
error-download-timeout = { $provider } からの公開鍵のダウンロードがタイムアウトしました。接続を確認するか key-download-timeout-seconds を増やしてください
error-cannot-determine-parent-directory = { $path } の親ディレクトリを特定できません
error-failed-to-create-directory = ディレクトリ { $path } の作成に失敗しました
error-failed-to-write-file = { $path } への書き込みに失敗しました
error-failed-to-fsync-file = { $path } の fsync に失敗しました
error-failed-to-rename-file = { $from } を { $to } へリネームできませんでした
error-failed-to-create-file = { $path } の作成に失敗しました
error-could-not-resolve-config-path = 設定の絶対パスを解決できませんでした
error-could-not-determine-config-path = 設定パスを特定できませんでした
error-could-not-resolve-store-path = ストアの絶対パスを解決できませんでした
error-could-not-create-config-dir = 設定ディレクトリを作成できませんでした
error-could-not-migrate-legacy-config = レガシー設定ファイルを移行できませんでした
error-could-not-move-file = ファイルを移動できませんでした
error-could-not-copy-file = ファイルをコピーできませんでした
error-could-not-remove-source-after-copy = コピー後にソースファイルを削除できませんでした
error-could-not-read-configuration = 設定を読み取れませんでした
error-could-not-serialize-migrated-config = 移行された設定をシリアライズできませんでした
error-could-not-store-configuration = 設定を保存できませんでした
error-could-not-load-migrated-config = 移行された設定を読み込めませんでした
error-could-not-serialize-configuration = 設定をシリアライズできませんでした
error-config-not-valid-toml = { $path } の設定ファイルは有効な TOML ではありません
error-config-invalid-integer = オプション '{ $option }' の値 '{ $value }' が無効です。非負の整数を指定してください
error-config-invalid-boolean = オプション '{ $option }' の値 '{ $value }' が無効です。true, false, 1, 0, yes, no, y, n のいずれかを指定してください
error-could-not-open-store-for-lock = ロック用にストアファイルを開けませんでした: { $path }
error-could-not-acquire-store-lock = ストアファイルのロックを取得できませんでした: { $path }
error-store-lock-wait-timed-out = ストアファイルのロック待機がタイムアウトしました: { $path }
error-cannot-encrypt-store = ストアを暗号化できません
error-failed-to-run-command = コマンド { $binary } の実行に失敗しました
error-command-exited-with = コマンド { $binary } は { $exit } で終了しました
error-no-field-found = シークレット '{ $secret_path }' にフィールド '{ $field }' がありません
error-no-line-found = シークレット '{ $secret_path }' に { $line } 行目がありません
error-value-unresolved = '{ $name }' の値を解決できません
error-env-assignment-invalid = '{ $input }' は VARIABLE=SECRET の形式ではありません
error-env-field-assignment-invalid = '{ $input }' は VARIABLE=SECRET=FIELD の形式ではありません
error-env-variable-name-invalid = '{ $variable }' は有効な環境変数名ではありません。英字、数字、アンダースコアを使用し、数字で始めないでください
error-env-variable-duplicate = 環境変数 { $variable } が複数回割り当てられています
error-env-reference-line-and-field = { $variable } の参照で 'line' と 'field' の両方が設定されています
error-resolve-input-invalid = 標準入力からシークレットの参照を読み取れません
exec-value-too-short-to-redact = { $variable } の値は { $length } 文字未満のため、伏せ字にされません
exec-value-short-may-match-other-output = { $variable } の値は { $length } 文字未満のため、無関係な出力と一致してそこでも置き換えられる可能性があります
error-browser-host-requires-pipe = ブラウザホストには、接続中のブラウザ拡張機能からのパイプ標準入力が必要です。このコマンドはブラウザのネイティブメッセージングマニフェスト経由で実行してください。ターミナルから直接実行しないでください。
error-browser-store-file-missing = ストアファイルが存在しません: { $path }
error-browser-identity-passphrase-protected = ブラウザーホストは暗号化されたアイデンティティのパスフレーズを尋ねることができません。このストアには暗号化されていないアイデンティティかプラグインベースのアイデンティティを使用してください。
prompt-browser-host-pinentry = PIN またはパスフレーズ
prompt-passkey-verify-sign-in = パスキー「{ $name }」で { $rp_id } にサインイン
prompt-passkey-verify-create = { $rp_id } のパスキーを作成
error-browser-message-too-large = { $length } バイトのメッセージがネイティブメッセージングの上限 { $limit } バイトを超えています
error-browser-response-too-large = { $length } バイトの応答がネイティブメッセージングの上限 { $limit } バイトを超えています
error-browser-install-manifest-no-browser = ネイティブメッセージングマニフェストをインストールする --browser を少なくとも1つ指定してください。
error-browser-install-manifest-needs-extension-id = Chromium系ブラウザの拡張機能IDは展開された拡張機能の公開鍵から導出されるため、ブラウザ '{ $browser }' には --extension-id が必要です。
error-browser-install-manifest-extension-id-multiple-browsers = 各ブラウザには固有の拡張機能 ID が必要なため、--extension-id を複数の --browser と組み合わせることはできません。ブラウザごとにコマンドを実行してください。
error-browser-install-manifest-unsupported-os = ネイティブメッセージングマニフェストのインストールは '{ $os }' ではサポートされていません。
error-browser-install-manifest-registry-failed = ネイティブメッセージングのレジストリキー '{ $key }' を書き込めませんでした
error-browser-install-manifest-no-home-dir = ユーザーのホームディレクトリを特定できませんでした。
error-browser-install-manifest-no-data-dir = ユーザーのデータディレクトリを特定できませんでした。
error-browser-install-manifest-no-current-exe = 実行中の pasejo バイナリのパスを特定できませんでした。
browser-install-manifest-written = '{ $browser }' のネイティブメッセージングマニフェストを '{ $path }' に書き込みました
browser-install-manifest-print-wrapper-note = 注意: 出力されたマニフェストは '{ $path }' のラッパースクリプトを参照していますが、このコマンドはそれをインストールしていません。既存の実行ファイルを参照するには --binary を使用してください。
error-browser-install-manifest-invalid-env = --env エントリ '{ $entry }' は KEY=VALUE 形式ではありません。
error-browser-install-manifest-invalid-env-name = --env 名 '{ $name }' は有効な POSIX 環境変数名ではありません（先頭は英字またはアンダースコアで、英字・数字・アンダースコアのみ使用できます）。
error-browser-install-manifest-invalid-env-value-windows = '{ $name }' の --env の値は Windows ラッパーに書き込めません。二重引用符または改行が含まれています。
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }' は { $browser } の有効なネイティブメッセージングホスト名ではありません。英字・数字・アンダースコアからなる部分をドットで区切る必要があり、firefox 以外のブラウザーでは小文字でなければなりません。
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }' は有効な拡張機能IDではありません。使用できるのは ASCII 英字、数字、'@'、'.'、'_'、'-'、波括弧のみです。
error-provider-requires-pipe = pasejo provider は標準入出力で secretspec と通信し、secretspec によって起動されます。'pasejo provider register' を一度実行してから、secretspec で pasejo:// のプロバイダー URI を指定して pasejo を選択してください。
error-provider-session-failed = secretspec プロバイダーのセッションが失敗しました。
error-provider-register-invalid-scheme = '{ $scheme }' は有効な secretspec プロバイダースキームではありません。小文字の英字で始まり、小文字の英字、数字、'-' のみを含む必要があります。
error-provider-register-no-directory = secretspec がプロバイダー登録を読み込むディレクトリを特定できませんでした。
error-provider-register-write-failed = secretspec プロバイダー登録 { $path } を書き込めませんでした
provider-register-writable-directory = { $path } がグループまたは他のユーザーから書き込み可能な間、secretspec はこの登録を拒否します。'chmod go-w "{ $path }"' で修正できます。
provider-register-foreign-directory = { $path } の所有者があなたでも root でもない間、secretspec はこの登録を拒否します。
provider-register-writable-executable = { $path } がグループまたは他のユーザーから書き込み可能な間、secretspec はその起動を拒否します。'chmod go-w "{ $path }"' で修正できます。
provider-registered = { $scheme }:// プロバイダー URI 用に pasejo を secretspec に登録しました: { $path }
error-identity-passphrase-needs-terminal = このストアのすべての ID はパスフレーズで保護されており、ここではそれを尋ねることができません。このストアには暗号化されていない ID またはプラグインベースの ID を使用してください。
error-identity-passphrase-needs-pinentry = このストアのすべての ID はパスフレーズで保護されています。stderr が端末でない場合、pasejo は pinentry でパスフレーズを尋ねますが、pinentry が見つかりませんでした。pinentry をインストールするか、PINENTRY_PROGRAM を設定するか、端末でコマンドを実行してください。
error-browser-release-log-lock = ブラウザー提供ログをロックできませんでした: { $path }
error-browser-release-log-no-data-dir = ブラウザー提供ログのデータディレクトリを特定できませんでした。
error-browser-release-log-failed = ブラウザー提供ログに記録できなかったため、認証情報は送信されませんでした。
error-browser-caller-not-allowed = ブラウザ拡張機能 '{ $caller }' はこの pasejo ホストを使用できません。この拡張機能に対して `pasejo browser install-manifest` を実行するか、--allowed-caller で追加してください。
error-browser-caller-unnamed = ブラウザがこの pasejo ホストを起動した拡張機能を示さなかったため、--allowed-caller と照合できません。
browser-log-empty = ブラウザーに提供された認証情報はまだありません。
browser-log-unreadable-lines = ブラウザー提供ログの読み取れない { $count } 行をスキップしました。
browser-log-header-time = 時刻
browser-log-header-domain = ドメイン
browser-log-header-store = ストア
browser-log-header-secret = シークレット
browser-log-header-caller = 呼び出し元
browser-log-header-kind = 種類
browser-log-kind-password = パスワード
browser-log-kind-passkey = パスキー
browser-log-kind-passkey-prf = パスキー (PRF)

## Remote stores
error-invalid-date = '{ $value }' は YYYY-MM-DD 形式の日付ではありません。
error-invalid-webhook-url = '{ $value }' は http または https の URL ではありません。
error-remote-actions-failed = 保留中のアクションの一部が失敗しました。
error-remote-bad-request = サーバーはリクエストを受け付けませんでした。
error-remote-checkpoint-key-changed = { $url } のチェックポイント鍵が初回サインイン時に固定したものと異なります。サーバーが置き換えられた可能性があります。再度サインインする前に運用者に確認してください。
error-remote-concurrent-change = 他の誰かが同時に '{ $name }' を変更しました。新しいバージョンに変更を適用するにはコマンドを再実行してください。
error-remote-conflict = サーバーにより新しいバージョンがあります。コマンドを再実行してください。
error-remote-attestation-file = { $reason ->
        [unreadable] { $file } に PEM 証明書がありません。
        [length] { $file } には証明書がちょうど 2 つ必要です。YubiKey のスロットの構成証明、続いてスロット f9 にある YubiKey 自身の証明書です。
        [foreign] { $file } の構成証明は受信者 { $recipient } とは別の鍵のものです。
       *[invalid] { $file } の構成証明を Yubico の PIV アンカーで検証できません。
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient } は age-plugin-yubikey の受信者ではないため、YubiKey で構成証明できません。
        [unsupported] この pasejo は YubiKey 対応なしでビルドされています。ykman で構成証明を記録し、--attestation で渡してください。
        [no-yubikey] { $recipient } を構成証明するための YubiKey に PC/SC で接続できませんでした。
        [no-slot] 接続された YubiKey に { $recipient } の鍵を持つものはありません。
        [refused] { $recipient } を持つ YubiKey がそのスロットを構成証明しませんでした。
        [foreign] YubiKey は受信者 { $recipient } とは別の鍵を構成証明しました。
       *[invalid] YubiKey による { $recipient } の構成証明は Yubico の PIV アンカーで検証できません。
    }
error-remote-device-attestation = { $device } は組織が求める構成証明を満たしていません: { $reason ->
        [missing] 鍵の構成証明がありません。
        [invalid] 構成証明を検証できません。
        [foreign] 構成証明がデバイス自身以外の鍵を示しています。
        [unbound] 構成証明が X-Wing 鍵の ML-KEM 側を結び付けていません。
        [software] 構成証明によると鍵が安全なハードウェアにありません。
       *[boot] 組織が認めるオペレーティングシステムで起動していません。
    }
error-remote-device-user-not-member = { $email } は組織のメンバーではありません。先に 'pasejo org role { $email } member' で追加してください。
error-remote-approval-no-match = この承認コードまたはフィンガープリントを持つ承認待ちのデバイスはありません。
error-remote-fingerprint-mismatch = フィンガープリントが一致しません。サーバーの値は { $expected } です。
error-remote-fingerprint-not-confirmed = フィンガープリントが確認されませんでした。
error-remote-fingerprint-required = フィンガープリント { $expected } を別の経路で照合してから --fingerprint で指定してください。
error-remote-forbidden = サーバーが拒否しました。この操作の権限がありません。
error-remote-invalid-id = '{ $value }' は有効な識別子ではありません。
error-remote-invalid-recipient = '{ $recipient }' はサーバーが暗号化できる age 受信者ではありません。
error-remote-login-denied = ブラウザーでサインインが拒否されました。
error-remote-login-expired = サインインが時間内に承認されませんでした。'pasejo server login' を再実行してください。
error-remote-needs-second-admin = この変更には 2 人目の管理者の署名が必要です。
error-remote-no-data-dir = このデバイスの鍵を保存するローカルデータディレクトリがありません。PASEJO_DATA_DIR を設定してください。
error-remote-no-org = 組織が登録されていません。'pasejo org create' または 'pasejo org join' を実行してください。
error-remote-no-recovery-recipient = 組織 { $org } には復旧用の受信者がありません。
error-remote-no-server = サーバーが登録されていません。'pasejo server login URL' を実行してください。
error-remote-no-session = このデバイスはサインインしていません。
error-remote-not-found = サーバーは要求されたものを認識していません。
error-remote-outdated = この組織はこれより新しい pasejo を使用しています。この組織で作業するには pasejo を更新してください。
error-remote-server-outdated = このサーバーは古すぎてストアの新しい鍵を安全に保存できないため、何も変更されていません。先にサーバーの運用者が pasejo-server を更新する必要があります。
error-remote-rotating-device = このデバイスは自分が作成する鍵を開けないため、何も変更されていません。'pasejo server keys' で別の鍵を設定するか、ストアの別の管理者のデバイスを使用してください。
error-remote-recovery-recipient = 組織の復旧用受信者に対してストアの鍵を暗号化できないため、何も変更されていません。その age プラグインがインストールされている環境で実行するか、'pasejo org recovery set' で置き換えてください。
error-remote-policy = 組織のポリシー { $policy } により禁止されています。
error-remote-plan-limit = 組織のプランではこれ以上追加できません。管理者がプランを変更できます。
error-remote-plan-lapsed = 組織のサブスクリプションが失効しました。再度支払われるまで、アクセスの取り消しと削除、および既存エントリの1件ずつの更新を除いて読み取り専用です。
error-remote-plan-lapsed-limit = 組織のサブスクリプションが失効しており、本日の既存エントリの更新回数を使い切りました。明日、または再度支払われるとすぐに更新できます。
error-remote-plan-disabled = サブスクリプションが失効したため、組織は無効になっています。再び支払われるまで、管理者が使えるのは 'pasejo org plan'、'pasejo org billing'、'pasejo org export'、'pasejo org recover' だけです。
error-remote-plan-not-reported = { $url } のサーバーは組織のプランを報告しません。
error-remote-billing-no-portal = { $url } のサーバーはカスタマーポータルを開きません。
error-remote-billing-no-subscription = この組織の料金を支払っているサブスクリプションはありません。
error-remote-billing-unavailable = カスタマーポータルを開けませんでした。後でもう一度お試しください。
remote-billing-overview = カスタマーポータル: { $url }
remote-billing-subscription = サブスクリプション: { $url }
remote-billing-payment-method = 支払い方法を変更: { $url }
remote-billing-cancel = サブスクリプションを解約: { $url }
remote-billing-notice = これらのリンクはパスワードなしで決済プロバイダーのポータルにサインインし、まもなく期限切れになります。今すぐいずれかを開き、誰とも共有しないでください。
remote-plan-name = プラン: { $plan }
remote-plan-none = プランなし: サーバーはこの組織に制限を設けていません。
remote-plan-unknown = サーバーのカタログにこのプランがないため、サーバーの運営者が修正するまで何も追加できません。
remote-plan-phase = 状態: { $phase ->
    [active] 有効
    [past_due] 支払い遅延。更新の支払いに失敗しました。まだ制限はありません。
    [lapsed] { $lapsed } に失効。アクセスの取り消しと削除、および既存エントリの1件ずつの更新を除いて、組織は読み取り専用です。支払われない場合、{ $disabled } から無効になり、{ $deletable } 以降はデータが削除される可能性があります。
   *[disabled] { $disabled } から無効。サブスクリプションが { $lapsed } に失効したためです。データのエクスポートと支払いのみ可能です。{ $deletable } 以降はデータが削除される可能性があります。
}
remote-plan-usage = { $what }: { $used } / { $limit }
remote-plan-usage-unlimited = { $what }: { $used }、無制限
remote-plan-seats = シート
remote-plan-devices = 1人が持つデバイスの最大数
remote-plan-stores = ストア
remote-plan-storage = ストレージ容量
remote-plan-at-device-limit = デバイス数が上限に達したユーザー: { $users }
error-remote-invitation-other-org = この招待は組織 { $invited } 宛てで、{ $org } 宛てではありません。
error-remote-not-logged-in = このデバイスは { $url } にサインインしていません。'pasejo server login { $url }' を実行してください。
error-remote-org-ambiguous = '{ $org }' に一致する組織が複数あります。組織の識別子を指定してください。
error-remote-org-required = 複数の組織が登録されています。--org で 1 つを選んでください。
error-remote-pending-device = このデバイスは組織の管理者または承認者による承認を待っています。
error-remote-rate-limited = サーバーは再試行の前に待つよう求めています。
error-remote-recipient-required = このデバイス用の age 受信者を提供するグローバル ID がありません。--recipient で指定してください。
error-remote-rejected = 組織のメンバーシップログが変更を拒否しました。
error-remote-device-not-listed = このデバイスは、どの管理者によってもマシンユーザーの一覧に登録されていません。先に管理者がそのダイジェストを登録する必要があります: { $digest }
error-remote-device-keys-refused = 組織 { $org } が新しい鍵を拒否したため、どの組織でも鍵は変更されていません。
error-remote-workload-role = このユーザーはマシンとして記録されています。記録されたマシンはメンバーにしかなれません。
error-remote-server-ambiguous = 複数のサーバーが登録されています。サーバーの URL を指定してください。
error-remote-server-failed = サーバーはリクエストに応答できませんでした。
error-remote-session-rejected = サーバーはこのデバイスのセッションを受け付けなくなりました。'pasejo server login' を再実行してください。
error-remote-signing-key-unreadable = { $path } にあるデバイスの署名鍵を読み取れません。
error-remote-signing-key-outdated = { $path } にあるデバイスの署名鍵は、この pasejo が必要とする ML-DSA-87 と ECDSA P-384 の複合鍵ではありません。デバイスを登録し直してください: 'pasejo server logout --forget' を実行してから 'pasejo server login' を実行します。
error-remote-checkpoint-key-outdated = { $url } に固定されたチェックポイント鍵は、この pasejo が必要とする ML-DSA-87 と ECDSA P-384 の複合鍵ではありません。デバイスを登録し直してください: 'pasejo server logout --forget { $url }' を実行してから 'pasejo server login { $url }' を実行します。
error-remote-device-keys-retired = 組織 { $org } はこのデバイスの登録を拒否しました。署名鍵または識別子が、取り消されたデバイスなど、組織が既に把握しているデバイスのものであり、取り消された鍵が再び有効になることはありません。新しいデバイス鍵を作成してください: 'pasejo server logout --forget { $url }' を実行してから 'pasejo server login { $url }' を実行し、もう一度参加します。
error-remote-store-command-not-applicable = ストア '{ $store_name }' はリモートストアです。受信者、フック、マージは適用されません。
error-remote-store-name-taken = '{ $name }' という名前のストアは既に存在します。
error-remote-store-not-created = ストアは作成されず、何も残っていません。原因を解決してから、次を実行してください: { $command }
error-remote-store-deletion-proposed = ストアは完成しませんでした。残った { $store } は使用できず、これを削除する提案 { $proposal } は、2 人目の管理者を待っています。先に 'pasejo org cosign' で連署してもらってください。その前に組織に他の変更を加えると、提案は無効になります。削除が連署され、原因を解決してから、次を実行してください: { $command }
error-remote-store-left-over = ストアは完成せず、残った { $store } がまだ組織にある可能性があります。中身は空で、再試行しても完成せず、組織のプランのストア数に数えられます。'{ $list }' で一覧に表示されます。原因を解決してから、次を実行してください: { $command }
error-remote-store-not-registered = ストアは作成されましたが、ここに登録できませんでした。原因を解決してから、次を実行してください: { $command }
error-remote-org-created-without-store = 組織 { $org } は作成され、ここに登録されています。'pasejo org create' を再度実行しないでください。2 つ目の組織が作成されます。
error-remote-store-required = ストア '{ $store_name }' はリモートストアではありません。
error-remote-team-exists = '{ $name }' という名前のチームは既に存在します。
error-remote-too-large = リクエストがサーバーの受け付ける上限を超えています。
error-remote-unavailable = このデバイスにはリクエストに必要なものがありません。
error-remote-unknown-device = そのようなデバイスはありません: { $device }。
error-remote-unknown-org = '{ $org }' に一致する登録済みの組織はありません。
error-remote-unknown-proposal = 識別子 { $proposal } の未処理の提案はありません。
error-remote-unknown-server = { $url } にはサーバーが登録されていません。'pasejo server login { $url }' を実行してください。
error-remote-unknown-store = 組織にストア { $store } はありません。
error-remote-unknown-team = 組織に '{ $name }' という名前のチームはありません。
error-remote-store-delete-needs-force = ストア '{ $name }' の削除には確認が必要です。端末が接続されていない場合は --force を指定してください。
error-remote-store-delete-not-confirmed = ストア '{ $name }' は削除されませんでした。
error-remote-unknown-user = 組織内にメールアドレス { $email } を使う人はいません。
error-remote-unreachable = サーバーに接続できません。
error-remote-verification-failed = サーバーが返した内容を検証できません。運用者が理由を説明するまで、このサーバーを信頼しないでください。
error-remote-workload-token-command-empty = ワークロードトークンコマンド { $program } はトークンを出力しませんでした。
error-remote-workload-token-command-ended = ワークロードトークンコマンド { $program } はシグナルによって終了しました。
error-remote-workload-token-command-failed = ワークロードトークンコマンド { $program } は終了コード { $code } で失敗しました。
error-remote-workload-token-command-malformed = ワークロードトークンコマンド '{ $command }' にはプログラムが指定されていないか、引用符の対応が取れていません。
error-remote-workload-token-command-not-text = ワークロードトークンコマンド { $program } はテキストではないものを出力しました。
error-remote-workload-token-command-timed-out = ワークロードトークンコマンド { $program } は { $seconds } 秒以内に終了しませんでした。
error-remote-workload-token-command-unstartable = ワークロードトークンコマンド { $program } を起動できません。
error-remote-workload-token-sources-conflict = { $url } の登録にはワークロードトークンファイルとワークロードトークンコマンドの両方が指定されています。どちらか一方を削除してください。
error-remote-workload-token-unreadable = { $path } にあるワークロードトークンを読み取れません。
error-remote-workload-source-required = 1 つの組織にサインインするにはワークロードトークンが必要です。--workload-token または --workload-token-command を指定してください。
error-remote-workload-refused = サーバーはこの組織へのトークンを受け入れず、その理由を示していません。トークンには次のオーディエンスが必要です: { $audience }
error-remote-workload-unbound = 組織はこのワークロードにどのマシンも結び付けていません。管理者が 'pasejo org workload bind' で結び付けます。
error-remote-workload-origin = { $url } は https://pasejo.example のようなサーバーのオリジンを示していません。
error-remote-workload-account = このマシンは { $url } の個々の組織にサインインしており、そのセッションはアカウントには届きません。このコマンドには別のデバイスが必要です。
error-remote-workload-invitation = SPIFFE ID でサインインするマシンは既にメンバーであり、招待を使用しません。--invitation を省略してください。
error-remote-workload-org-unlisted = このマシンは組織 { $org } にサインインしません。'pasejo server login { $url } --org { $org }' を実行してください。
error-remote-workload-not-signed-in = このデバイスは { $url } にサインインしていません。'pasejo server login { $url } --org { $org }' を実行してください。
error-remote-workload-org-required = このマシンは { $url } の複数の組織にサインインします。--org で 1 つを指定してください。
error-remote-public-origin-needs-org = --public-origin は組織にサインインするマシンにのみ適用されます。--org も指定してください。
error-remote-untrusted-domain = 組織はドメイン { $domain } を信頼していません。先に 'pasejo org workload trust { $domain }' を実行してください。
error-remote-spiffe-id-in-use = この SPIFFE ID は別のマシンに結び付けられています。先にその結び付けを解除してください。
error-remote-invalid-trust-domain = '{ $domain }' は SPIFFE 信頼ドメインではありません。英小文字、数字、ドット、ハイフン、アンダースコアを 1 ～ 255 文字で、spiffe:// を付けずに指定してください。
error-remote-invalid-spiffe-id = '{ $id }' は spiffe://example.org/ci のようなワークロードの SPIFFE ID ではありません。
error-remote-device-listed = このデバイスは既にマシンの一覧に登録されています: { $digest }
error-remote-device-digest-revoked = このダイジェストのデバイスは失効しており、その鍵が再び有効になることはありません: { $digest }
error-remote-not-workload = このユーザーはマシンとして記録されていません。
error-remote-unknown-fingerprint = '{ $fingerprint }' は、このマシンの有効なデバイスにも保留中のデバイスにも一致しません。デバイスが登録を申請する前は、そのデバイスで 'pasejo server status' が出力する 64 桁のダイジェストを指定してください。
error-remote-user-ambiguous = '{ $name }' に該当するユーザーが複数います。代わりに次の識別子のいずれかを指定してください: { $ids }
error-remote-unknown-machine = 組織にマシン '{ $name }' はありません。'pasejo org workload create' で作成し、machine:NAME または識別子で指定してください。
error-remote-machine-not-member = { $machine } はまだ組織のメンバーではありません。先にその名前で 'pasejo org workload create' を実行してください。
error-remote-machine-name-empty = マシンの名前が空です。
error-remote-machines-not-offered = { $url } のサーバーは組織のマシンユーザーを提供していません。
error-remote-spiffe-id-unbound = 組織は { $id } にどのマシンも結び付けていません。
error-remote-trust-not-confirmed = 何も変更されませんでした。
error-remote-trust-needs-yes = これは組織にとって SPIFFE に関する最初の記録です。以後、リリース 2026.12.31 までの pasejo はどのデバイスでも組織全体を拒否し、後の記録で元に戻すことはできません。デバイスを更新してから --yes を指定してください。
error-remote-wrong-object-kind = エントリ '{ $name }' に想定外の種類のデータが含まれています。
prompt-remote-confirm-fingerprint = { $code ->
        [none] フィンガープリント { $fingerprint } は相手側に表示されたものと一致しますか？
       *[other] フィンガープリント { $fingerprint } (承認コード { $code }) は相手側に表示されたものと一致しますか？
    }
prompt-remote-delete-store = サーバー上のストア '{ $name }' をすべてのデバイスから削除しますか？
remote-action-approve-device = { $user } のデバイス '{ $label }' を承認 (フィンガープリント { $fingerprint })
remote-action-cosign-checkpoint = 監査チェックポイント { $seq } に連署
remote-action-join-member = { $user } をメンバーとして追加
remote-action-remove-member = { $user } を組織から削除
remote-action-revoke-grant = ストア { $store } に対する { $principal } の権限を取り消し
remote-action-rotate-epoch = ストア { $store } の鍵をローテーション
remote-action-replace-device = { $reason ->
        [attestation-age] { $user } のデバイス { $device } を置き換える(追加されてから attestation_max_age_seconds ポリシーが認める期間を超えています)
       *[key-protection] { $user } のデバイス { $device } を置き換える(鍵の保護が key_protection ポリシーを満たしていません)
    }
remote-action-sync-team = チーム { $team } のメンバーを更新
remote-action-wrap-keys = { $count } 台のデバイスにストア { $store } の鍵を渡す
remote-device-state-active = 有効
remote-device-state-pending = 保留中
remote-action-done = 完了: { $action }
remote-action-skipped = スキップ: { $action } ({ $reason })
remote-action-unlisted-device = ダイジェスト { $digest } のデバイスは、どの管理者によってもマシンユーザーの一覧に登録されていません
remote-action-failed = 失敗: { $action }: { $error }
remote-action-pending = 保留中: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (アカウント { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: デバイス { $device } ({ $label })、フィンガープリント { $fingerprint }、{ $session ->
    [yes] サインイン済み
   *[other] 未サインイン
}
remote-status-account = パスキーとリカバリーコード: { $url }
remote-status-org = - 組織 { $name } ({ $org })、フィンガープリント { $fingerprint }
remote-audit-verified = { $events } 件の監査イベントと { $checkpoints } 件のチェックポイントを検証しました。
remote-audit-anchored = イベント { $seq } までのチェーンは監査ツリーヘッド { $tree } に含まれています。
remote-audit-not-anchored = このチェーンを含む監査ツリーヘッドはまだサーバーによって署名されていません。
remote-change-proposed = 変更 { $kind } には 2 人目の管理者が必要です。提案 { $proposal } は 'pasejo org cosign' を待っています。
remote-change-recorded = { $kind } をメンバーシップログに記録しました。
prompt-remote-trust-older-releases = これは組織にとって SPIFFE に関する最初の記録です。以後、リリース 2026.12.31 までの pasejo はどのデバイスでも組織全体を拒否し、後の記録で元に戻すことはできません。続行しますか?
remote-workload-audience = トークンのオーディエンス: { $audience }
remote-device-digest = このデバイスのダイジェスト: { $digest }
remote-device-fingerprint = このデバイスのフィンガープリント: { $fingerprint }
remote-status-workload = - 組織 { $org } へのサインイン: { $session ->
    [yes] サインイン済み
   *[other] 未サインイン
}
remote-no-second-admin = この変更には 2 人目の管理者の署名が必要ですが、署名できるデバイスを持つ管理者がほかにいません。
remote-drops-workload = { $machine } を削除すると、その SPIFFE ID とデバイス一覧の記録も削除されます。戻ってきた場合は通常のユーザーになります。
remote-distrust-unbinds = { $machine } は { $id } への結び付けを失います。
remote-machine-created = マシンユーザー { $machine } の識別子は { $id } です。
remote-machine-is-member = { $machine } は既にメンバーです。
remote-workload-unchanged = メンバーシップログには既にそのとおり記録されています。何も変更されませんでした。
remote-change-waiting = 同じ変更 { $kind } は既に提案されています。提案 { $proposal } は 'pasejo org cosign' を待っています。
remote-no-workloads = 組織は SPIFFE ドメインを信頼しておらず、マシンも記録していません。
remote-trusted-domain-line = 信頼するドメイン { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = 結び付けなし
remote-workload-device-line = - デバイス { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = このデバイスは { $org } で有効です。
remote-device-pending = このデバイスは { $org } で承認待ちです。管理者または承認者に識別子 { $device } とフィンガープリント { $fingerprint } を伝えてください。
remote-device-approval-code = このデバイスの承認コードは { $code } です。自分の別のデバイスで 'pasejo org approve --fingerprint { $code }' を実行して承認するか、管理者または承認者にコードを伝えてください。
remote-enrollment-refused = 承認待ちのデバイス { $device } を拒否しました。
remote-own-device-pending = あなたのデバイス '{ $label }' は { $requested } から { $org } で承認待ちです。そのデバイスに承認コード { $code } が表示されている場合は 'pasejo org approve --org { $id } --fingerprint { $code }' で承認してください。自分のデバイスでない場合は、他の誰かがあなたとしてサインインしています。'pasejo org refuse --org { $id } { $device }' で拒否してください。
remote-own-device-pending-automatic = あなたのデバイス '{ $label }' (承認コード { $code }) は { $requested } に { $org } への参加を要求しました。組織がデバイスを自動承認するため、誰もフィンガープリントを比較せずに承認されます。自分のデバイスでない場合は、他の誰かがあなたとしてサインインしています。'pasejo org refuse --org { $id } { $device }' で拒否してください。
remote-own-devices-more = ほかに { $count } 台のあなたのデバイスが { $org } で承認待ちです。'pasejo org devices --org { $id }' で一覧表示できます。
remote-own-devices-unchecked = 承認待ちのデバイスを確認できませんでした: { $error }
remote-logged-in = { $url } に { $user } としてサインインしました。
remote-next-create-with-store = このサーバーではまだどの組織にも所属していません。最初のストアとともに自分の組織を作成するには、次を実行してください: { $command }
remote-next-change-keys = このサーバーはポスト量子の鍵を持つデバイスだけを受け入れますが、このデバイスの鍵は従来型です。組織を作成または組織に参加する前に、ポスト量子のアイデンティティの受信者をこのデバイスに設定してください。それには、次を実行してください: { $command }
remote-next-create = このサーバーではまだどの組織にも所属していません。自分の組織を作成するには、次を実行してください: { $command }
remote-next-buy = このサーバーではまだどの組織にも所属していません。コンソールで組織を購入できます: { $url }
remote-next-request-access = このサーバーでは、組織は招待制で作成されます。コンソールでアーリーアクセスをリクエストしてください: { $url }
remote-next-request-again = アーリーアクセスのリクエストは却下されました。コンソールでもう一度リクエストできます: { $url }
remote-next-request-pending = アーリーアクセスのリクエストはサーバーの運用者の確認待ちです。許可されたら、もう一度サインインすると組織の作成方法が表示されます。
remote-next-ask-operator = このサーバーでは、あなたのアカウントは組織を作成できません。アカウントを伝えて、運用者に許可を依頼してください: { $account }
remote-next-join-invited = 誰かの組織に招待された場合は、その組織の識別子とフィンガープリントを尋ねてください。'--invitation TOKEN' は未使用のトークンにだけ付けてください。トークンで登録すると使用済みになります。次を実行してください: { $command }
remote-next-join = 誰かの組織に参加する場合は、その組織の識別子とフィンガープリントを尋ねてから、次を実行してください: { $command }
remote-org-only-device = このデバイスは組織で唯一のデバイスです。失うと、組織にアクセスできなくなります。紙に復帰手段を残すには、次を実行してください: { $command }
remote-logged-out = { $url } からサインアウトしました。
remote-login-key-fingerprint = 承認ページにサインイン鍵のフィンガープリント { $fingerprint } が表示されている場合にのみ承認してください。
remote-login-visit = ブラウザーで { $url } を開き、コード { $code } を確認してください。
remote-no-actions = 保留中のアクションはありません。
remote-no-proposals = 未処理の提案はありません。
remote-no-servers = サーバーが登録されていません。
remote-no-stores = このデバイスから見える組織のストアはありません。
remote-no-teams = 組織にチームはありません。
remote-org-created = 組織 { $name } を識別子 { $org }、フィンガープリント { $fingerprint } で作成しました。
remote-rotation-access-continues = { $user } は引き続きストアにアクセスできます。
remote-rotation-nothing = { $user } が取得したもので、まだローテーションが必要なものはありません。
remote-settings-unchanged = 設定は既にこれらの値です。
remote-recovery-unchanged = これは既に組織の復旧用の受信者です。
remote-automatic-approval-warning = 自動承認では、`pasejo org actions --run` が組織のメンバーが登録したすべてのデバイスを、誰もフィンガープリントを比較せずに追加します。侵害されたサーバーや ID プロバイダーは自分のデバイスを登録し、ストアの鍵を受け取れます。`pasejo org devices` を定期的に確認してください。
remote-offline-reads-warning = オフライン読み取りを許可すると、デバイスはシークレットのコピーを保持し、サーバーなしで読み取れます。その読み取りは、デバイスが再接続後に報告したときにのみ監査ログに記録されます。紛失または侵害されたデバイスは何も報告せず、メンバーを削除してもそのデバイス上のコピーは残ります。ネットワークなしで読めることが完全な監査ログより重要な場合にのみ許可してください。
remote-audit-offline-reads-open = オフライン読み取りは { $from } から許可されています。オフラインコピーからの読み取りは、デバイスが報告した範囲でのみこのログに表示されます。
remote-audit-offline-reads-closed = オフライン読み取りは { $from } から { $until } まで許可されていました。その期間のオフラインコピーからの読み取りは、デバイスが報告した範囲でのみこのログに表示されます。
remote-device-approved-automatically = 組織がデバイスを自動承認するため、デバイス '{ $label }' は誰もフィンガープリントを比較せずに承認されました。
remote-store-added = リモートストア { $label } を '{ $name }' として登録しました。
remote-store-created = リモートストア '{ $name }' を識別子 { $store } で作成しました。
remote-store-deleted = リモートストア '{ $name }' を削除し、その登録を解除しました。
remote-store-migrated = '{ $name }' の { $count } 件のエントリをサーバーにコピーしました。ストアは今後リモートのコピーを参照します。ファイル { $path } は変更されていません。
remote-store-recovered = { $label } の { $count } 件のエントリを { $path } に復旧しました。
remote-store-rekeyed = { $count } 件のエントリを現在の鍵で書き直しました。
remote-pq-wrappings-classic-devices = { $count } 台のアクティブなデバイスは従来型の受信者を持ち、'pasejo server keys --recipient age1pq1...' で鍵を変更するまでストアの鍵を受け取りません。
remote-classic-key-exchange = サーバー '{ $server }' は古典的な鍵交換 { $group } を選択しました。接続を記録した者は量子コンピューターで復号できる可能性があります。運用者に X25519MLKEM768 の提供を依頼するか、'pasejo config set require-post-quantum-tls true' でこのような接続を拒否してください。
remote-store-has-classic-wrappings = サーバーには、従来型の鍵で開けられるリモートストア '{ $store_name }' の鍵のラッピングがまだ残っています。量子コンピューターでその鍵を破った者はストアを復号できる可能性があります。'pasejo store purge' で削除してください。
remote-store-purged = ストア '{ $store_name }' の従来型ラッピング { $wrappings } 件とオブジェクトのバージョン { $objects } 件を削除しました。
remote-device-keys-changed = 組織 '{ $org }' におけるこのデバイスのストア鍵は新しい受信者に送られるようになりました。このデバイスが鍵を持っていたストアは、保留中のアクションが実行されると新しい鍵を受け取ります。
remote-recovery-recipient-label = 復旧用の受信者
error-remote-purge-classic-devices = ストア '{ $store_name }' はまだ従来型の受信者のために鍵をラップしています: { $devices }。ストアを消去する前に、それらのデバイスが 'pasejo server keys' で鍵を変更するか、組織が 'pasejo org settings --pq-wrappings true' でポスト量子ラッピングを必須にしてください。
error-remote-classic-recipient = 組織はポスト量子ラッピングを必須としています。ポスト量子の受信者 (age1pq1..., age1tagpq1...) を使用してください。
error-classic-device-recipient-needs-allow-classic = 受信者 '{ $recipient }' は従来型です。量子コンピュータでその鍵を破った者は、このデバイスが受け取るすべてのストアの鍵を復号できる可能性があります。ポスト量子のアイデンティティまたは受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型のデバイスを受け入れてください。
error-classic-recovery-recipient-needs-allow-classic = 復旧用の受信者 '{ $recipient }' は従来型です。量子コンピュータでその鍵を破った者は、組織のすべてのストアを復号できる可能性があります。ポスト量子の受信者 (age1pq1..., age1tagpq1...) を使うか、'--allow-classic' で従来型の復旧用受信者を受け入れてください。
error-founder-classic-recipient-needs-pq-wrappings-false = このデバイスの受信者 '{ $recipient }' は従来型ですが、新しい組織はポスト量子のデバイスしか受け入れません。'pasejo server keys --recipient age1pq1...' でこのデバイスの鍵を変更するか、'--pq-wrappings false' で従来型の鍵を受け入れる組織を設立してください。
remote-org-classic-keys = 組織 '{ $org }' は、デバイスまたは復旧用受信者の従来型の鍵 { $count } 個にまだストアの鍵を渡しています。量子コンピュータでそのいずれかを破った者は、それが受け取るストアを復号できる可能性があります。'pasejo server keys --recipient age1pq1...' でデバイスを、'pasejo org recovery set age1pq1...' で復旧用受信者を移行し、'pasejo org settings --pq-wrappings true' でポスト量子のラッピングを必須にしてから、'pasejo store purge' で古いラッピングを削除してください。
remote-org-admits-classic-keys = 組織 '{ $org }' は、従来型の鍵を持つデバイスと復旧用受信者をまだ受け入れています。'pasejo org settings --pq-wrappings true' でポスト量子のラッピングを必須にしてください。
error-org-export-output-exists = { $path } は既に存在します。置き換えるには --force を指定してください。
error-org-export-admin-only = 組織 { $org } をエクスポートできるのは管理者だけです。
error-org-export-download-failed = サーバーからアーカイブを読み取れませんでした。
error-org-export-not-an-archive = サーバーの応答は pasejo の組織アーカイブではありません。
error-org-export-key-mismatch = アーカイブには { $url } に固定されたものとは異なるサーバー鍵が記載されています。
org-exported = 組織 { $org } を { $path } にエクスポートしました。'pasejo-server import' には下に表示されるソース鍵が必要です。

## Remote administration
error-remote-emergency-unregistered = 緊急サインインには { $url } に登録済みのデバイスが必要です。
error-remote-unknown-review = 識別子 { $review } のアクセスレビューはありません。
error-remote-not-under-review = { $principal } はレビュー { $review } に権限を持っていません。
remote-emergency-logged-in = 緊急ウィンドウを通じて { $user } として { $url } にサインインしました（{ $expires } まで）。
remote-paper-device-created = 指紋 { $fingerprint } の紙デバイス { $device } を { $path } に書き込み、{ $count } 個のストアの鍵をラップしました。ファイルを印刷してオフラインで保管し、このコンピューターから削除してください。
remote-paper-device-approved = 紙デバイスで { $device } を承認し、{ $count } 個のストアの鍵をラップしました。
remote-paper-device-revoked = 紙デバイスで { $device } を失効させました。
remote-device-keys-waiting = { $count } 個のストアがまだ { $device } に鍵を渡していません。鍵を持つデバイスで 'pasejo org actions --run' を実行してください。
remote-device-left-out = { $device } はストアの鍵を受け取っていません: { $reason ->
        [plugin] 受信者の age プラグインがここにインストールされていません。プラグインのあるデバイスで 'pasejo org actions --run' を実行してください。
        [classic] 受信者は従来型ですが、ポスト量子の受信者が必須です。所有者が 'pasejo server keys' で別の受信者を設定します。
       *[unusable] pasejo はこの受信者に対して暗号化できません。所有者が 'pasejo server keys' で別の受信者を設定します。
    }
remote-recovery-left-out = 組織の復旧用受信者がストアの鍵を受け取っていないため、'pasejo org recover' でこのストアを開けません: { $reason ->
        [plugin] その age プラグインがここにインストールされていません。プラグインのあるデバイスで 'pasejo org actions --run' を実行してください。
        [classic] 従来型ですが、ポスト量子の受信者が必須です。'pasejo org recovery set' で置き換えてください。
       *[unusable] pasejo はこの受信者に対して暗号化できません。'pasejo org recovery set' で置き換えてください。
    }
remote-paper-keys-not-wrapped = ストア { $store } の鍵は { $device } 向けにラップされていません。鍵を持つデバイスで 'pasejo org actions --run' を実行してください。
remote-paper-keys-excluded = ポリシー key_protection が紙デバイスを除外しているため、紙デバイスはストア { $store } の現在の鍵を持っていません。鍵を持つデバイスで 'pasejo org actions --run' を実行すると、{ $device } が鍵を受け取ります。そのようなデバイスが残っていない場合は、管理者が復旧用のアイデンティティでストアを復号します: 'pasejo org recover'。
error-remote-paper-key-exists = { $path } は既に存在します。紙の鍵が他のファイルを上書きすることはありません。
error-remote-paper-key-unwritable = 紙の鍵ファイル { $path } を書き込めませんでした。
error-remote-paper-key-unreadable = 紙の鍵ファイル { $path } を読み取れませんでした。
error-remote-paper-key-invalid = { $path } は紙の鍵ファイルではありません。
error-remote-paper-requires-admin = 紙デバイスを追加できるのは { $org } の管理者だけです。
error-remote-paper-device-inactive = 紙デバイス { $device } は { $org } で有効ではありません。
error-remote-paper-other-user = デバイス { $device } は別の人のものです。紙デバイスが承認・失効できるのは所有者のデバイスだけです。
error-remote-paper-outcome-unknown = 紙デバイス { $device } が追加されたかどうかは不明です。{ $path } は残してあります。'pasejo org devices' にそのデバイスが表示される場合、このファイルにはその鍵が入っています。表示されない場合はファイルを削除してください。
remote-scim-token-created = SCIM トークン { $id } を作成しました。以下に一度だけ表示され、再表示はできません。
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = 有効な SCIM トークンはありません。
remote-scim-token-revoked = SCIM トークン { $id } を失効させました。
remote-webhook-set = 組織の Webhook は { $url } に送信します。
remote-webhook-secret = 下に表示される署名シークレットを今すぐ保管してください。再表示はできません。
remote-webhook-line = { $url }  作成 { $created }  シークレット生成 { $rotated }
remote-no-webhook = 組織には Webhook がありません。
remote-webhook-removed = 組織の Webhook を削除しました。今後イベントは送信されません。
remote-webhook-rotated = 新しい署名シークレットを生成し、下に一度だけ表示します。以前のシークレットは配信に署名しなくなります。
remote-invitation-created = 招待 { $id } を作成しました。有効期限は { $expires } です。トークンは下に一度だけ表示され、再表示できません。
remote-invitation-usage = トークンをフィンガープリント { $fingerprint } とともに渡してください。アカウントを持つ人は { $url }/console/#invitation=TOKEN を開くか、次を実行します: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN 。新しい人は { $url }/auth/signup?invitation=TOKEN で登録し (トークンは使用済みになります)、その後 { $url }/console/ のコンソールで組織を開くか、次を実行します: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = 招待はありません。
remote-invitation-revoked = 招待 { $id } を取り消しました。
remote-invitation-open = 有効
remote-invitation-used = 使用済み
remote-invitation-revoked-state = 取り消し済み
remote-invitation-expired = 期限切れ
remote-invitation-redeemed = { $org } への招待を使用しました。管理者があなたをメンバーに追加します。
remote-review-opened = ストア { $store } のアクセスレビュー { $review } を開始しました。期限は { $due } です。
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = 進行中
remote-review-state-complete = 完了
remote-review-decision-keep = 維持
remote-review-decision-revoke = 取り消し
remote-review-decision-pending = 未決定
remote-no-reviews = アクセスレビューはありません。
remote-review-decided = レビュー { $review } で { $principal } に「{ $decision }」を記録しました。
remote-review-revokes-pending = 取り消しの決定は、組織またはストアの管理者が 'pasejo org actions --run' を実行したときに反映されます。

error-policy-device-file = デバイスポリシー { $path } を読み取れません。
error-policy-unsupported = { $org } はこの pasejo が認識しないポリシー { $policy } を使用しています。{ $org } のシークレットを再び読むには pasejo を更新してください。
error-policy-min-client-version = { $org } は pasejo { $version } 以降を必要としますが、これは pasejo { $current } です。pasejo を更新してください。
error-policy-key-protection-hardware = { $org } はハードウェアキーに保管された ID を必要としますが、このデバイスの ID はそうではありません。
error-policy-key-protection-verified = { $org } はパスフレーズまたはハードウェアキーで保護された ID を必要としますが、このデバイスの ID は保護されていないファイルです。
error-policy-unlock-max-seconds = { $org } はロック解除を最大 { $seconds } 秒まで許可しています。
error-policy-device-approval = { $org } はデバイスを承認する前にフィンガープリントの照合を必要とします。
error-policy-clipboard-allowed = { $org } はシークレットのクリップボードへのコピーを許可していません。
error-policy-export-allowed = { $org } はストアのエクスポートや復号を許可していません。
error-policy-file-stores-allowed = { $org } は、そのストアを持つインストールでのファイルストアを許可していません。
error-policy-stdout-reveal-allowed = { $org } はシークレット値の表示を許可していません。代わりに `pasejo secret show --clip` でコピーしてください。
error-policy-offline-reads = { $org } はシークレット値のオフラインコピーを許可していません。
error-policy-forbidden = { $org } のポリシー { $policy } により禁止されています。
policy-source-organization = 管理者が { $date } にログエントリ { $seq } で設定しました。
policy-source-device = このコンピューターの管理者が設定しました。
policy-source-operator = サーバーの運営者が設定しました。
error-policy-assignment = { $setting } は KEY=VALUE の形式ではありません。
error-policy-invalid-key = { $policy } はポリシー名ではありません。名前は英小文字、数字、アンダースコアからなり、英字で始まります。
error-policy-invalid-value = { $value } はポリシー { $policy } の有効な値ではありません。
error-policy-unknown-key = この pasejo はポリシー { $policy } を認識しません。サーバーが適用するポリシーには --server を指定してください。
error-policy-repeated-key = ポリシー { $policy } が複数回指定されています。
policy-source-short-organization = ログエントリ { $seq }、{ $date }
policy-source-short-device = このコンピューター
policy-source-short-operator = サーバー運営者
policy-source-short-default = 既定
policy-value-none = なし
policy-direction-tightened = 強化
policy-direction-loosened = 緩和
policy-direction-unchanged = 変更なし
policy-direction-unknown = 比較不可
policy-show-value = { $policy } = { $value }（{ $source }）
policy-show-unsupported = { $policy }：この pasejo が認識しないため、更新されるまでシークレットを開示しません
policy-show-server = { $policy } = { $value }（サーバーが適用）
policy-history-change = ログエントリ { $seq }（{ $date }、署名者 { $signers }）:
policy-history-set =   { $policy } = { $value } を設定（{ $direction }）
policy-history-unset =   { $policy } を解除（{ $direction }）
error-systemd-credential-not-a-socket = 標準入力が接続済みの Unix ソケットではありません。Accept=yes のソケットユニットから 'pasejo systemd-credential serve' を実行してください。
error-systemd-credential-output-is-connection = 標準出力または標準エラー出力が接続そのものであるため、ログ行が認証情報としてユニットに届いてしまいます。サービスユニットで StandardOutput=journal と StandardError=journal を設定してください。
error-systemd-credential-unsupported-os = systemd の認証情報は Linux でのみ提供できます。
error-systemd-credential-address-absent = 接続相手が抽象アドレスにバインドされていないため、認証情報を読み込む systemd ではありません。
error-systemd-credential-address-malformed = 接続相手のアドレス '{ $address }' は、systemd が認証情報の読み込みにバインドするアドレスではありません。
error-systemd-credential-peer-unverifiable = 接続相手のプロセスがどのユニットで実行されているか確認できませんでした。
error-systemd-credential-peer-user = 接続相手はユーザー { $own } ではなくユーザー { $peer } として実行されています。
error-systemd-credential-cgroup-not-a-unit = 接続相手のコントロールグループ '{ $cgroup }' は、このユーザーのサービスマネージャーのユニットではありません。
error-systemd-credential-cgroup-mismatch = 接続相手は { $unit } の認証情報を要求していますが、コントロールグループ '{ $cgroup }' で実行されています。
error-systemd-credential-not-allowed = { $unit } の認証情報 '{ $credential }' は許可リストにありません。
error-systemd-credential-ambiguous = 許可リストに { $unit } の認証情報 '{ $credential }' が複数回記載されています。
error-systemd-credential-remote-store = ストア '{ $store }' はサーバー上にあります。systemd の認証情報はファイルストアからのみ提供されます。
error-systemd-credential-identity-passphrase-protected = systemd の認証情報のために暗号化されたアイデンティティのパスフレーズを入力できる人はいません。このストアには暗号化されていないアイデンティティかプラグインのアイデンティティを使用してください。
error-systemd-credential-write-failed = 認証情報 '{ $credential }' を { $unit } に送信できませんでした。
error-systemd-credential-empty-secret = { $unit } の認証情報 '{ $credential }' のシークレットが空です。ユニットは空の認証情報と存在しない認証情報を区別できません。
systemd-credential-released = 認証情報 '{ $credential }' を { $unit } に送信しました。

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = パスキー '{ $name }' を削除しました。依拠当事者は、そちらのアカウントで削除するまでこのパスキーを受け入れ続けます。
prompt-remove-passkey = パスキーを削除しますか?
error-no-passkey-found = '{ $name }' にパスキーが見つかりません
error-not-allowed-to-remove-passkey = '{ $name }' のパスキーの削除は許可されていません
passkey-setting-allowed = このストアはパスキーを受け入れます。
passkey-setting-allowed-prf = また、読む人は全員、パスキーから同じ PRF の結果を得るため、サイトがそのパスキーで暗号化したデータは全員が開けます。
passkey-setting-refused = このストアは新しいパスキーを拒否します。
passkey-setting-default-accepts = このストアにはパスキーの設定がなく、読む人が一人の間はパスキーを受け入れます。
passkey-setting-default-refuses = このストアにはパスキーの設定がなく、複数の人が読むためパスキーを拒否します。
error-passkeys-refused = このストアはパスキーを拒否するため、何も書き込まれませんでした: { $names }。ストア内のパスキーは読む人全員が持つ認証情報です。読む人全員が持ってよい場合にのみ 'pasejo passkey setting allow' を実行してください。
passkey-shared-warning = 警告: このストアは複数の人が読んでおり、全員が次のパスキーでサインインできます: { $names }。読む人を外してもパスキーは取り戻せません。依拠当事者で新しいパスキーを登録し、古いものをそこで削除する必要があります。また、読む人は全員、パスキーから同じ PRF の結果を得るため、サイトがそのパスキーで暗号化したデータは全員が開けます。
error-invalid-passkey = パスキー '{ $name }' は使用できません: { $reason ->
    [rp-id] 依拠当事者がドメインではありません。
    [credential-id] 認証情報 ID が base64url の 1〜1023 バイトではありません。
    [user-handle] ユーザーハンドルが base64url の 1〜64 バイトではありません。
    [user-name] ユーザー名に制御文字が含まれるか、1024 文字を超えています。
    [algorithm] アルゴリズムが ML-DSA-87、ML-DSA-65、ES256、EdDSA のいずれでもありません。
    [prf] PRF シークレットが base64url の 32 バイトではありません。
   *[key] 鍵がそのアルゴリズムの秘密鍵ではありません。
}
error-store-format = このストアは、このバージョンの pasejo が知らない形式で書かれているか、内容が形式と矛盾しています。pasejo を更新してください。
import-bitwarden-unreadable-passkeys = 警告: 次のログインは、単一の ES256 パスキーではないため、パスキーなしでインポートされました: { $names }
export-passkeys-not-requested = 次のパスキーはエクスポートに含まれていません。秘密鍵ごとエクスポートするには --passkeys を指定してください: { $names }
export-passkeys-unsupported = 警告: Bitwarden は ES256 パスキーのみを保存するため、次のものはエクスポートに含まれていません: { $names }
export-passkeys-prf-omitted = 警告: Bitwarden は PRF シークレットを保存しないため、次のパスキーはシークレットなしでエクスポートされました: { $names }。サイトがこれらのパスキーで暗号化したデータは、エクスポートしたコピーでは開けません。
export-passkeys-warning = 警告: エクスポートには { $count } 個のパスキーの秘密鍵が含まれています。これを持つ人は誰でもそれらでサインインできます。
export-google-csv-passkeys-omitted = 警告: Google の CSV 形式にはパスキーがないため、次のものはエクスポートに含まれていません: { $names }
remote-rotation-passkey = { $name }: { $rp_id } のパスキー。そこで新しいパスキーを登録し、これを削除してください。pasejo では取り戻せません。

## Secret Service
error-secret-service-no-collections = Secret Service にエクスポートされているストアがありません。エクスポートするストアを設定の [[secret_service.collections]] に列挙し、そのうち1つを [secret_service] テーブルの default に指定してください。
error-secret-service-no-default = [secret_service] テーブルにデフォルトのコレクションが指定されていません。default に [[secret_service.collections]] に列挙したストアのいずれかを設定してください。
error-secret-service-default-not-listed = デフォルトのコレクション '{ $store }' は [[secret_service.collections]] に列挙されていません。
error-secret-service-duplicate-collection = ストア '{ $store }' が [[secret_service.collections]] に複数回列挙されています。
error-secret-service-remote-store = ストア '{ $store }' はサーバー上にあります。Secret Service がエクスポートするのはストアファイルだけです。
error-secret-service-unsupported-platform = Secret Service は Linux でのみ利用できます。
error-secret-service-name-taken = 別のプロセスが org.freedesktop.secrets を所有しています: { $owner }。そのプロセスを停止するか、--replace を付けて起動して名前を引き継いでください。
error-secret-service-replace-refused = 別のプロセスが org.freedesktop.secrets を所有しており、引き継ぎを許可していません: { $owner }。そのプロセスを停止してから、Secret Service を再度起動してください。
secret-service-owner-unknown = 不明なプロセス
error-secret-service-name-lost = 別のプロセスが org.freedesktop.secrets を引き継いだため、Secret Service は停止しました。
error-secret-service-bus = D-Bus のセッションバスで提供できませんでした。
error-secret-service-signal-handler = 割り込み時に Secret Service を停止するハンドラーをインストールできませんでした。
error-secret-service-release-log-lock = Secret Service の受け渡しログをロックできませんでした: { $path }
error-secret-service-release-log-no-data-dir = Secret Service の受け渡しログ用のデータディレクトリを特定できませんでした。
error-secret-service-release-log-failed = アクセスを Secret Service の受け渡しログに記録できなかったため、拒否しました。
error-secret-service-identity-passphrase-protected = Secret Service は暗号化された ID のパスフレーズを尋ねることができません。このストアには暗号化されていない ID かプラグインによる ID を使用してください。
error-secret-service-current-exe = この pasejo バイナリのパスを特定できませんでした。--binary を指定してください。
error-secret-service-no-home = Secret Service のファイルをインストールするホームディレクトリを特定できませんでした。
secret-service-serving = セッションバスで org.freedesktop.secrets を提供しています。
secret-service-unlocked = コレクション '{ $collection }' のロックを解除しました。
secret-service-unlock-failed = コレクション '{ $collection }' のロックを解除できませんでした: { $reason }
secret-service-locked-requested = 要求によりコレクション '{ $collection }' をロックしました。
secret-service-locked-idle = 使用されていなかったためコレクション '{ $collection }' をロックしました。
secret-service-locked-screen-lock = 画面がロックされたためコレクション '{ $collection }' をロックしました。
secret-service-locked-sleep = システムがスリープする前にコレクション '{ $collection }' をロックしました。
secret-service-locked-shutdown = Secret Service が停止するためコレクション '{ $collection }' をロックしました。
secret-service-push-failed = ストア '{ $store }' のプッシュフックが失敗しました: { $error }
secret-service-install-written = '{ $path }' を書き込みました
secret-service-install-hint = どちらのファイルも有効化されていません。D-Bus ファイルは最初のアプリケーションが要求したときに Secret Service を起動します。代わりにグラフィカルセッションと共に起動するには 'systemctl --user enable { $unit }' を実行してください。
secret-service-log-empty = Secret Service はまだ値を受け渡しも変更もしていません。
secret-service-log-unreadable-lines = Secret Service の受け渡しログで読み取れない行をスキップしました: { $count }
secret-service-log-header-time = 時刻
secret-service-log-header-action = 操作
secret-service-log-header-store = ストア
secret-service-log-header-secret = シークレット
secret-service-log-header-label = ラベル
secret-service-log-header-process = プロセス
secret-service-log-action-read = 読み取り
secret-service-log-action-create = 作成
secret-service-log-action-write = 書き込み
secret-service-log-action-delete = 削除

transfer-secret-copied = シークレット '{ $source_path }' をストア '{ $source_store }' からストア '{ $target_store }' の '{ $target_path }' にコピーしました
transfer-secret-moved = シークレット '{ $source_path }' をストア '{ $source_store }' からストア '{ $target_store }' の '{ $target_path }' に移動しました
transfer-one-time-password-copied = ワンタイムパスワード '{ $source_path }' をストア '{ $source_store }' からストア '{ $target_store }' の '{ $target_path }' にコピーしました
transfer-one-time-password-moved = ワンタイムパスワード '{ $source_path }' をストア '{ $source_store }' からストア '{ $target_store }' の '{ $target_path }' に移動しました
transfer-target-readers = ストア '{ $target_store }' にはストア '{ $source_store }' とは異なる読者がいます: { $readers }
error-transfer-same-store-file = ストア '{ $source_store }' と '{ $target_store }' は同じファイル '{ $path }' を使用しています。1 つのストア内でコピーするには --to-store を省略してください。
error-transfer-source-kept = '{ $target_path }' をストア '{ $target_store }' に書き込みましたが、ストア '{ $source_store }' から '{ $source_path }' を削除できませんでした。エントリは両方のストアに存在します。

docker-credential-refused = pasejo はレジストリのログイン情報を渡しませんでした。理由は標準エラー出力にあります。
docker-credential-read-only = pasejo はレジストリのログイン情報を保存も削除もしません。代わりに pasejo でシークレットを編集してください。
docker-credential-failed = ストア '{ $store }' からレジストリのログイン要求に応答できませんでした: { $error }
docker-credential-several-matches = ストア '{ $store }' の複数のシークレットがレジストリ '{ $registry }' を指定しています: { $names }。その pasejo-registry フィールドを 1 つのシークレットだけに残してください。
docker-credential-needs-confirmation = ストア '{ $store }' のシークレット '{ $name }' は入力前の確認を求めていますが、レジストリへのログインでは確認できません。
docker-credential-no-username = ストア '{ $store }' のシークレット '{ $name }' はレジストリを指定していますが、レジストリへのログインに必要なユーザー名がありません。
docker-credential-store-in-pull-hook = ストア '{ $store }' のプルフックが、同じストアのレジストリのログイン情報を要求しています。フックの実行中、このストアはロックされたままです。そのログイン情報は別のストアに保存してください。

git-credential-store-in-pull-hook = ストア '{ $store }' のプルフックが、git を通じて同じストアの認証情報を要求しています。フックの実行中、このストアはロックされたままです。そのリモートの認証情報は別のストアに保存してください。
git-credential-failed = ストア '{ $store }' から git に応答できませんでした: { $error }
git-credential-several-matches = ストア '{ $store }' の複数のシークレットが '{ $host }' に一致します: { $names }。リモートの URL または credential.<url>.username でユーザー名を指定して 1 つを選んでください。
git-credential-needs-confirmation = ストア '{ $store }' のシークレット '{ $name }' は入力前の確認を求めていますが、git では確認できません。
git-credential-unsafe-value = ストア '{ $store }' のシークレット '{ $name }' のユーザー名またはパスワードに、git が受け取れない改行または NUL 文字が含まれています。

# File-store integrity
error-store-changed = ストア '{ $store }' はこのデバイスが行っていない方法で変更されたため、pasejo は読み書きしません:
error-store-changed-in-merge = ストア '{ $store }' のもう一方のバージョンはこのデバイスが行っていない方法で変更されたため、マージを中止します:
error-store-changed-hint = この変更を信頼する場合は 'pasejo store ack --store { $store }' を実行してください。そうでない場合は、たとえば 'git revert' でストアファイルを履歴から復元してください。
error-store-unconfirmed = ストア '{ $store }' は既存のファイルから追加され、このデバイスではまだ受信者が確認されていません。'pasejo store ack --store { $store }' を実行して確認してください。
store-changed-recipient-added = 追加された受信者: { $recipient }
store-changed-recipient-removed = 削除された受信者: { $recipient }
store-changed-store-key-missing = ストアキーがありません: これより古い pasejo のリリースがストアを書き直したか、誰かが一から書きました
store-changed-store-key-replaced = ストアキーが置き換えられました: このストアを読んだことのない誰かが書いたか、別のデバイスが受信者を削除しました
store-changed-rolled-back = 世代 { $pinned } から { $found } に戻りました
error-pin-unreadable = ストアの固定された状態を読み込めませんでした: { $path }
error-pin-unwritable = ストアの固定された状態を書き込めませんでした: { $path }
store-ack-recipients = ストア '{ $store }' の暗号化先:
store-ack-changes = このデバイスが最後に見てから、ストア '{ $store }' は変更されました:
store-ack-other-version = マージがストア '{ $store }' の別のバージョンを拒否しました。その変更点:
prompt-store-ack = 表示されたとおりにストア '{ $store }' を信頼しますか?
store-ack-success = ストア '{ $store }' を表示されたとおりに信頼しました
store-ack-nothing = ストア '{ $store }' はこのデバイスが最後に見た状態と一致しています。確認するものはありません
error-store-ack-declined = ストア '{ $store }' は信頼されないままです
error-store-ack-needs-yes = 端末がない場合は、ストア '{ $store }' を信頼するために --yes を指定してください
store-add-unconfirmed = ストアファイルはすでに存在します: 使用する前に 'pasejo store ack --store { $store }' で受信者を確認してください
error-file-store-not-a-store = ここにファイルストアはありません。
error-file-store-unknown-format = このファイルストアの形式は、この pasejo のリリースでは扱えません。pasejo を更新してください。
error-file-store-format-changed = このデバイスが最後に開いてから、このストアの FORMAT ファイルが削除または置き換えられました。誰かがストアを改ざんした可能性があります。バックアップまたは別のデバイスからファイルを復元してください。
error-file-store-occupied = { $path } は既に存在し、空のディレクトリではありません。ストアの場所として別の場所を選んでください。
error-file-store-missing-keys = このデバイスにはストアの鍵がありません{ $known ->
        [yes] (鍵のエポック { $epoch })
       *[no] { "" }
    }。ストアのすべてのファイルが届くまで待ってください。それでも解決しない場合は、アクセスを与えた人に、このデバイスへ鍵をもう一度渡すよう依頼してください。
error-file-store-genesis-mismatch = ストアの創設者が、このデバイスの想定と異なります。創設した人とフィンガープリントを照合するまで使用しないでください。
error-file-store-ambiguous-genesis = ファイルに複数のストアの始まりが含まれています。正しいストアのフィンガープリントを、創設した人に確認してください。
error-file-store-forked = ストアのアクセス権の記録に、互いに矛盾する { $count } 個の枝があります。最後にアクセス権を変更した人たちにどの枝が正しいかを確認し、その枝で続けてください。
error-file-store-pin-gone = このデバイスが最後にストアを開いたときにあった、アクセス権の記録のエントリ { $seq } がなくなっています。作成者が取り下げたか、誰かがストアを以前の状態に戻しました。このままストアを受け入れる前に確認してください。
error-file-store-pinned-version-gone = このデバイスが確認済みのストアのバージョンがなくなっています。誰かがストアを以前の状態に戻した可能性があります。欠けているファイルを復元するか、ストアを使う他の人に確認したうえで、このまま受け入れてください。
error-file-store-withheld = アクセス権の記録のエントリ { $seq } より前のエントリが欠けています。すべてのファイルが届くまで待ってください。それでも解決しない場合は、デバイス { $device } を使う人が欠けているファイルを用意する必要があります。
error-file-store-newer-log = アクセス権の記録のエントリ { $seq } は、新しいリリースの pasejo が書いたものか、そのようなエントリに続くものです。そのため、このリリースではストアを開けません。pasejo を更新してください。
error-file-store-keys-differ = エポック { $epoch } の鍵は、アクセス権の記録が示す鍵ではありません。ストアの管理者に、このデバイスへ鍵をもう一度渡すよう依頼してください。
error-file-store-not-entitled = このデバイスはもうストアにアクセスできません。ストアの管理者が再びアクセスを与えることができます。
error-file-store-read-only = { $reason ->
        [keyholder] この鍵ではストアの読み取りだけができます。変更するには、書き込み権限を持つ人のデバイスを使用してください。
        [names] このデバイスはストア内の名前を読めますが、値は読めません。ストアを変更するには別のデバイスを使用してください。
        [paper] ペーパーキーではストアを変更できません。別のデバイスを使用してください。
       *[role] このストアは読めますが、変更はできません。ストアの管理者が書き込み権限を与えることができます。
    }
error-file-store-foreign-branch = 他の誰かが同時にストアのアクセス権を変更し、両方の変更が矛盾しています。ストアは読めますが、どちらかの変更が取り下げられるまで誰も書き込まないでください。
error-file-store-files-missing = ストアのファイルがまだ届いていません。同期が終わるまで待ってから、もう一度試してください。
error-file-store-rotation-due = ストアへのアクセスを失った人がまだ鍵を持っている可能性があるため、鍵が置き換えられるまで何も書き込みません。置き換えられる人: { $people }。
error-file-store-rotation-due-no-admin = ストアへのアクセスを失った人がまだ鍵を持っている可能性がありますが、鍵を置き換えられる管理者がストアにいません。管理者を任命できる人: { $people }。
error-file-store-unseen-rotation = ストアの { $count } 個のファイルが、このデバイスにない鍵に属しているため、何も書き込みません。このデバイスが知らないうちに誰かがアクセスを失ったか、2 人の管理者が同時に鍵を置き換えた可能性があります。すべてのファイルが届くまで待つか、ストアの管理者にこのデバイスへ鍵を渡すよう依頼してください。
error-file-store-newer-release = ストアのログの { $count } 件の記録は、新しいリリースの pasejo が書いたものか、そのような記録に続くものです。そのため、何も書き込みません。このリリースでは、誰がストアにアクセスできるかを判断できません。pasejo を更新してください。
error-file-store-only-waiting = このストアに書き込んだ人たちは書き込み権限を失い、そのバージョンをまだ誰も引き継いでいません。続きの元にするバージョンを選んでください。
error-file-store-not-waiting = 選んだバージョンは引き継ぎを待っていません。ストアを開き直してください。
error-file-store-lookup-missing = '{ $name }' の値がまだ届いておらず、今書き込むと検索用の項目が失われます。同期が終わるまで待ってから、もう一度試してください。
error-file-store-object-missing = '{ $name }' の値がまだ届いていません。同期が終わるまで待ってから、もう一度試してください。
error-file-store-open-again = ストアを開いている間に鍵が置き換えられました。ストアを開き直してください。
error-file-store-unsafe = ストア内の { $path } はリンクまたはその他の特殊なファイルです。pasejo はこれらをたどりません。誰が置いたかを確認して削除してください。
error-file-store-too-many-files = ストアのファイルが、pasejo が読み取る数を超えています。そのうち { $junk } 個は決して有効にならず、{ $unproven } 個はこのデバイスでは誰のものか判断できません。前者は内容を確認してから、後者はストアを使う全員に確認してから削除してください。
error-file-store-outgrown = ストアが、この pasejo のリリースで読み取れる大きさを超えました。pasejo を更新してください。
error-file-store-too-many-wrappings = このデバイス用の鍵ファイルから使える鍵を取り出せず、その数は pasejo が一度に試す数を超えています。そのうち { $junk } 個からは決して鍵を取り出せず、{ $unproven } 個は、ファイルがまだ届いていない誰かのものかもしれません。前者は内容を確認してから、後者は出所を誰も説明できない場合にのみ削除し、もう一度試してください。
error-file-store-too-large = { $part } が { $size } バイトになりますが、ストアのその部分は最大 { $limit } バイトです。何も書き込まれていません。
error-file-store-io = ストアのファイル { $path } を読み書きできませんでした: { $reason }
