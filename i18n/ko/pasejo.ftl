# SPDX-FileCopyrightText: The pasejo Authors
# SPDX-License-Identifier: 0BSD

## 수신자

recipient-added = '{ $public_key }' 수신자가 추가되었습니다
recipient-removed = '{ $public_key }' 수신자가 제거되었습니다
recipient-does-not-exist-ignored = '{ $public_key }' 수신자가 저장소에 존재하지 않습니다 - 무시합니다
recipient-unsupported-key-skipped = { $provider } 사용자 '{ $username }'의 '{ $key_type }' 유형 키를 건너뜁니다: age는 이 키로 암호화할 수 없습니다

## 비밀

secret-added = '{ $secret_path }'에 비밀이 추가되었습니다
secret-edited = '{ $secret_path }'의 비밀을 편집했습니다
secret-unchanged = '{ $secret_path }'의 비밀이 변경되지 않았습니다
secret-generated = '{ $secret_path }'에 비밀을 생성했습니다
secret-copied = 비밀을 '{ $source_path }'에서 '{ $target_path }'(으)로 복사했습니다
secret-moved = 비밀을 '{ $source_path }'에서 '{ $target_path }'(으)로 이동했습니다
secret-removed = '{ $secret_path }'의 비밀을 제거했습니다
secret-show-as-qrcode = '{ $secret_path }'의 비밀을 QR 코드로 표시합니다
secret-show-as-text = '{ $secret_path }'의 비밀을 텍스트로 표시합니다
secret-copy-into-clipboard = 비밀 '{ $secret_path }'(을)를 클립보드에 복사했습니다 — { $duration } 후에 지워집니다 (지금 지우려면 Ctrl-C)

## 일회용 비밀번호

one-time-password-added = '{ $password_path }'에 일회용 비밀번호가 추가되었습니다
one-time-password-copied = 일회용 비밀번호를 '{ $source_path }'에서 '{ $target_path }'(으)로 복사했습니다
one-time-password-moved = 일회용 비밀번호를 '{ $source_path }'에서 '{ $target_path }'(으)로 이동했습니다
one-time-password-removed = '{ $password_path }'의 일회용 비밀번호가 제거되었습니다
one-time-password-show = '{ $password_path }'의 일회용 비밀번호를 표시합니다
one-time-password-copy-into-clipboard = 일회용 비밀번호 '{ $password_path }'(을)를 클립보드에 복사했습니다 — { $duration } 후에 지워집니다 (지금 지우려면 Ctrl-C)

## 신원

identity-added = '{ $identity_file }' 파일을 사용하는 신원이 추가되었습니다
identity-removed = '{ $identity_file }' 파일을 사용하는 신원이 제거되었습니다
no-identities-exist-yet = '{ $store_name }' 저장소에 아직 신원이 없습니다. 'pasejo identity add ...' 명령으로 추가해 주세요.

## 저장소

store-add-success = '{ $store_path }'에 '{ $store_name }' 저장소가 추가되었습니다
store-set-default = 이제 '{ $store_name }' 저장소가 기본값입니다
store-remove-success = '{ $store_name }' 저장소가 제거되었습니다
store-remove-success-with-data = 저장소 '{ $store_name }'을(를) 제거하고 암호화된 데이터 파일을 삭제했습니다

## 훅 실행

execute-pull-hooks = '{ $store_name }' 저장소의 pull 훅을 실행하는 중입니다
execute-push-hooks = '{ $store_name }' 저장소의 push 훅을 실행하는 중입니다
hook-run-nothing-selected = 실행할 항목이 없습니다. --pull 및/또는 --push를 지정하여 실행할 후크를 선택하세요.
export-plaintext-warning = 경고: 내보내기에는 모든 비밀이 평문으로 포함됩니다.
store-has-classic-recipients = 저장소 '{ $store_name }'은(는) 기존 방식의 수신자 '{ $recipient }'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.
export-hotp-omitted = 경고: Bitwarden은 HOTP 일회용 비밀번호를 저장할 수 없으므로 다음 항목은 내보내기에 포함되지 않습니다: { $names }
export-orphaned-otp-omitted = 경고: 다음 일회용 비밀번호에는 같은 이름의 비밀이 없어 내보내기에 포함되지 않습니다: { $names }
export-written-to-file = 내보내기를 '{ $path }'에 작성했습니다
export-google-csv-no-password-omitted = 경고: 이 비밀에는 비밀번호가 없어 내보내기에 포함되지 않습니다: { $names }
export-google-csv-no-url = 경고: 이 비밀에는 URL이 없으며, Google 비밀번호 관리자는 파일을 가져올 때 이러한 행을 건너뜁니다: { $names }
export-google-csv-otp-omitted = 경고: Google 비밀번호 관리자는 일회용 비밀번호를 저장할 수 없으므로 다음은 내보내기에 포함되지 않습니다: { $names }
import-finished = 가져온 비밀: { $count }
import-skipped-existing = 이 비밀은 이미 존재하여 유지했습니다: { $names }
import-bitwarden-not-logins = 경고: 이 항목은 로그인이 아니므로 제외했습니다: { $names }
import-bitwarden-no-password = 경고: 이 로그인에는 비밀번호가 없어 제외했습니다: { $names }
import-store-nested-recipients = 경고: 이 디렉터리에는 자체 수신자가 있지만 옮기지 않았으므로 이제 저장소의 모든 수신자가 해당 비밀을 읽을 수 있습니다: { $directories }
import-store-recipients-not-carried = 경고: 저장소가 pasejo 서버에 있으므로 '{ $path }'의 수신자를 옮기지 않았습니다.

## 병합 충돌

merge-conflict-recipient-names = 공개 키 '{ $public_key }'의 수신자에 병합 충돌: 이름 '{ $first_name }'와(과) '{ $second_name }'(이)가 다릅니다
merge-conflict-recipient-removed-and-renamed = 공개 키 '{ $public_key }'의 수신자에 병합 충돌: 한 버전에서 제거되었고, 다른 버전에서 '{ $new_name }'(으)로 이름이 변경되었습니다
merge-conflict-values = '{ $secret_path }'의 { $value_type }에 병합 충돌: 두 버전의 값이 다릅니다
merge-conflict-removed-and-modified = '{ $secret_path }'의 { $value_type }에 병합 충돌: 한 버전에서 { $value_type }(이)가 제거되었고, 다른 버전에서 수정되었습니다

## 목록 출력 (stdout)

list-global-identity = 전역: { $identity_file }
list-store-identity = 저장소: { $identity_file }
list-store-identity-also-global = 저장소: { $identity_file } (전역에도 등록됨)
list-global-pull-hook = 전역 pull: { $command }
list-global-push-hook = 전역 push: { $command }
list-store-pull-hook = 저장소 pull: { $command }
list-store-push-hook = 저장소 push: { $command }
list-store = { $is_default ->
    [true] { $store_name }: { $store_path } (기본)
   *[false] { $store_name }: { $store_path }
  }
password-strength = { $secret_path }: { $score }/100
secret-search-match =
    { $key }:
    { $value }

## 클립보드

clipboard-read-for-compare-failed = 비교를 위해 클립보드를 읽지 못했습니다: { $error }
clipboard-ctrlc-handler-install-failed = Ctrl-C 핸들러를 설치하지 못했습니다: { $error }. 클립보드는 설정된 시간 초과 후에만 지워집니다.
clipboard-clear-failed = 클립보드를 지우지 못했습니다: { $error }
clipboard-manual-clear-required = 클립보드를 자동으로 지우지 못했습니다 — 지금 수동으로 지워 주세요.
clipboard-notification-dispatch-failed = 클립보드 지우기 알림을 표시하지 못했습니다: { $error }
clipboard-drop-clear-failed = 정리 중 클립보드를 지우지 못했습니다: { $error }
clipboard-notification-cleared = { $cancelled ->
    [true] 클립보드를 지웠습니다 (취소됨)
   *[false] 클립보드를 지웠습니다
  }
clipboard-notification-unchanged = { $cancelled ->
    [true] 클립보드를 그대로 두었습니다 (다른 항목을 복사했습니다) (취소됨)
   *[false] 클립보드를 그대로 두었습니다 (다른 항목을 복사했습니다)
  }
clipboard-notification-forcibly-cleared = { $cancelled ->
    [true] 클립보드를 지웠습니다 (내용을 확인할 수 없습니다) (취소됨)
   *[false] 클립보드를 지웠습니다 (내용을 확인할 수 없습니다)
  }
clipboard-notification-failed = { $cancelled ->
    [true] 클립보드를 지우지 못했습니다! 수동으로 지워 주세요. (취소됨)
   *[false] 클립보드를 지우지 못했습니다! 수동으로 지워 주세요.
  }

## 프롬프트

prompt-enter-secret = { $secret_path }의 비밀을 입력하세요:
prompt-could-not-read-secret = { $secret_path }의 비밀을 읽을 수 없습니다
error-editor-launch-failed = 편집기 '{ $editor }'을(를) 시작할 수 없습니다
error-editor-exited-unsuccessfully = 편집기 '{ $editor }'이(가) 정상적으로 종료되지 않아 비밀이 변경되지 않았습니다
error-editor-file-not-utf8 = 편집된 비밀이 유효한 UTF-8이 아닙니다
error-editor-file-create-failed = '{ $path }'에 편집기용 임시 파일을 만들 수 없습니다
editor-file-in-temp-dir = $XDG_RUNTIME_DIR와 /dev/shm을 모두 사용할 수 없으므로 편집기가 실행되는 동안 비밀이 '{ $path }'의 파일에 기록됩니다. 이 디렉터리는 디스크에 저장될 수 있습니다.
editor-file-cleanup-failed = 편집기 임시 파일 '{ $path }'을(를) 덮어쓰고 제거할 수 없습니다: { $error }
error-editor-exited-with-status = 편집기 '{ $editor }'이(가) 상태 { $code }(으)로 종료되어 비밀이 변경되지 않았습니다
error-editor-killed-by-signal = 편집기 '{ $editor }'이(가) 시그널 { $signal }에 의해 종료되어 비밀이 변경되지 않았습니다
error-editor-interrupted = 편집기 '{ $editor }'이(가) 열려 있는 동안 pasejo가 중단되어 비밀이 변경되지 않았습니다
error-editor-file-missing = 편집기가 비밀이 담긴 파일을 제거하여 비밀이 변경되지 않았습니다
error-editor-file-replaced = 편집기가 비밀이 담긴 파일을 일반 파일이 아닌 것으로 바꾸어 비밀이 변경되지 않았습니다
error-editor-file-read-failed = '{ $path }'에서 편집된 비밀을 읽을 수 없습니다
error-editor-secret-empty = 편집된 비밀이 비어 있어 아무것도 저장하지 않았습니다. 비밀을 제거하려면 'pasejo secret remove'를 사용하세요.
editor-ctrlc-handler-install-failed = Ctrl-C 핸들러를 설치하지 못했습니다: { $error }. 편집기가 열려 있는 동안 Ctrl-C를 누르면 임시 파일을 제거하지 않고 pasejo가 종료됩니다.
prompt-overwrite-secret = 기존 비밀을 덮어쓰시겠습니까?
prompt-remove-secret = 기존 비밀을 제거하시겠습니까?
prompt-overwrite-one-time-password = 기존 일회용 비밀번호를 덮어쓰시겠습니까?
prompt-remove-one-time-password = 기존 일회용 비밀번호를 제거하시겠습니까?

## 오류 메시지

error-cannot-get-user-confirmation = 사용자 확인을 가져올 수 없습니다
error-no-confirmation-from-non-terminal = 터미널이 아닌 입력에서는 사용자 확인을 가져올 수 없습니다. 확인을 건너뛰려면 --force를 사용하세요.
error-could-not-load-configuration = 구성을 불러올 수 없습니다
error-store-does-not-exist = 이름 '{ $store_name }'을(를) 가진 저장소가 구성에 존재하지 않습니다
error-invalid-line-number = '{ $input }'은(는) 유효한 줄 번호가 아닙니다
error-line-number-must-not-be-zero = 줄 번호는 0이 될 수 없습니다. 첫 번째 줄은 1, 마지막 줄은 -1을 사용하세요
error-invalid-count = '{ $input }'은(는) 유효한 개수가 아닙니다
error-count-must-not-be-zero = 개수는 0이 될 수 없습니다. 첫 번째 줄을 건너뛰려면 1을 사용하세요
error-file-does-not-exist = 파일 '{ $input }'이(가) 존재하지 않습니다
error-secret-already-exists = 비밀이 이미 { $secret_path }에 존재합니다. 덮어쓰려면 --force를 사용하세요.
error-secret-already-exists-overwrite-or-inplace = 비밀이 이미 { $secret_path }에 존재합니다. 완전히 덮어쓰려면 --force, 첫 번째 줄만 수정하려면 --inplace를 사용하세요.
error-password-length-zero = 비밀번호 길이는 0일 수 없습니다
error-password-length-too-short = 비밀번호 길이가 필요한 문자 종류에 비해 너무 짧습니다
error-password-no-character-kinds = 최소 한 종류의 문자를 활성화해야 합니다
error-password-generation-failed = 비밀번호를 생성할 수 없습니다: { $reason }
error-no-secret-found = '{ $secret_path }'에서 비밀을 찾을 수 없습니다
error-not-allowed-to-remove-secret = { $secret_path }의 비밀 제거가 허용되지 않습니다. 덮어쓰려면 --force를 사용하세요.
error-secret-does-not-exist-for-edit = { $secret_path }에 비밀이 존재하지 않습니다. 생성하려면 'pasejo secret add'를 사용하세요.
error-one-time-password-already-exists = 일회용 비밀번호가 이미 { $password_path }에 존재합니다. 덮어쓰려면 --force를 사용하세요.
error-not-allowed-to-remove-one-time-password = { $password_path }의 일회용 비밀번호 제거가 허용되지 않습니다. 덮어쓰려면 --force를 사용하세요.
error-no-one-time-password-found = '{ $password_path }'에서 일회용 비밀번호를 찾을 수 없습니다
error-invalid-one-time-password-secret = 일회용 비밀번호의 시크릿은 비어 있지 않은 base32 문자열(문자 A-Z와 숫자 2-7)이어야 합니다
error-invalid-otpauth-url = otpauth URL이 유효한 일회용 비밀번호를 나타내지 않습니다
error-hotp-counter-exhausted = HOTP 카운터가 최대값에 도달하여 더 이상 증가할 수 없습니다
error-no-store-in-configuration = 구성에서 저장소를 찾을 수 없습니다. 먼저 'pasejo store add ...'를 실행하여 추가하세요
error-unknown-store = 저장소 '{ $store_name }'이(가) 구성에 없습니다. 'pasejo store list'를 실행하여 구성된 저장소를 확인하세요.
error-decrypt-requires-yes-i-know = 복호화를 거부했습니다: 모든 비밀이 평문으로 stdout에 출력됩니다. 확인을 위해 --yes-i-know를 전달하세요.
error-no-store-or-global = 구성에서 저장소를 찾을 수 없고 --global 플래그도 지정되지 않았습니다. 먼저 'pasejo store add ...'를 실행하여 추가하세요
error-store-name-already-exists = 저장소 이름이 이미 존재합니다. 다른 이름을 사용하세요.
error-store-path-is-directory = 디렉터리를 저장소 경로로 사용할 수 없습니다. 파일 경로를 사용하세요.
error-cannot-create-store-path = 저장소 경로를 생성할 수 없습니다. 경로를 확인하고 다시 시도하세요.
error-cannot-get-store-parent = 저장소 경로의 상위 디렉터리를 가져올 수 없습니다. 경로를 확인하고 다시 시도하세요.
error-cannot-identify-store = 저장소를 식별할 수 없습니다. 기본 저장소를 설정하거나 --store로 저장소를 지정하거나 --global로 전역 ID를 설정하세요.
error-identity-file-already-added = '--file <FILE>'에 대한 잘못된 값 '{ $file }': 파일이 이미 신원으로 추가되었습니다
error-identity-file-not-known = '--file <FILE>'에 대한 잘못된 값 '{ $file }': 파일이 알려진 신원과 일치하지 않습니다
error-identity-did-you-mean = '{ $stored }'을(를) 말씀하신 건가요? 신원 경로는 정확히 일치해야 합니다.
error-no-identity-files-to-decrypt = 복호화할 ID 파일이 없습니다. 저장소 초기화를 완료하려면 ID를 하나 이상 추가하세요.
error-invalid-ssh-public-key-format = 유효하지 않은 SSH 공개 키 형식
error-username-empty = 사용자 이름은 비어 있을 수 없습니다
error-username-contains-dotdot = 유효하지 않은 사용자 이름 '{ $username }': '..'을(를) 포함할 수 없습니다
error-username-invalid-character = 유효하지 않은 사용자 이름 '{ $username }': ASCII 문자 또는 숫자로 시작해야 하며 ASCII 문자, 숫자, '-', '_', '.'만 포함할 수 있습니다
error-no-public-key-found-in-file = '{ $filename }'에서 공개 키를 찾을 수 없습니다
error-no-public-keys-for-user = { $provider } 사용자 '{ $username }'에게 수신자로 추가할 공개 SSH 키가 없습니다
error-no-public-key-source = 공개 키의 소스를 하나 이상 지정해야 합니다
error-no-qrcode-found = '{ $qrcode }'에서 QR 코드를 찾을 수 없습니다
error-failed-to-decode-qrcode = '{ $qrcode }'의 QR 코드 디코딩 실패
error-qr-sandbox-failed = 샌드박스에서 QR 코드 디코더를 실행할 수 없습니다
error-qr-sandbox-child-signal = QR 코드 디코더가 시그널 { $signal }에 의해 종료되었습니다
error-qr-sandbox-not-enforced = QR 코드 디코더 샌드박스를 적용할 수 없습니다. 실행 중인 커널이 Landlock을 지원하지 않습니다
error-cannot-determine-store-name = 저장소 이름을 확인할 수 없습니다
error-cannot-parse-hook-command = 명령을 파싱할 수 없습니다: { $command }
error-empty-hook-command = 빈 훅 명령: { $command }
error-failed-to-run-hook = 훅 { $command } 실행 실패
error-hook-failed-no-detail = 훅 { $command } 실패 (종료 { $exit })
error-hook-failed-with-detail = 훅 { $command } 실패 (종료 { $exit }): { $detail }
error-cannot-determine-store-parent-path = 저장소 경로 { $path }의 상위를 확인할 수 없습니다
error-store-path-not-utf8 = 토큰 { $token }에서 %p를 대체할 수 없습니다: 저장소 경로 { $path }은(는) 유효한 UTF-8이 아닙니다
error-merge-conflict-recipients = 수신자에서 병합 충돌이 감지되었습니다. 수동으로 해결하세요.
error-merge-conflict = { $value_type }s에서 병합 충돌이 감지되었습니다. 수동으로 해결하세요.
error-recipient-not-found-in-store = 수신자를 저장소에서 찾을 수 없습니다
error-cannot-remove-last-recipient = 저장소에서 마지막 수신자를 제거할 수 없습니다. 이 수신자를 제거하기 전에 새 수신자를 추가하세요.
error-recipients-mix-post-quantum-and-classic = 포스트 양자 수신자 '{ $post_quantum }'는 기존 방식 수신자 '{ $classic }'와 함께 사용할 수 없습니다. 기존 방식 수신자의 키를 깨는 사람은 저장소를 복호화할 수 있기 때문입니다. 'pasejo recipient add --replace ...'로 모든 수신자를 한 번에 교체하세요.
error-replacement-locks-identities-out = 저장소의 어떤 ID도 새 수신자에게 암호화된 저장소를 복호화할 수 없으므로 저장소를 변경하지 않았습니다. 먼저 'pasejo identity add ...'로 새 수신자 중 하나의 ID를 추가하세요.
error-classic-recipient-needs-allow-classic = 수신자 '{ $recipient }'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 양자 내성 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 저장소를 허용하세요.
error-cannot-decrypt-common-ancestor-store = 공통 조상 저장소를 복호화할 수 없습니다
error-cannot-decrypt-current-version-store = 현재 버전 저장소를 복호화할 수 없습니다
error-cannot-decrypt-other-version-store = 다른 버전 저장소를 복호화할 수 없습니다
error-cannot-read-file = '{ $path }'의 파일을 읽을 수 없습니다
error-import-csv-unreadable = 이 파일은 읽을 수 있는 CSV 파일이 아닙니다.
error-import-csv-missing-column = 파일에 { $column } 열이 없습니다.
error-import-csv-duplicate-column = 파일에 { $column } 열이 둘 이상 있습니다.
error-import-csv-missing-password = 이 행에는 비밀번호가 없습니다 (줄 { $lines }). 아무것도 가져오지 않았습니다.
error-import-csv-line-break = 이 행의 이름, URL, 사용자 이름 또는 비밀번호에 줄바꿈이 있습니다 (줄 { $lines }). 아무것도 가져오지 않았습니다.
error-import-csv-missing-name = 이 행에는 이름도 호스트가 있는 URL도 없습니다 (줄 { $lines }). 아무것도 가져오지 않았습니다.
error-import-secrets-exist = 이 비밀은 이미 존재합니다: { $names }. 덮어쓰려면 --force, 유지하려면 --skip-existing을 사용하세요. 아무것도 가져오지 않았습니다.
error-import-bitwarden-unreadable = 이 파일은 읽을 수 있는 Bitwarden JSON 내보내기가 아닙니다.
error-import-bitwarden-encrypted = 이 파일은 암호화된 Bitwarden 내보내기입니다. 보관함을 암호화되지 않은 JSON 형식으로 다시 내보내세요.
error-import-missing-password = 이 항목에는 비밀번호가 없습니다: { $entries }. 아무것도 가져오지 않았습니다.
error-import-line-break = 이 항목의 이름, URL, 사용자 이름, 비밀번호 또는 일회용 비밀번호에 줄바꿈이 있습니다: { $entries }. 아무것도 가져오지 않았습니다.
error-import-missing-name = 이 항목에는 이름도 호스트가 있는 URL도 없습니다: { $entries }. 아무것도 가져오지 않았습니다.
error-import-invalid-otp = 이 비밀의 일회용 비밀번호는 유효한 otpauth URL이 아닙니다: { $names }. 아무것도 가져오지 않았습니다.
error-import-store-empty = '{ $path }'에 { $extension } 파일이 없습니다. 아무것도 가져오지 않았습니다.
error-import-store-cannot-decrypt = '{ $path }'을(를) 복호화할 수 없습니다. 아무것도 가져오지 않았습니다.
error-import-store-not-text = '{ $path }'을(를) 복호화한 내용이 UTF-8 텍스트가 아닙니다. 아무것도 가져오지 않았습니다.
error-import-gpg-not-started = '{ $program }'을(를) 실행할 수 없습니다. GnuPG를 설치하거나 --gpg로 프로그램을 지정하세요. 아무것도 가져오지 않았습니다.
error-import-gpg-failed = gpg가 '{ $path }'을(를) 복호화하지 못했습니다 (종료 코드 { $code }). 아무것도 가져오지 않았습니다.
error-downloading-public-key-failed = { $provider }에서 공개 키 다운로드 실패
error-download-user-not-found = { $provider }에 '{ $username }' 사용자가 없습니다
error-download-rate-limited = { $provider }에서 요청 속도를 제한했습니다. 잠시 후 다시 시도하세요
error-download-server-error = { $provider }에서 오류를 반환했습니다 (HTTP { $status })
error-download-timeout = { $provider }에서 공개 키를 다운로드하는 동안 시간이 초과되었습니다. 연결을 확인하거나 key-download-timeout-seconds를 늘리세요
error-cannot-determine-parent-directory = { $path }의 상위 디렉터리를 확인할 수 없습니다
error-failed-to-create-directory = 디렉터리 { $path } 생성 실패
error-failed-to-write-file = { $path } 쓰기 실패
error-failed-to-fsync-file = { $path } fsync 실패
error-failed-to-rename-file = { $from }을(를) { $to }(으)로 이름 바꾸기 실패
error-failed-to-create-file = { $path } 생성 실패
error-could-not-resolve-config-path = 구성의 절대 경로를 확인할 수 없었습니다
error-could-not-determine-config-path = 구성 경로를 확인할 수 없었습니다
error-could-not-resolve-store-path = 저장소의 절대 경로를 확인할 수 없었습니다
error-could-not-create-config-dir = 구성 디렉터리를 생성할 수 없었습니다
error-could-not-migrate-legacy-config = 레거시 구성 파일을 마이그레이션할 수 없었습니다
error-could-not-move-file = 파일을 이동할 수 없었습니다
error-could-not-copy-file = 파일을 복사할 수 없었습니다
error-could-not-remove-source-after-copy = 복사 후 원본 파일을 제거할 수 없었습니다
error-could-not-read-configuration = 구성을 읽을 수 없었습니다
error-could-not-serialize-migrated-config = 마이그레이션된 구성을 직렬화할 수 없었습니다
error-could-not-store-configuration = 구성을 저장할 수 없었습니다
error-could-not-load-migrated-config = 마이그레이션된 구성을 불러올 수 없었습니다
error-could-not-serialize-configuration = 구성을 직렬화할 수 없었습니다
error-config-not-valid-toml = { $path }의 구성 파일이 유효한 TOML이 아닙니다
error-config-invalid-integer = 옵션 '{ $option }'의 값 '{ $value }'이(가) 잘못되었습니다. 음이 아닌 정수를 입력하세요
error-config-invalid-boolean = 옵션 '{ $option }'의 값 '{ $value }'이(가) 잘못되었습니다. true, false, 1, 0, yes, no, y, n 중 하나를 입력하세요
error-could-not-open-store-for-lock = 잠금을 위해 저장소 파일을 열 수 없었습니다: { $path }
error-could-not-acquire-store-lock = 저장소 파일의 잠금을 획득할 수 없었습니다: { $path }
error-store-lock-wait-timed-out = 저장소 파일의 잠금을 기다리는 동안 시간이 초과되었습니다: { $path }
error-cannot-encrypt-store = 저장소를 암호화할 수 없습니다
error-failed-to-run-command = 명령 { $binary } 실행 실패
error-command-exited-with = 명령 { $binary }이(가) { $exit }(으)로 종료되었습니다
error-no-field-found = 비밀 '{ $secret_path }'에 필드 '{ $field }'이(가) 없습니다
error-no-line-found = 비밀 '{ $secret_path }'에 { $line }번째 줄이 없습니다
error-value-unresolved = '{ $name }'의 값을 확인할 수 없습니다
error-env-assignment-invalid = '{ $input }'은(는) VARIABLE=SECRET 형식이 아닙니다
error-env-field-assignment-invalid = '{ $input }'은(는) VARIABLE=SECRET=FIELD 형식이 아닙니다
error-env-variable-name-invalid = '{ $variable }'은(는) 유효한 환경 변수 이름이 아닙니다. 문자, 숫자, 밑줄을 사용하고 숫자로 시작하지 마세요
error-env-variable-duplicate = 환경 변수 { $variable }이(가) 두 번 이상 지정되었습니다
error-env-reference-line-and-field = { $variable }의 참조에 'line'과 'field'가 모두 설정되어 있습니다
error-resolve-input-invalid = 표준 입력에서 비밀 참조를 읽을 수 없습니다
exec-value-too-short-to-redact = { $variable }의 값은 { $length }자보다 짧아서 가려지지 않습니다
exec-value-short-may-match-other-output = { $variable }의 값은 { $length }자보다 짧아서 관련 없는 출력과 일치해 그곳에서도 치환될 수 있습니다
error-browser-host-requires-pipe = 브라우저 호스트는 연결된 브라우저 확장으로부터 파이프된 표준 입력이 필요합니다. 이 명령은 브라우저의 네이티브 메시징 매니페스트를 통해 실행하세요. 터미널에서 직접 실행하지 마세요.
error-browser-store-file-missing = 저장소 파일이 존재하지 않습니다: { $path }
error-browser-identity-passphrase-protected = 브라우저 호스트는 암호화된 아이덴티티의 암호 문구를 요청할 수 없습니다. 이 저장소에는 암호화되지 않았거나 플러그인 기반인 아이덴티티를 사용하세요.
prompt-browser-host-pinentry = PIN 또는 암호 문구
prompt-passkey-verify-sign-in = 패스키 '{ $name }'(으)로 { $rp_id }에 로그인
prompt-passkey-verify-create = { $rp_id }용 패스키 만들기
error-browser-message-too-large = { $length }바이트 메시지가 네이티브 메시징 한도 { $limit }바이트를 초과합니다
error-browser-response-too-large = { $length }바이트 응답이 네이티브 메시징 한도 { $limit }바이트를 초과합니다
error-browser-install-manifest-no-browser = 네이티브 메시징 매니페스트를 설치할 --browser를 최소 하나 이상 지정하세요.
error-browser-install-manifest-needs-extension-id = Chromium 계열 브라우저의 확장 프로그램 ID는 압축 해제된 확장 프로그램의 공개 키에서 파생되므로 브라우저 '{ $browser }'에는 --extension-id가 필요합니다.
error-browser-install-manifest-extension-id-multiple-browsers = 각 브라우저에는 고유한 확장 프로그램 ID가 필요하므로 --extension-id는 둘 이상의 --browser와 함께 사용할 수 없습니다. 브라우저마다 명령을 한 번씩 실행하세요.
error-browser-install-manifest-unsupported-os = '{ $os }'에서는 네이티브 메시징 매니페스트 설치를 지원하지 않습니다.
error-browser-install-manifest-registry-failed = 네이티브 메시징 레지스트리 키 '{ $key }'를 쓸 수 없습니다
error-browser-install-manifest-no-home-dir = 사용자의 홈 디렉터리를 확인할 수 없습니다.
error-browser-install-manifest-no-data-dir = 사용자의 데이터 디렉터리를 확인할 수 없습니다.
error-browser-install-manifest-no-current-exe = 실행 중인 pasejo 바이너리의 경로를 확인할 수 없습니다.
browser-install-manifest-written = '{ $browser }'의 네이티브 메시징 매니페스트를 '{ $path }'에 작성했습니다
browser-install-manifest-print-wrapper-note = 참고: 출력된 매니페스트는 '{ $path }'의 래퍼 스크립트를 참조하지만 이 명령은 해당 스크립트를 설치하지 않았습니다. 대신 기존 실행 파일을 참조하려면 --binary를 사용하세요.
error-browser-install-manifest-invalid-env = --env 항목 '{ $entry }'이(가) KEY=VALUE 형식이 아닙니다.
error-browser-install-manifest-invalid-env-name = --env 이름 '{ $name }'은(는) 유효한 POSIX 환경 변수 이름이 아닙니다(문자 또는 밑줄로 시작하고 문자, 숫자, 밑줄만 포함해야 합니다).
error-browser-install-manifest-invalid-env-value-windows = '{ $name }'의 --env 값은 Windows 래퍼에 쓸 수 없습니다. 큰따옴표 또는 줄 바꿈이 포함되어 있습니다.
error-browser-install-manifest-invalid-host-name = --host-name '{ $name }'은(는) { $browser }에 유효한 네이티브 메시징 호스트 이름이 아닙니다. 문자, 숫자, 밑줄로 된 부분을 점으로 구분해야 하며, firefox를 제외한 모든 브라우저에서는 소문자여야 합니다.
error-browser-install-manifest-invalid-extension-id = --extension-id '{ $id }'은(는) 올바른 확장 프로그램 ID가 아닙니다. ASCII 문자, 숫자, '@', '.', '_', '-', 중괄호만 사용할 수 있습니다.
error-provider-requires-pipe = pasejo provider는 표준 입력과 표준 출력으로 secretspec과 통신하며 secretspec이 실행합니다. 'pasejo provider register'를 한 번 실행한 다음 secretspec에서 pasejo:// 공급자 URI로 pasejo를 선택하세요.
error-provider-session-failed = secretspec 공급자 세션이 실패했습니다.
error-provider-register-invalid-scheme = '{ $scheme }'은(는) 올바른 secretspec 공급자 스킴이 아닙니다. 소문자로 시작해야 하며 소문자, 숫자, '-'만 포함할 수 있습니다.
error-provider-register-no-directory = secretspec이 공급자 등록을 읽는 디렉터리를 확인할 수 없습니다.
error-provider-register-write-failed = secretspec 공급자 등록 { $path }을(를) 쓸 수 없습니다
provider-register-writable-directory = 그룹이나 다른 사용자가 { $path }에 쓸 수 있는 동안 secretspec은 이 등록을 거부합니다. 'chmod go-w "{ $path }"'로 해결할 수 있습니다.
provider-register-foreign-directory = { $path }의 소유자가 본인이나 root가 아닌 동안 secretspec은 이 등록을 거부합니다.
provider-register-writable-executable = 그룹이나 다른 사용자가 { $path }에 쓸 수 있는 동안 secretspec은 이 파일의 실행을 거부합니다. 'chmod go-w "{ $path }"'로 해결할 수 있습니다.
provider-registered = { $scheme }:// 공급자 URI용으로 pasejo를 secretspec에 등록했습니다: { $path }
error-identity-passphrase-needs-terminal = 이 저장소의 모든 ID가 암호 문구로 보호되어 있으며 여기서는 이를 요청할 수 없습니다. 이 저장소에는 암호화되지 않았거나 플러그인 기반인 ID를 사용하세요.
error-identity-passphrase-needs-pinentry = 이 저장소의 모든 ID가 암호 문구로 보호되어 있습니다. stderr가 터미널이 아니면 pasejo는 pinentry로 암호 문구를 요청하지만 pinentry를 찾을 수 없습니다. pinentry를 설치하거나 PINENTRY_PROGRAM을 설정하거나 터미널에서 명령을 실행하세요.
error-browser-release-log-lock = 브라우저 제공 기록을 잠글 수 없습니다: { $path }
error-browser-release-log-no-data-dir = 브라우저 제공 기록의 데이터 디렉터리를 확인할 수 없습니다.
error-browser-release-log-failed = 브라우저 제공 기록에 남길 수 없어 자격 증명을 보내지 않았습니다.
error-browser-caller-not-allowed = 브라우저 확장 프로그램 '{ $caller }'은(는) 이 pasejo 호스트를 사용할 수 없습니다. 이 확장 프로그램에 대해 `pasejo browser install-manifest`를 실행하거나 --allowed-caller로 추가하세요.
error-browser-caller-unnamed = 브라우저가 이 pasejo 호스트를 시작한 확장 프로그램을 알려 주지 않아 --allowed-caller와 대조할 수 없습니다.
browser-log-empty = 아직 브라우저에 제공된 자격 증명이 없습니다.
browser-log-unreadable-lines = 브라우저 제공 기록에서 읽을 수 없는 { $count }줄을 건너뛰었습니다.
browser-log-header-time = 시간
browser-log-header-domain = 도메인
browser-log-header-store = 저장소
browser-log-header-secret = 비밀
browser-log-header-caller = 호출자
browser-log-header-kind = 종류
browser-log-kind-password = 비밀번호
browser-log-kind-passkey = 패스키
browser-log-kind-passkey-prf = 패스키 (PRF)

## Remote stores
error-invalid-date = '{ $value }'은(는) YYYY-MM-DD 형식의 날짜가 아닙니다.
error-invalid-webhook-url = '{ $value }'은(는) http 또는 https URL이 아닙니다.
error-remote-actions-failed = 대기 중인 작업 일부가 실패했습니다.
error-remote-bad-request = 서버가 요청을 받아들이지 않았습니다.
error-remote-checkpoint-key-changed = { $url }의 체크포인트 키가 첫 로그인 때 고정한 키와 다릅니다. 서버가 교체되었을 수 있으니 다시 로그인하기 전에 운영자에게 확인하세요.
error-remote-concurrent-change = 다른 사람이 동시에 '{ $name }'을(를) 변경했습니다. 새 버전에 변경을 적용하려면 명령을 다시 실행하세요.
error-remote-conflict = 서버에 더 새로운 버전이 있습니다. 명령을 다시 실행하세요.
error-remote-attestation-file = { $reason ->
        [unreadable] { $file }에 PEM 인증서가 없습니다.
        [length] { $file }에는 인증서가 정확히 두 개 있어야 합니다. YubiKey 슬롯의 증명, 그다음 슬롯 f9에 있는 YubiKey 자체 인증서입니다.
        [foreign] { $file }의 증명은 수신자 { $recipient }가 아닌 다른 키에 대한 것입니다.
       *[invalid] { $file }의 증명을 Yubico의 PIV 앵커로 검증할 수 없습니다.
    }
error-remote-attestation-yubikey = { $reason ->
        [not-yubikey] { $recipient }은(는) age-plugin-yubikey 수신자가 아니므로 YubiKey가 증명할 수 없습니다.
        [unsupported] 이 pasejo는 YubiKey 지원 없이 빌드되었습니다. ykman으로 증명을 기록한 뒤 --attestation으로 전달하세요.
        [no-yubikey] { $recipient }을(를) 증명할 YubiKey에 PC/SC로 연결할 수 없습니다.
        [no-slot] 연결된 YubiKey 중 { $recipient }의 키를 가진 것이 없습니다.
        [refused] { $recipient }을(를) 가진 YubiKey가 해당 슬롯을 증명하지 않았습니다.
        [foreign] YubiKey가 수신자 { $recipient }가 아닌 다른 키를 증명했습니다.
       *[invalid] YubiKey의 { $recipient } 증명을 Yubico PIV 앵커로 검증할 수 없습니다.
    }
error-remote-device-attestation = { $device }은(는) 조직이 요구하는 증명을 충족하지 않습니다: { $reason ->
        [missing] 키에 대한 증명이 없습니다.
        [invalid] 증명을 검증할 수 없습니다.
        [foreign] 증명이 기기 자신의 키가 아닌 다른 키를 가리킵니다.
        [unbound] 증명이 X-Wing 키의 ML-KEM 절반을 결속하지 않습니다.
        [software] 증명상 키가 보안 하드웨어에 있지 않습니다.
       *[boot] 조직이 허용하는 운영 체제로 부팅하지 않았습니다.
    }
error-remote-device-user-not-member = { $email }은(는) 조직의 구성원이 아닙니다. 먼저 'pasejo org role { $email } member'로 추가하세요.
error-remote-approval-no-match = 이 승인 코드나 지문을 가진 대기 중인 기기가 없습니다.
error-remote-fingerprint-mismatch = 지문이 일치하지 않습니다. 서버가 보고한 값은 { $expected }입니다.
error-remote-fingerprint-not-confirmed = 지문이 확인되지 않았습니다.
error-remote-fingerprint-required = 지문 { $expected }을(를) 다른 경로로 대조한 다음 --fingerprint로 전달하세요.
error-remote-forbidden = 서버가 거부했습니다. 이 작업에 대한 권한이 없습니다.
error-remote-invalid-id = '{ $value }'은(는) 유효한 식별자가 아닙니다.
error-remote-invalid-recipient = '{ $recipient }'은(는) 서버가 암호화할 수 있는 age 수신자가 아닙니다.
error-remote-login-denied = 브라우저에서 로그인이 거부되었습니다.
error-remote-login-expired = 로그인이 제시간에 승인되지 않았습니다. 'pasejo server login'을 다시 실행하세요.
error-remote-needs-second-admin = 이 변경에는 두 번째 관리자의 서명이 필요합니다.
error-remote-no-data-dir = 이 기기의 키를 보관할 로컬 데이터 디렉터리가 없습니다. PASEJO_DATA_DIR을 설정하세요.
error-remote-no-org = 등록된 조직이 없습니다. 'pasejo org create' 또는 'pasejo org join'을 실행하세요.
error-remote-no-recovery-recipient = 조직 { $org }에는 복구 수신자가 없습니다.
error-remote-no-server = 등록된 서버가 없습니다. 'pasejo server login URL'을 실행하세요.
error-remote-no-session = 이 기기는 로그인되어 있지 않습니다.
error-remote-not-found = 서버가 요청한 대상을 알지 못합니다.
error-remote-outdated = 이 조직은 이것보다 새로운 pasejo를 사용합니다. 이 조직에서 작업하려면 pasejo를 업데이트하세요.
error-remote-server-outdated = 이 서버는 너무 오래되어 저장소의 새 키를 안전하게 저장할 수 없으므로 아무것도 변경되지 않았습니다. 먼저 서버 운영자가 pasejo-server를 업데이트해야 합니다.
error-remote-rotating-device = 이 장치는 자신이 만들 키를 열 수 없으므로 아무것도 변경되지 않았습니다. 'pasejo server keys'로 다른 키를 지정하거나 저장소의 다른 관리자의 장치를 사용하세요.
error-remote-recovery-recipient = 조직의 복구 수신자에 대해 저장소의 키를 암호화할 수 없으므로 아무것도 변경되지 않았습니다. 해당 age 플러그인이 설치된 곳에서 실행하거나 'pasejo org recovery set'으로 교체하세요.
error-remote-policy = 조직의 정책 { $policy }에 의해 금지되어 있습니다.
error-remote-plan-limit = 조직의 요금제로는 더 이상 추가할 수 없습니다. 관리자가 요금제를 변경할 수 있습니다.
error-remote-plan-lapsed = 조직의 구독이 만료되었습니다. 다시 결제될 때까지 접근 권한 취소와 제거, 기존 항목을 하나씩 수정하는 것을 제외하고 읽기 전용입니다.
error-remote-plan-lapsed-limit = 조직의 구독이 만료되었고 오늘 기존 항목을 수정할 수 있는 횟수를 모두 사용했습니다. 내일 또는 다시 결제되는 즉시 다시 수정할 수 있습니다.
error-remote-plan-disabled = 구독이 만료되어 조직이 비활성화되었습니다. 다시 결제될 때까지 관리자는 'pasejo org plan', 'pasejo org billing', 'pasejo org export', 'pasejo org recover'만 사용할 수 있습니다.
error-remote-plan-not-reported = { $url }의 서버는 조직의 요금제를 알려 주지 않습니다.
error-remote-billing-no-portal = { $url }의 서버는 고객 포털을 열지 않습니다.
error-remote-billing-no-subscription = 이 조직의 요금을 내는 구독이 없습니다.
error-remote-billing-unavailable = 고객 포털을 열 수 없습니다. 나중에 다시 시도하세요.
remote-billing-overview = 고객 포털: { $url }
remote-billing-subscription = 구독: { $url }
remote-billing-payment-method = 결제 수단 변경: { $url }
remote-billing-cancel = 구독 해지: { $url }
remote-billing-notice = 이 링크는 비밀번호 없이 결제 제공업체의 포털에 로그인하며 곧 만료됩니다. 지금 하나를 열고 누구와도 공유하지 마세요.
remote-plan-name = 요금제: { $plan }
remote-plan-none = 요금제 없음: 서버가 이 조직에 제한을 두지 않습니다.
remote-plan-unknown = 서버의 카탈로그에 이 요금제가 없으므로 서버 운영자가 수정할 때까지 아무것도 추가할 수 없습니다.
remote-plan-phase = 상태: { $phase ->
    [active] 활성
    [past_due] 결제 연체. 갱신 결제에 실패했습니다. 아직 제한된 것은 없습니다.
    [lapsed] { $lapsed }에 만료됨. 접근 권한 취소와 제거, 기존 항목을 하나씩 수정하는 것을 제외하고 조직은 읽기 전용입니다. 결제하지 않으면 { $disabled }부터 비활성화되고 { $deletable }부터 데이터가 삭제될 수 있습니다.
   *[disabled] { $disabled }부터 비활성화됨. 구독이 { $lapsed }에 만료되었기 때문입니다. 데이터 내보내기와 결제만 가능합니다. { $deletable }부터 데이터가 삭제될 수 있습니다.
}
remote-plan-usage = { $what }: { $used } / { $limit }
remote-plan-usage-unlimited = { $what }: { $used }, 무제한
remote-plan-seats = 사용자 수
remote-plan-devices = 한 사람이 가진 최대 장치 수
remote-plan-stores = 저장소
remote-plan-storage = 저장 용량
remote-plan-at-device-limit = 장치 한도에 도달한 사용자: { $users }
error-remote-invitation-other-org = 이 초대는 { $org }가 아니라 조직 { $invited }에 대한 것입니다.
error-remote-not-logged-in = 이 기기는 { $url }에 로그인되어 있지 않습니다. 'pasejo server login { $url }'을 실행하세요.
error-remote-org-ambiguous = '{ $org }'과(와) 일치하는 조직이 여러 개입니다. 조직 식별자를 전달하세요.
error-remote-org-required = 여러 조직이 등록되어 있습니다. --org로 하나를 선택하세요.
error-remote-pending-device = 이 기기는 조직의 관리자나 승인자의 승인을 기다리고 있습니다.
error-remote-rate-limited = 서버가 다시 시도하기 전에 기다리라고 요청합니다.
error-remote-recipient-required = 이 기기의 age 수신자를 제공하는 전역 ID가 없습니다. --recipient로 전달하세요.
error-remote-rejected = 조직의 구성원 로그가 변경을 거부했습니다.
error-remote-device-not-listed = 어떤 관리자도 이 기기를 해당 머신 사용자의 목록에 올리지 않았습니다. 먼저 관리자가 다이제스트를 목록에 올려야 합니다: { $digest }
error-remote-device-keys-refused = 조직 { $org }이(가) 새 키를 거부하여 어떤 조직에서도 키가 변경되지 않았습니다.
error-remote-workload-role = 이 사용자는 머신으로 기록되어 있으며, 기록된 머신은 구성원만 될 수 있습니다.
error-remote-server-ambiguous = 여러 서버가 등록되어 있습니다. 서버 URL을 지정하세요.
error-remote-server-failed = 서버가 요청에 응답하지 못했습니다.
error-remote-session-rejected = 서버가 더 이상 이 기기의 세션을 받아들이지 않습니다. 'pasejo server login'을 다시 실행하세요.
error-remote-signing-key-unreadable = { $path }에 있는 기기 서명 키를 읽을 수 없습니다.
error-remote-signing-key-outdated = { $path }에 있는 기기 서명 키는 이 pasejo가 요구하는 ML-DSA-87 및 ECDSA P-384 복합 키가 아닙니다. 기기를 다시 등록하세요: 'pasejo server logout --forget'을 실행한 다음 'pasejo server login'을 실행합니다.
error-remote-checkpoint-key-outdated = { $url }에 고정된 체크포인트 키는 이 pasejo가 요구하는 ML-DSA-87 및 ECDSA P-384 복합 키가 아닙니다. 기기를 다시 등록하세요: 'pasejo server logout --forget { $url }'을 실행한 다음 'pasejo server login { $url }'을 실행합니다.
error-remote-device-keys-retired = 조직 { $org }이(가) 이 기기의 등록을 거부했습니다. 서명 키 또는 식별자가 취소된 기기와 같이 조직이 이미 알고 있는 기기의 것이며, 취소된 키는 다시 유효해지지 않습니다. 새 기기 키를 만드세요: 'pasejo server logout --forget { $url }'을 실행한 다음 'pasejo server login { $url }'을 실행하고 다시 참여하세요.
error-remote-store-command-not-applicable = 저장소 '{ $store_name }'은(는) 원격 저장소이므로 수신자, 훅, 병합이 적용되지 않습니다.
error-remote-store-name-taken = '{ $name }'이라는 저장소가 이미 있습니다.
error-remote-store-not-created = 저장소가 만들어지지 않았고 남은 것도 없습니다. 원인을 해결한 뒤 다음을 실행하세요: { $command }
error-remote-store-deletion-proposed = 저장소가 완성되지 않았습니다. 남은 { $store }은(는) 사용할 수 없으며, 이를 삭제하는 제안 { $proposal }은(는) 두 번째 관리자를 기다립니다. 먼저 'pasejo org cosign'으로 공동 서명하게 하세요. 그 전에 조직을 다르게 변경하면 제안이 무효가 됩니다. 삭제가 공동 서명되고 원인이 해결된 뒤 다음을 실행하세요: { $command }
error-remote-store-left-over = 저장소가 완성되지 않았고, 남은 { $store }이(가) 아직 조직에 있을 수 있습니다. 내용은 비어 있고, 다시 시도해도 완성되지 않으며, 조직 요금제의 저장소 수에 포함됩니다. '{ $list }'로 목록에서 볼 수 있습니다. 원인을 해결한 뒤 다음을 실행하세요: { $command }
error-remote-store-not-registered = 저장소가 만들어졌지만 여기에 등록하지 못했습니다. 원인을 해결한 뒤 다음을 실행하세요: { $command }
error-remote-org-created-without-store = 조직 { $org }이(가) 만들어져 여기에 등록되었습니다. 'pasejo org create'를 다시 실행하지 마세요. 두 번째 조직이 만들어집니다.
error-remote-store-required = 저장소 '{ $store_name }'은(는) 원격 저장소가 아닙니다.
error-remote-team-exists = '{ $name }'이라는 팀이 이미 있습니다.
error-remote-too-large = 요청이 서버가 허용하는 크기보다 큽니다.
error-remote-unavailable = 이 기기에는 요청에 필요한 것이 없습니다.
error-remote-unknown-device = 그런 기기가 없습니다: { $device }.
error-remote-unknown-org = '{ $org }'과(와) 일치하는 등록된 조직이 없습니다.
error-remote-unknown-proposal = 식별자가 { $proposal }인 열린 제안이 없습니다.
error-remote-unknown-server = { $url }에 등록된 서버가 없습니다. 'pasejo server login { $url }'을 실행하세요.
error-remote-unknown-store = 조직에 저장소 { $store }이(가) 없습니다.
error-remote-unknown-team = 조직에 '{ $name }'이라는 팀이 없습니다.
error-remote-store-delete-needs-force = 저장소 '{ $name }'을(를) 삭제하려면 확인이 필요합니다. 터미널이 연결되어 있지 않으면 --force를 지정하세요.
error-remote-store-delete-not-confirmed = 저장소 '{ $name }'은(는) 삭제되지 않았습니다.
error-remote-unknown-user = 조직에서 이메일 주소 { $email }을(를) 사용하는 사람이 없습니다.
error-remote-unreachable = 서버에 연결할 수 없습니다.
error-remote-verification-failed = 서버가 반환한 내용을 검증할 수 없습니다. 운영자가 이유를 설명할 때까지 이 서버를 신뢰하지 마세요.
error-remote-workload-token-command-empty = 워크로드 토큰 명령 { $program }이(가) 토큰을 출력하지 않았습니다.
error-remote-workload-token-command-ended = 워크로드 토큰 명령 { $program }이(가) 시그널로 종료되었습니다.
error-remote-workload-token-command-failed = 워크로드 토큰 명령 { $program }이(가) 종료 코드 { $code }(으)로 실패했습니다.
error-remote-workload-token-command-malformed = 워크로드 토큰 명령 '{ $command }'에 프로그램이 없거나 따옴표가 짝이 맞지 않습니다.
error-remote-workload-token-command-not-text = 워크로드 토큰 명령 { $program }이(가) 텍스트가 아닌 내용을 출력했습니다.
error-remote-workload-token-command-timed-out = 워크로드 토큰 명령 { $program }이(가) { $seconds }초 안에 끝나지 않았습니다.
error-remote-workload-token-command-unstartable = 워크로드 토큰 명령 { $program }을(를) 시작할 수 없습니다.
error-remote-workload-token-sources-conflict = { $url }의 등록에 워크로드 토큰 파일과 워크로드 토큰 명령이 모두 지정되어 있습니다. 둘 중 하나를 제거하세요.
error-remote-workload-token-unreadable = { $path }에 있는 워크로드 토큰을 읽을 수 없습니다.
error-remote-workload-source-required = 조직 하나에 로그인하려면 워크로드 토큰이 필요합니다. --workload-token 또는 --workload-token-command를 전달하세요.
error-remote-workload-refused = 서버가 이 조직에 대한 토큰을 받아들이지 않았으며 이유를 알려 주지 않습니다. 토큰에는 다음 대상(audience)이 있어야 합니다: { $audience }
error-remote-workload-unbound = 조직이 이 워크로드에 어떤 머신도 연결하지 않았습니다. 관리자가 'pasejo org workload bind'로 연결합니다.
error-remote-workload-origin = { $url }은(는) https://pasejo.example처럼 서버의 오리진을 나타내지 않습니다.
error-remote-workload-account = 이 머신은 { $url }의 개별 조직에 로그인하며, 이런 세션으로는 계정에 접근할 수 없습니다. 이 명령에는 다른 기기가 필요합니다.
error-remote-workload-invitation = SPIFFE ID로 로그인하는 머신은 이미 구성원이므로 초대를 사용하지 않습니다. --invitation을 빼세요.
error-remote-workload-org-unlisted = 이 머신은 조직 { $org }에 로그인하지 않습니다. 'pasejo server login { $url } --org { $org }'을 실행하세요.
error-remote-workload-not-signed-in = 이 기기는 { $url }에 로그인되어 있지 않습니다. 'pasejo server login { $url } --org { $org }'을 실행하세요.
error-remote-workload-org-required = 이 머신은 { $url }의 여러 조직에 로그인합니다. --org로 하나를 지정하세요.
error-remote-public-origin-needs-org = --public-origin은 조직에 로그인하는 머신에만 적용됩니다. --org도 함께 전달하세요.
error-remote-untrusted-domain = 조직이 도메인 { $domain }을(를) 신뢰하지 않습니다. 먼저 'pasejo org workload trust { $domain }'을 실행하세요.
error-remote-spiffe-id-in-use = 이 SPIFFE ID는 다른 머신에 연결되어 있습니다. 먼저 연결을 해제하세요.
error-remote-invalid-trust-domain = '{ $domain }'은(는) SPIFFE 신뢰 도메인이 아닙니다. 소문자, 숫자, 점, 하이픈, 밑줄 1~255자여야 하며 spiffe://는 붙이지 않습니다.
error-remote-invalid-spiffe-id = '{ $id }'은(는) spiffe://example.org/ci와 같은 워크로드의 SPIFFE ID가 아닙니다.
error-remote-device-listed = 이 기기는 이미 머신의 목록에 있습니다: { $digest }
error-remote-device-digest-revoked = 이 다이제스트의 기기는 해지되었으며 그 키는 다시 사용할 수 없습니다: { $digest }
error-remote-not-workload = 이 사용자는 머신으로 기록되어 있지 않습니다.
error-remote-unknown-fingerprint = '{ $fingerprint }'은(는) 이 머신의 활성 기기나 대기 중인 기기와 일치하지 않습니다. 기기가 등록을 요청하기 전에는 그 기기에서 'pasejo server status'가 출력하는 64자리 다이제스트를 지정하세요.
error-remote-user-ambiguous = '{ $name }'에 해당하는 사용자가 여러 명입니다. 대신 다음 식별자 중 하나를 전달하세요: { $ids }
error-remote-unknown-machine = 조직에 머신 '{ $name }'이(가) 없습니다. 'pasejo org workload create'로 만들고 machine:NAME 또는 식별자로 지정하세요.
error-remote-machine-not-member = { $machine }은(는) 아직 조직의 구성원이 아닙니다. 먼저 그 이름으로 'pasejo org workload create'를 실행하세요.
error-remote-machine-name-empty = 머신 이름이 비어 있습니다.
error-remote-machines-not-offered = { $url }의 서버는 조직의 머신 사용자를 제공하지 않습니다.
error-remote-spiffe-id-unbound = 조직이 { $id }에 어떤 머신도 연결하지 않았습니다.
error-remote-trust-not-confirmed = 아무것도 변경되지 않았습니다.
error-remote-trust-needs-yes = 이것은 조직의 첫 SPIFFE 항목입니다. 이후로는 릴리스 2026.12.31까지의 모든 pasejo가 어떤 기기에서든 조직 전체를 거부하며, 나중 항목으로 되돌릴 수 없습니다. 기기를 업데이트한 다음 --yes를 전달하세요.
error-remote-wrong-object-kind = 항목 '{ $name }'에 예상하지 못한 종류의 데이터가 있습니다.
prompt-remote-confirm-fingerprint = { $code ->
        [none] 지문 { $fingerprint }이(가) 상대편에 표시된 지문과 일치합니까?
       *[other] 지문 { $fingerprint }(승인 코드 { $code })이(가) 상대편에 표시된 지문과 일치합니까?
    }
prompt-remote-delete-store = 서버에서 모든 기기의 저장소 '{ $name }'을(를) 삭제하시겠습니까?
remote-action-approve-device = { $user }의 기기 '{ $label }' 승인 (지문 { $fingerprint })
remote-action-cosign-checkpoint = 감사 체크포인트 { $seq }에 공동 서명
remote-action-join-member = { $user }을(를) 구성원으로 추가
remote-action-remove-member = { $user }을(를) 조직에서 제거
remote-action-revoke-grant = 저장소 { $store }에 대한 { $principal }의 권한 철회
remote-action-rotate-epoch = 저장소 { $store }의 키 교체
remote-action-replace-device = { $reason ->
        [attestation-age] 추가된 지 attestation_max_age_seconds 정책이 허용하는 기간을 넘긴 { $user }의 기기 { $device } 교체
       *[key-protection] 키 보호가 key_protection 정책에 미치지 못하는 { $user }의 기기 { $device } 교체
    }
remote-action-sync-team = 팀 { $team }의 구성원 갱신
remote-action-wrap-keys = 기기 { $count }대에 저장소 { $store }의 키 전달
remote-device-state-active = 활성
remote-device-state-pending = 대기 중
remote-action-done = 완료: { $action }
remote-action-skipped = 건너뜀: { $action } ({ $reason })
remote-action-unlisted-device = 어떤 관리자도 다이제스트가 { $digest }인 기기를 해당 머신 사용자의 목록에 올리지 않았습니다
remote-action-failed = 실패: { $action }: { $error }
remote-action-pending = 대기 중: { $action }
remote-audit-line = { $seq }  { $time }  { $actor }  { $action }  { $outcome }  { $store }  { $detail }
remote-device-line = { $id }  { $label }  { $user }  { $fingerprint }  { $state }
remote-user-without-email = { $name } (계정 { $id })
remote-proposal-line = { $proposal }  { $kind }  { $author }
remote-store-line = { $store }  { $label }  { $role }  { $local }
remote-member-line = { $user }  { $role }  { $teams }
remote-team-line = { $team }  { $members }
remote-rotation-item = { $name }
remote-status-server = { $url }: 기기 { $device } ({ $label }), 지문 { $fingerprint }, { $session ->
    [yes] 로그인됨
   *[other] 로그인 안 됨
}
remote-status-account = 패스키와 복구 코드: { $url }
remote-status-org = - 조직 { $name } ({ $org }), 지문 { $fingerprint }
remote-audit-verified = 감사 이벤트 { $events }건과 체크포인트 { $checkpoints }건을 검증했습니다.
remote-audit-anchored = 이벤트 { $seq }까지의 체인은 감사 트리 헤드 { $tree }에 포함되어 있습니다.
remote-audit-not-anchored = 서버가 이 체인을 포함하는 감사 트리 헤드에 아직 서명하지 않았습니다.
remote-change-proposed = 변경 { $kind }에는 두 번째 관리자가 필요합니다. 제안 { $proposal }이(가) 'pasejo org cosign'을 기다립니다.
remote-change-recorded = { $kind }을(를) 구성원 로그에 기록했습니다.
prompt-remote-trust-older-releases = 이것은 조직의 첫 SPIFFE 항목입니다. 이후로는 릴리스 2026.12.31까지의 모든 pasejo가 어떤 기기에서든 조직 전체를 거부하며, 나중 항목으로 되돌릴 수 없습니다. 계속할까요?
remote-workload-audience = 토큰의 대상(audience): { $audience }
remote-device-digest = 이 기기의 다이제스트: { $digest }
remote-device-fingerprint = 이 기기의 지문: { $fingerprint }
remote-status-workload = - 조직 { $org } 로그인: { $session ->
    [yes] 로그인됨
   *[other] 로그인되지 않음
}
remote-no-second-admin = 이 변경에는 두 번째 관리자의 서명이 필요하지만, 서명할 수 있는 기기를 가진 다른 관리자가 없습니다.
remote-drops-workload = { $machine }을(를) 제거하면 SPIFFE ID와 기기 목록이 담긴 기록도 제거됩니다. 다시 돌아오면 일반 사용자가 됩니다.
remote-distrust-unbinds = { $machine }의 { $id } 연결이 사라집니다.
remote-machine-created = 머신 사용자 { $machine }의 식별자는 { $id }입니다.
remote-machine-is-member = { $machine }은(는) 이미 구성원입니다.
remote-workload-unchanged = 구성원 로그에 이미 그렇게 기록되어 있어 아무것도 변경되지 않았습니다.
remote-change-waiting = 같은 변경 { $kind }이(가) 이미 제안되었습니다. 제안 { $proposal }이(가) 'pasejo org cosign'을 기다립니다.
remote-no-workloads = 조직이 신뢰하는 SPIFFE 도메인도, 기록된 머신도 없습니다.
remote-trusted-domain-line = 신뢰하는 도메인 { $domain }
remote-workload-line = { $machine } ({ $id })  { $binding }
remote-workload-not-bound = 연결되지 않음
remote-workload-device-line = - 기기 { $digest }
remote-workload-member-line = { $user }  { $role }  { $teams }  { $id }
remote-device-active = 이 기기는 { $org }에서 활성 상태입니다.
remote-device-pending = 이 기기는 { $org }에서 승인을 기다립니다. 관리자나 승인자에게 식별자 { $device }와 지문 { $fingerprint }을(를) 전달하세요.
remote-device-approval-code = 이 기기의 승인 코드는 { $code }입니다. 본인의 다른 기기에서 'pasejo org approve --fingerprint { $code }'로 승인하거나 관리자나 승인자에게 코드를 전달하세요.
remote-enrollment-refused = 대기 중인 기기 { $device }을(를) 거부했습니다.
remote-own-device-pending = 본인의 기기 '{ $label }'이(가) { $requested }부터 { $org }에서 승인을 기다립니다. 그 기기에 승인 코드 { $code }이(가) 표시되면 'pasejo org approve --org { $id } --fingerprint { $code }'로 승인하세요. 본인의 기기가 아니라면 다른 사람이 본인으로 로그인한 것입니다. 'pasejo org refuse --org { $id } { $device }'로 거부하세요.
remote-own-device-pending-automatic = 본인의 기기 '{ $label }'(승인 코드 { $code })이(가) { $requested }에 { $org } 참여를 요청했습니다. 조직이 기기를 자동으로 승인하므로 아무도 지문을 비교하지 않은 채 승인됩니다. 본인의 기기가 아니라면 다른 사람이 본인으로 로그인한 것입니다. 'pasejo org refuse --org { $id } { $device }'로 거부하세요.
remote-own-devices-more = 본인의 기기 { $count }대가 더 { $org }에서 승인을 기다립니다. 'pasejo org devices --org { $id }'로 목록을 확인하세요.
remote-own-devices-unchecked = 대기 중인 기기를 확인할 수 없습니다: { $error }
remote-logged-in = { $url }에 { $user }(으)로 로그인했습니다.
remote-next-create-with-store = 아직 이 서버의 어떤 조직에도 속해 있지 않습니다. 첫 저장소와 함께 자신의 조직을 만들려면 다음을 실행하세요: { $command }
remote-next-change-keys = 이 서버는 양자 내성 키를 가진 장치만 받아들이는데, 이 장치의 키는 기존 방식입니다. 조직을 만들거나 조직에 참여하기 전에 양자 내성 신원의 수신자를 이 장치에 지정하세요. 그러려면 다음을 실행하세요: { $command }
remote-next-create = 아직 이 서버의 어떤 조직에도 속해 있지 않습니다. 자신의 조직을 만들려면 다음을 실행하세요: { $command }
remote-next-buy = 아직 이 서버의 어떤 조직에도 속해 있지 않습니다. 콘솔에서 조직을 구매할 수 있습니다: { $url }
remote-next-request-access = 이 서버에서는 조직을 초대로만 만들 수 있습니다. 콘솔에서 얼리 액세스를 요청하세요: { $url }
remote-next-request-again = 얼리 액세스 요청이 거절되었습니다. 콘솔에서 다시 요청할 수 있습니다: { $url }
remote-next-request-pending = 얼리 액세스 요청이 서버 운영자의 결정을 기다리고 있습니다. 승인되면 다시 로그인하여 조직을 만드는 방법을 확인하세요.
remote-next-ask-operator = 이 서버에서는 계정으로 조직을 만들 수 없습니다. 운영자에게 계정을 알려 주고 허용해 달라고 요청하세요: { $account }
remote-next-join-invited = 누군가 자신의 조직에 초대했다면 그 조직의 식별자와 지문을 물어보세요. '--invitation TOKEN'은 아직 사용하지 않은 토큰에만 추가하세요. 토큰으로 가입하면 토큰이 사용됩니다. 다음을 실행하세요: { $command }
remote-next-join = 누군가의 조직에 참여하려면 그 조직의 식별자와 지문을 물어본 뒤 다음을 실행하세요: { $command }
remote-org-only-device = 이 장치는 조직의 유일한 장치입니다. 잃어버리면 조직에 접근할 수 없습니다. 종이에 돌아올 방법을 남겨 두려면 다음을 실행하세요: { $command }
remote-logged-out = { $url }에서 로그아웃했습니다.
remote-login-key-fingerprint = 승인 페이지에 로그인 키의 지문 { $fingerprint }이(가) 표시될 때만 승인하세요.
remote-login-visit = 브라우저에서 { $url }을(를) 열고 코드 { $code }을(를) 확인하세요.
remote-no-actions = 대기 중인 작업이 없습니다.
remote-no-proposals = 열린 제안이 없습니다.
remote-no-servers = 등록된 서버가 없습니다.
remote-no-stores = 이 기기에서 볼 수 있는 조직의 저장소가 없습니다.
remote-no-teams = 조직에 팀이 없습니다.
remote-org-created = 식별자 { $org }, 지문 { $fingerprint }(으)로 조직 { $name }을(를) 만들었습니다.
remote-rotation-access-continues = { $user }은(는) 여전히 저장소에 접근할 수 있습니다.
remote-rotation-nothing = { $user }이(가) 가져간 것 중 아직 교체가 필요한 것은 없습니다.
remote-settings-unchanged = 설정이 이미 이 값입니다.
remote-recovery-unchanged = 이미 조직의 복구 수신자입니다.
remote-automatic-approval-warning = 자동 승인을 사용하면 `pasejo org actions --run`이 조직 구성원이 등록한 모든 기기를 아무도 지문을 비교하지 않은 채 추가합니다. 손상된 서버나 ID 공급자는 자신의 기기를 등록하고 저장소 키를 받을 수 있습니다. `pasejo org devices`를 정기적으로 확인하세요.
remote-offline-reads-warning = 오프라인 읽기를 허용하면 기기가 시크릿 사본을 보관하고 서버 없이 읽을 수 있습니다. 이러한 읽기는 기기가 다시 연결된 후 보고할 때만 감사 로그에 기록됩니다. 분실되었거나 손상된 기기는 아무것도 보고하지 않으며, 구성원을 제거해도 그 기기의 사본은 남습니다. 네트워크 없이 읽는 것이 완전한 감사 로그보다 중요한 경우에만 허용하세요.
remote-audit-offline-reads-open = 오프라인 읽기는 { $from }부터 허용되어 있습니다. 오프라인 사본에서의 읽기는 기기가 보고한 범위에서만 이 로그에 표시됩니다.
remote-audit-offline-reads-closed = 오프라인 읽기는 { $from }부터 { $until }까지 허용되었습니다. 그 기간의 오프라인 사본에서의 읽기는 기기가 보고한 범위에서만 이 로그에 표시됩니다.
remote-device-approved-automatically = 조직이 기기를 자동으로 승인하므로 기기 '{ $label }'이(가) 아무도 지문을 비교하지 않은 채 승인되었습니다.
remote-store-added = 원격 저장소 { $label }을(를) '{ $name }'(으)로 등록했습니다.
remote-store-created = 식별자 { $store }(으)로 원격 저장소 '{ $name }'을(를) 만들었습니다.
remote-store-deleted = 원격 저장소 '{ $name }'을(를) 삭제하고 등록을 제거했습니다.
remote-store-migrated = '{ $name }'의 항목 { $count }개를 서버에 복사했습니다. 이제 저장소는 원격 사본을 가리키며 파일 { $path }은(는) 그대로입니다.
remote-store-recovered = { $label }의 항목 { $count }개를 { $path }(으)로 복구했습니다.
remote-store-rekeyed = 항목 { $count }개를 현재 키로 다시 썼습니다.
remote-pq-wrappings-classic-devices = 활성 장치 { $count }개가 기존 방식의 수신자를 가지고 있으며, 'pasejo server keys --recipient age1pq1...'로 키를 변경할 때까지 저장소 키를 받지 않습니다.
remote-classic-key-exchange = 서버 '{ $server }'가 고전적 키 교환 { $group }에 합의했습니다. 연결을 기록한 사람은 양자 컴퓨터로 이를 복호화할 수 있습니다. 운영자에게 X25519MLKEM768을 제공하도록 요청하거나 'pasejo config set require-post-quantum-tls true'로 이러한 연결을 거부하세요.
remote-store-has-classic-wrappings = 서버에 기존 방식의 키로 열리는 원격 저장소 '{ $store_name }'의 키 래핑이 아직 남아 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo store purge'로 삭제하세요.
remote-store-purged = 저장소 '{ $store_name }'의 기존 방식 래핑 { $wrappings }개와 객체 버전 { $objects }개를 삭제했습니다.
remote-device-keys-changed = 조직 '{ $org }'에서 이 장치의 저장소 키는 이제 새 수신자에게 갑니다. 이 장치가 키를 가지고 있던 저장소는 보류 중인 작업이 실행되면 새 키를 받습니다.
remote-recovery-recipient-label = 복구 수신자
error-remote-purge-classic-devices = 저장소 '{ $store_name }'은(는) 아직 기존 방식의 수신자를 위해 키를 래핑합니다: { $devices }. 저장소를 정리하기 전에 해당 장치가 'pasejo server keys'로 키를 변경하거나, 조직이 'pasejo org settings --pq-wrappings true'로 포스트 양자 래핑을 요구해야 합니다.
error-remote-classic-recipient = 조직이 포스트 양자 래핑을 요구합니다. 포스트 양자 수신자(age1pq1..., age1tagpq1...)를 사용하세요.
error-classic-device-recipient-needs-allow-classic = 수신자 '{ $recipient }'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 이 장치가 받는 모든 저장소 키를 복호화할 수 있습니다. 양자 내성 신원 또는 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 장치를 허용하세요.
error-classic-recovery-recipient-needs-allow-classic = 복구 수신자 '{ $recipient }'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 조직의 모든 저장소를 복호화할 수 있습니다. 양자 내성 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 복구 수신자를 허용하세요.
error-founder-classic-recipient-needs-pq-wrappings-false = 이 장치의 수신자 '{ $recipient }'은(는) 기존 방식인데, 새 조직은 양자 내성 장치만 받습니다. 'pasejo server keys --recipient age1pq1...'로 이 장치의 키를 바꾸거나 '--pq-wrappings false'로 기존 방식 키를 허용하는 조직을 만드세요.
remote-org-classic-keys = 조직 '{ $org }'은(는) 장치 또는 복구 수신자의 기존 방식 키 { $count }개에 아직 저장소 키를 주고 있습니다. 양자 컴퓨터로 그중 하나를 깨는 사람은 그 키가 받는 저장소를 복호화할 수 있습니다. 'pasejo server keys --recipient age1pq1...'로 장치를, 'pasejo org recovery set age1pq1...'로 복구 수신자를 옮긴 다음 'pasejo org settings --pq-wrappings true'로 양자 내성 래핑을 요구하고 'pasejo store purge'로 이전 래핑을 삭제하세요.
remote-org-admits-classic-keys = 조직 '{ $org }'은(는) 기존 방식 키를 가진 장치와 복구 수신자를 아직 허용합니다. 'pasejo org settings --pq-wrappings true'로 양자 내성 래핑을 요구하세요.
error-org-export-output-exists = { $path }이(가) 이미 있습니다. 바꾸려면 --force를 지정하세요.
error-org-export-admin-only = 조직 { $org }은(는) 관리자만 내보낼 수 있습니다.
error-org-export-download-failed = 서버에서 아카이브를 읽지 못했습니다.
error-org-export-not-an-archive = 서버가 pasejo 조직 아카이브가 아닌 응답을 보냈습니다.
error-org-export-key-mismatch = 아카이브에 { $url }에 고정된 것과 다른 서버 키가 적혀 있습니다.
org-exported = 조직 { $org }을(를) { $path }(으)로 내보냈습니다. 'pasejo-server import'에는 아래에 출력된 원본 키가 필요합니다.

## Remote administration
error-remote-emergency-unregistered = 긴급 로그인에는 { $url }에 이미 등록된 기기가 필요합니다.
error-remote-unknown-review = 식별자가 { $review }인 접근 검토가 없습니다.
error-remote-not-under-review = { $principal }에게는 검토 { $review }에 해당하는 권한이 없습니다.
remote-emergency-logged-in = 긴급 창을 통해 { $user }(으)로 { $url }에 로그인했습니다({ $expires }까지).
remote-paper-device-created = 지문이 { $fingerprint }인 종이 장치 { $device }를 { $path }에 기록하고 { $count }개 저장소의 키를 감쌌습니다. 파일을 인쇄해 오프라인으로 보관하고 이 컴퓨터에서 삭제하세요.
remote-paper-device-approved = 종이 장치로 { $device }를 승인하고 { $count }개 저장소의 키를 감쌌습니다.
remote-paper-device-revoked = 종이 장치로 { $device }를 폐기했습니다.
remote-device-keys-waiting = { $count }개 저장소가 아직 { $device }에 키를 넘기지 않았습니다. 키를 가진 장치에서 'pasejo org actions --run'을 실행하세요.
remote-device-left-out = { $device }이(가) 저장소의 키를 받지 못했습니다: { $reason ->
        [plugin] 수신자의 age 플러그인이 여기에 설치되어 있지 않습니다. 플러그인이 있는 장치에서 'pasejo org actions --run'을 실행하세요.
        [classic] 수신자가 기존 방식이지만 포스트 양자 수신자가 필요합니다. 소유자가 'pasejo server keys'로 다른 수신자를 설정합니다.
       *[unusable] pasejo가 이 수신자에 대해 암호화할 수 없습니다. 소유자가 'pasejo server keys'로 다른 수신자를 설정합니다.
    }
remote-recovery-left-out = 조직의 복구 수신자가 저장소의 키를 받지 못해 'pasejo org recover'로 이 저장소를 열 수 없습니다: { $reason ->
        [plugin] age 플러그인이 여기에 설치되어 있지 않습니다. 플러그인이 있는 장치에서 'pasejo org actions --run'을 실행하세요.
        [classic] 기존 방식이지만 포스트 양자 수신자가 필요합니다. 'pasejo org recovery set'으로 교체하세요.
       *[unusable] pasejo가 이 수신자에 대해 암호화할 수 없습니다. 'pasejo org recovery set'으로 교체하세요.
    }
remote-paper-keys-not-wrapped = 저장소 { $store }의 키가 { $device }용으로 감싸지지 않았습니다. 키를 가진 장치에서 'pasejo org actions --run'을 실행하세요.
remote-paper-keys-excluded = 정책 key_protection이 종이 장치를 제외하므로 종이 장치에는 저장소 { $store }의 현재 키가 없습니다. 키를 가진 장치에서 'pasejo org actions --run'을 실행하면 { $device }이(가) 키를 받습니다. 그런 장치가 남아 있지 않으면 관리자가 복구 신원으로 저장소를 복호화합니다: 'pasejo org recover'.
error-remote-paper-key-exists = { $path }이(가) 이미 있습니다. 종이 키는 다른 파일을 덮어쓰지 않습니다.
error-remote-paper-key-unwritable = 종이 키 파일 { $path }을(를) 쓸 수 없습니다.
error-remote-paper-key-unreadable = 종이 키 파일 { $path }을(를) 읽을 수 없습니다.
error-remote-paper-key-invalid = { $path }은(는) 종이 키 파일이 아닙니다.
error-remote-paper-requires-admin = { $org }의 관리자만 종이 장치를 추가할 수 있습니다.
error-remote-paper-device-inactive = 종이 장치 { $device }는 { $org }에서 활성 상태가 아닙니다.
error-remote-paper-other-user = 장치 { $device }는 다른 사람의 것입니다. 종이 장치는 소유자의 장치만 승인하고 폐기합니다.
error-remote-paper-outcome-unknown = 종이 장치 { $device }이(가) 추가되었는지 알 수 없습니다. { $path }은(는) 남겨 두었습니다. 'pasejo org devices'에 장치가 표시되면 이 파일에 그 키가 들어 있습니다. 그렇지 않으면 파일을 삭제하세요.
remote-scim-token-created = SCIM 토큰 { $id }을(를) 만들었습니다. 아래에 한 번만 표시되며 다시 볼 수 없습니다.
remote-scim-token-line = { $id }  { $created }
remote-no-scim-tokens = 유효한 SCIM 토큰이 없습니다.
remote-scim-token-revoked = SCIM 토큰 { $id }을(를) 폐기했습니다.
remote-webhook-set = 조직의 웹훅은 { $url }(으)로 전송합니다.
remote-webhook-secret = 아래에 출력된 서명 비밀을 지금 보관하세요. 다시 표시할 수 없습니다.
remote-webhook-line = { $url }  생성 { $created }  비밀 생성 { $rotated }
remote-no-webhook = 조직에 웹훅이 없습니다.
remote-webhook-removed = 조직의 웹훅을 제거했습니다. 더 이상 이벤트를 보내지 않습니다.
remote-webhook-rotated = 새 서명 비밀을 생성했으며 아래에 한 번만 출력합니다. 이전 비밀은 더 이상 전송에 서명하지 않습니다.
remote-invitation-created = 초대 { $id }를 만들었습니다. { $expires }까지 유효합니다. 토큰은 아래에 한 번만 표시되며 다시 표시할 수 없습니다.
remote-invitation-usage = 토큰을 지문 { $fingerprint } 와 함께 전달하세요. 계정이 있는 사람은 { $url }/console/#invitation=TOKEN 을 열거나 다음을 실행합니다: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }" --invitation TOKEN . 새로운 사람은 { $url }/auth/signup?invitation=TOKEN 에서 가입하고(이때 토큰이 사용됩니다), 이후 { $url }/console/ 의 콘솔에서 조직을 열거나 다음을 실행합니다: pasejo org join { $url } { $org } --fingerprint "{ $fingerprint }"
remote-invitation-line = { $id }  { $created }  { $expires }  { $state }
remote-no-invitations = 초대가 없습니다.
remote-invitation-revoked = 초대 { $id }를 취소했습니다.
remote-invitation-open = 사용 가능
remote-invitation-used = 사용됨
remote-invitation-revoked-state = 취소됨
remote-invitation-expired = 만료됨
remote-invitation-redeemed = { $org } 초대를 사용했습니다. 관리자가 회원으로 추가합니다.
remote-review-opened = 저장소 { $store }에 대한 접근 검토 { $review }을(를) 열었습니다. 기한은 { $due }입니다.
remote-review-line = { $review }  { $store }  { $due }  { $state }
remote-review-item = - { $principal }  { $role }  { $decision }
remote-review-state-open = 진행 중
remote-review-state-complete = 완료
remote-review-decision-keep = 유지
remote-review-decision-revoke = 취소
remote-review-decision-pending = 대기 중
remote-no-reviews = 접근 검토가 없습니다.
remote-review-decided = 검토 { $review }에서 { $principal }에 대해 '{ $decision }'을(를) 기록했습니다.
remote-review-revokes-pending = 취소 결정은 조직 또는 저장소 관리자가 'pasejo org actions --run'을 실행하면 적용됩니다.

error-policy-device-file = 기기 정책 { $path }을(를) 읽을 수 없습니다.
error-policy-unsupported = { $org }은(는) 이 pasejo가 알지 못하는 정책 { $policy }을(를) 사용합니다. { $org }의 비밀을 다시 읽으려면 pasejo를 업그레이드하세요.
error-policy-min-client-version = { $org }은(는) pasejo { $version } 이상이 필요하지만 이것은 pasejo { $current }입니다. pasejo를 업그레이드하세요.
error-policy-key-protection-hardware = { $org }은(는) 하드웨어 키에 보관된 ID가 필요하지만 이 기기의 ID는 그렇지 않습니다.
error-policy-key-protection-verified = { $org }은(는) 암호 문구나 하드웨어 키로 보호된 ID가 필요하지만 이 기기의 ID는 보호되지 않은 파일입니다.
error-policy-unlock-max-seconds = { $org }은(는) 최대 { $seconds }초 동안만 잠금 해제를 허용합니다.
error-policy-device-approval = { $org }은(는) 기기를 승인하기 전에 지문을 비교해야 합니다.
error-policy-clipboard-allowed = { $org }은(는) 비밀을 클립보드에 복사하는 것을 허용하지 않습니다.
error-policy-export-allowed = { $org }은(는) 저장소를 내보내거나 복호화하는 것을 허용하지 않습니다.
error-policy-file-stores-allowed = { $org }은(는) 해당 저장소가 있는 설치에서 파일 저장소를 허용하지 않습니다.
error-policy-stdout-reveal-allowed = { $org }은(는) 비밀 값 출력을 허용하지 않습니다. 대신 `pasejo secret show --clip`으로 복사하세요.
error-policy-offline-reads = { $org }은(는) 비밀 값의 오프라인 사본을 허용하지 않습니다.
error-policy-forbidden = { $org }의 정책 { $policy }에 의해 금지되어 있습니다.
policy-source-organization = 관리자가 { $date }에 로그 항목 { $seq }에서 설정했습니다.
policy-source-device = 이 컴퓨터의 관리자가 설정했습니다.
policy-source-operator = 서버 운영자가 설정했습니다.
error-policy-assignment = { $setting }은(는) KEY=VALUE 형식이 아닙니다.
error-policy-invalid-key = { $policy }은(는) 정책 이름이 아닙니다. 이름은 영문 소문자, 숫자, 밑줄로 이루어지며 문자로 시작합니다.
error-policy-invalid-value = { $value }은(는) 정책 { $policy }에 유효한 값이 아닙니다.
error-policy-unknown-key = 이 pasejo는 정책 { $policy }을(를) 알지 못합니다. 서버가 적용하는 정책에는 --server를 지정하세요.
error-policy-repeated-key = 정책 { $policy }이(가) 두 번 이상 지정되었습니다.
policy-source-short-organization = 로그 항목 { $seq }, { $date }
policy-source-short-device = 이 컴퓨터
policy-source-short-operator = 서버 운영자
policy-source-short-default = 기본값
policy-value-none = 없음
policy-direction-tightened = 강화
policy-direction-loosened = 완화
policy-direction-unchanged = 변경 없음
policy-direction-unknown = 비교 불가
policy-show-value = { $policy } = { $value } ({ $source })
policy-show-unsupported = { $policy }: 이 pasejo가 알지 못하므로 업그레이드될 때까지 비밀을 제공하지 않습니다
policy-show-server = { $policy } = { $value } (서버가 적용)
policy-history-change = 로그 항목 { $seq } ({ $date }, 서명자 { $signers }):
policy-history-set =   { $policy } = { $value } 설정 ({ $direction })
policy-history-unset =   { $policy } 해제 ({ $direction })
error-systemd-credential-not-a-socket = 표준 입력이 연결된 유닉스 소켓이 아닙니다. Accept=yes인 소켓 유닛에서 'pasejo systemd-credential serve'를 실행하세요.
error-systemd-credential-output-is-connection = 표준 출력 또는 표준 오류가 연결 자체이므로 로그 줄이 자격 증명으로 유닛에 전달됩니다. 서비스 유닛에 StandardOutput=journal과 StandardError=journal을 설정하세요.
error-systemd-credential-unsupported-os = systemd 자격 증명은 Linux에서만 제공할 수 있습니다.
error-systemd-credential-address-absent = 상대방이 추상 주소에 바인딩되어 있지 않으므로 자격 증명을 불러오는 systemd가 아닙니다.
error-systemd-credential-address-malformed = 상대방의 주소 '{ $address }'는 systemd가 자격 증명을 불러오기 위해 바인딩하는 주소가 아닙니다.
error-systemd-credential-peer-unverifiable = 상대방 프로세스가 어느 유닛에서 실행되는지 확인할 수 없습니다.
error-systemd-credential-peer-user = 상대방은 사용자 { $own }이(가) 아니라 사용자 { $peer }(으)로 실행됩니다.
error-systemd-credential-cgroup-not-a-unit = 상대방의 컨트롤 그룹 '{ $cgroup }'은(는) 이 사용자의 서비스 관리자의 유닛이 아닙니다.
error-systemd-credential-cgroup-mismatch = 상대방은 { $unit }의 자격 증명을 요청하지만 컨트롤 그룹 '{ $cgroup }'에서 실행됩니다.
error-systemd-credential-not-allowed = { $unit }의 자격 증명 '{ $credential }'은(는) 허용 목록에 없습니다.
error-systemd-credential-ambiguous = 허용 목록에 { $unit }의 자격 증명 '{ $credential }'이(가) 두 번 이상 있습니다.
error-systemd-credential-remote-store = 저장소 '{ $store }'은(는) 서버에 있습니다. systemd 자격 증명은 파일 저장소에서만 제공됩니다.
error-systemd-credential-identity-passphrase-protected = systemd 자격 증명을 위해 암호화된 신원의 암호 문구를 입력할 사람이 없습니다. 이 저장소에는 암호화되지 않았거나 플러그인 기반인 신원을 사용하세요.
error-systemd-credential-write-failed = 자격 증명 '{ $credential }'을(를) { $unit }에 보낼 수 없습니다.
error-systemd-credential-empty-secret = { $unit }의 자격 증명 '{ $credential }'에 대한 비밀이 비어 있으며, 유닛은 빈 자격 증명과 없는 자격 증명을 구별할 수 없습니다.
systemd-credential-released = 자격 증명 '{ $credential }'을(를) { $unit }에 보냈습니다.

## Passkeys
passkey-list-item = { $name }  { $rp_id }  { $user_name }
passkey-removed = 패스키 '{ $name }'을(를) 제거했습니다. 신뢰 당사자는 그곳 계정에서 삭제할 때까지 이 패스키를 계속 허용합니다.
prompt-remove-passkey = 패스키를 제거하시겠습니까?
error-no-passkey-found = '{ $name }'에서 패스키를 찾을 수 없습니다
error-not-allowed-to-remove-passkey = '{ $name }'의 패스키를 제거할 수 없습니다
passkey-setting-allowed = 저장소가 패스키를 허용합니다.
passkey-setting-allowed-prf = 또한 모든 독자는 패스키에서 같은 PRF 결과를 얻으므로, 사이트가 그 패스키로 암호화한 데이터를 누구나 열 수 있습니다.
passkey-setting-refused = 저장소가 새 패스키를 거부합니다.
passkey-setting-default-accepts = 저장소에 패스키 설정이 없으며, 한 사람만 읽는 동안 패스키를 허용합니다.
passkey-setting-default-refuses = 저장소에 패스키 설정이 없으며, 여러 사람이 읽기 때문에 패스키를 거부합니다.
error-passkeys-refused = 저장소가 패스키를 거부하므로 아무것도 쓰지 않았습니다: { $names }. 저장소의 패스키는 모든 독자가 갖는 자격 증명입니다. 모든 독자가 가져도 될 때만 'pasejo passkey setting allow'를 실행하세요.
passkey-shared-warning = 경고: 여러 사람이 이 저장소를 읽으며, 각자 다음 패스키로 로그인할 수 있습니다: { $names }. 독자를 제거해도 패스키를 회수할 수 없습니다. 신뢰 당사자에서 새 패스키를 등록하고 그곳에서 이전 패스키를 삭제해야 합니다. 또한 모든 독자는 패스키에서 같은 PRF 결과를 얻으므로, 사이트가 그 패스키로 암호화한 데이터를 누구나 열 수 있습니다.
error-invalid-passkey = 패스키 '{ $name }'을(를) 사용할 수 없습니다: { $reason ->
    [rp-id] 신뢰 당사자가 도메인이 아닙니다.
    [credential-id] 자격 증명 ID가 base64url 1~1023바이트가 아닙니다.
    [user-handle] 사용자 핸들이 base64url 1~64바이트가 아닙니다.
    [user-name] 사용자 이름에 제어 문자가 있거나 1024자를 넘습니다.
    [algorithm] 알고리즘이 ML-DSA-87, ML-DSA-65, ES256, EdDSA 중 어느 것도 아닙니다.
    [prf] PRF 비밀이 base64url 32바이트가 아닙니다.
   *[key] 키가 해당 알고리즘의 개인 키가 아닙니다.
}
error-store-format = 저장소가 이 버전의 pasejo가 모르는 형식으로 작성되었거나, 내용이 형식과 맞지 않습니다. pasejo를 업데이트하세요.
import-bitwarden-unreadable-passkeys = 경고: 다음 로그인은 단일 ES256 패스키가 아니어서 패스키 없이 가져왔습니다: { $names }
export-passkeys-not-requested = 다음 패스키는 내보내기에 포함되지 않았습니다. 개인 키와 함께 내보내려면 --passkeys를 지정하세요: { $names }
export-passkeys-unsupported = 경고: Bitwarden은 ES256 패스키만 저장하므로 다음은 내보내기에 포함되지 않았습니다: { $names }
export-passkeys-prf-omitted = 경고: Bitwarden은 PRF 비밀을 저장하지 않으므로 다음 패스키는 PRF 비밀 없이 내보냈습니다: { $names }. 사이트가 이 패스키로 암호화한 데이터는 내보낸 사본으로 열 수 없습니다.
export-passkeys-warning = 경고: 내보내기에 패스키 { $count }개의 개인 키가 들어 있습니다. 이를 가진 사람은 누구나 그 패스키로 로그인할 수 있습니다.
export-google-csv-passkeys-omitted = 경고: Google CSV 형식에는 패스키가 없으므로 다음은 내보내기에 포함되지 않았습니다: { $names }
remote-rotation-passkey = { $name }: { $rp_id }의 패스키. 그곳에서 새 패스키를 등록하고 이것을 삭제하세요. pasejo는 이를 회수할 수 없습니다.

## Secret Service
error-secret-service-no-collections = Secret Service로 내보내는 저장소가 없습니다. 내보낼 저장소를 구성의 [[secret_service.collections]]에 나열하고 그중 하나를 [secret_service] 테이블의 default로 지정하세요.
error-secret-service-no-default = [secret_service] 테이블에 기본 컬렉션이 지정되어 있지 않습니다. default를 [[secret_service.collections]]에 나열된 저장소 중 하나로 설정하세요.
error-secret-service-default-not-listed = 기본 컬렉션 '{ $store }'이(가) [[secret_service.collections]]에 나열되어 있지 않습니다.
error-secret-service-duplicate-collection = 저장소 '{ $store }'이(가) [[secret_service.collections]]에 두 번 이상 나열되어 있습니다.
error-secret-service-remote-store = 저장소 '{ $store }'은(는) 서버에 있습니다. Secret Service는 저장소 파일만 내보냅니다.
error-secret-service-unsupported-platform = Secret Service는 Linux에서만 사용할 수 있습니다.
error-secret-service-name-taken = 다른 프로세스가 org.freedesktop.secrets를 소유하고 있습니다: { $owner }. 해당 프로세스를 중지하거나 --replace로 시작하여 이름을 넘겨받으세요.
error-secret-service-replace-refused = 다른 프로세스가 org.freedesktop.secrets를 소유하고 있으며 넘겨받기를 허용하지 않습니다: { $owner }. 해당 프로세스를 중지한 뒤 Secret Service를 다시 시작하세요.
secret-service-owner-unknown = 알 수 없는 프로세스
error-secret-service-name-lost = 다른 프로세스가 org.freedesktop.secrets를 넘겨받아 Secret Service가 중지되었습니다.
error-secret-service-bus = D-Bus 세션 버스에서 제공할 수 없습니다.
error-secret-service-signal-handler = 중단 시 Secret Service를 중지하는 핸들러를 설치할 수 없습니다.
error-secret-service-release-log-lock = Secret Service 제공 기록을 잠글 수 없습니다: { $path }
error-secret-service-release-log-no-data-dir = Secret Service 제공 기록의 데이터 디렉터리를 확인할 수 없습니다.
error-secret-service-release-log-failed = 접근을 Secret Service 제공 기록에 남길 수 없어 거부했습니다.
error-secret-service-identity-passphrase-protected = Secret Service는 암호화된 ID의 암호 문구를 요청할 수 없습니다. 이 저장소에는 암호화되지 않았거나 플러그인 기반인 ID를 사용하세요.
error-secret-service-current-exe = 이 pasejo 바이너리의 경로를 확인할 수 없습니다. --binary를 지정하세요.
error-secret-service-no-home = Secret Service 파일을 설치할 홈 디렉터리를 확인할 수 없습니다.
secret-service-serving = 세션 버스에서 org.freedesktop.secrets를 제공하고 있습니다.
secret-service-unlocked = 컬렉션 '{ $collection }'의 잠금을 해제했습니다.
secret-service-unlock-failed = 컬렉션 '{ $collection }'의 잠금을 해제할 수 없습니다: { $reason }
secret-service-locked-requested = 요청에 따라 컬렉션 '{ $collection }'을(를) 잠갔습니다.
secret-service-locked-idle = 사용하지 않아 컬렉션 '{ $collection }'을(를) 잠갔습니다.
secret-service-locked-screen-lock = 화면이 잠겨 컬렉션 '{ $collection }'을(를) 잠갔습니다.
secret-service-locked-sleep = 시스템이 절전 모드로 들어가기 전에 컬렉션 '{ $collection }'을(를) 잠갔습니다.
secret-service-locked-shutdown = Secret Service가 중지되어 컬렉션 '{ $collection }'을(를) 잠갔습니다.
secret-service-push-failed = 저장소 '{ $store }'의 푸시 훅이 실패했습니다: { $error }
secret-service-install-written = '{ $path }'을(를) 썼습니다
secret-service-install-hint = 어느 파일도 활성화되지 않았습니다. D-Bus 파일은 첫 애플리케이션이 요청할 때 Secret Service를 시작합니다. 대신 그래픽 세션과 함께 시작하려면 'systemctl --user enable { $unit }'을(를) 실행하세요.
secret-service-log-empty = Secret Service가 아직 어떤 값도 제공하거나 변경하지 않았습니다.
secret-service-log-unreadable-lines = Secret Service 제공 기록에서 읽을 수 없는 줄을 건너뛰었습니다: { $count }
secret-service-log-header-time = 시간
secret-service-log-header-action = 작업
secret-service-log-header-store = 저장소
secret-service-log-header-secret = 비밀
secret-service-log-header-label = 레이블
secret-service-log-header-process = 프로세스
secret-service-log-action-read = 읽기
secret-service-log-action-create = 생성
secret-service-log-action-write = 쓰기
secret-service-log-action-delete = 삭제

transfer-secret-copied = 비밀 '{ $source_path }'을(를) 저장소 '{ $source_store }'에서 저장소 '{ $target_store }'의 '{ $target_path }'(으)로 복사했습니다
transfer-secret-moved = 비밀 '{ $source_path }'을(를) 저장소 '{ $source_store }'에서 저장소 '{ $target_store }'의 '{ $target_path }'(으)로 이동했습니다
transfer-one-time-password-copied = 일회용 비밀번호 '{ $source_path }'을(를) 저장소 '{ $source_store }'에서 저장소 '{ $target_store }'의 '{ $target_path }'(으)로 복사했습니다
transfer-one-time-password-moved = 일회용 비밀번호 '{ $source_path }'을(를) 저장소 '{ $source_store }'에서 저장소 '{ $target_store }'의 '{ $target_path }'(으)로 이동했습니다
transfer-target-readers = 저장소 '{ $target_store }'에는 저장소 '{ $source_store }'와(과) 다른 읽기 권한자가 있습니다: { $readers }
error-transfer-same-store-file = 저장소 '{ $source_store }'와(과) '{ $target_store }'이(가) 같은 파일 '{ $path }'을(를) 사용합니다. 한 저장소 안에서 복사하려면 --to-store를 생략하세요.
error-transfer-source-kept = '{ $target_path }'을(를) 저장소 '{ $target_store }'에 기록했지만 저장소 '{ $source_store }'에서 '{ $source_path }'을(를) 제거하지 못했습니다. 항목이 이제 두 저장소 모두에 있습니다.

docker-credential-refused = pasejo가 레지스트리 로그인 정보를 제공하지 않았습니다. 이유는 표준 오류에 있습니다.
docker-credential-read-only = pasejo는 레지스트리 로그인 정보를 저장하거나 제거하지 않습니다. 대신 pasejo로 비밀을 편집하세요.
docker-credential-failed = 저장소 '{ $store }'에서 레지스트리 로그인 요청에 응답할 수 없습니다: { $error }
docker-credential-several-matches = 저장소 '{ $store }'의 여러 비밀이 레지스트리 '{ $registry }'을(를) 지정합니다: { $names }. 해당 pasejo-registry 필드를 그중 하나에만 남겨 두세요.
docker-credential-needs-confirmation = 저장소 '{ $store }'의 비밀 '{ $name }'은(는) 채우기 전에 확인을 요구하지만 레지스트리 로그인에서는 확인할 수 없습니다.
docker-credential-no-username = 저장소 '{ $store }'의 비밀 '{ $name }'에는 레지스트리가 지정되어 있지만 레지스트리 로그인에 필요한 사용자 이름이 없습니다.
docker-credential-store-in-pull-hook = 저장소 '{ $store }'의 풀 훅이 같은 저장소의 레지스트리 로그인 정보를 요청합니다. 이 저장소는 훅이 실행되는 동안 잠겨 있습니다. 해당 로그인 정보를 다른 저장소에 보관하세요.

git-credential-store-in-pull-hook = 저장소 '{ $store }'의 풀 훅이 git을 통해 같은 저장소의 자격 증명을 요청합니다. 이 저장소는 훅이 실행되는 동안 잠겨 있습니다. 해당 원격의 자격 증명은 다른 저장소에 보관하세요.
git-credential-failed = 저장소 '{ $store }'에서 git에 응답할 수 없습니다: { $error }
git-credential-several-matches = 저장소 '{ $store }'의 여러 비밀이 '{ $host }'와(과) 일치합니다: { $names }. 원격 URL 또는 credential.<url>.username에 사용자 이름을 지정하여 하나를 선택하세요.
git-credential-needs-confirmation = 저장소 '{ $store }'의 비밀 '{ $name }'은(는) 채우기 전에 확인을 요구하지만 git에서는 확인할 수 없습니다.
git-credential-unsafe-value = 저장소 '{ $store }'의 비밀 '{ $name }'의 사용자 이름 또는 비밀번호에 git이 받을 수 없는 줄바꿈이나 NUL 문자가 있습니다.

# File-store integrity
error-store-changed = 저장소 '{ $store }'이(가) 이 장치가 하지 않은 방식으로 변경되어 pasejo가 읽거나 쓰지 않습니다:
error-store-changed-in-merge = 저장소 '{ $store }'의 다른 버전이 이 장치가 하지 않은 방식으로 변경되어 병합을 중단합니다:
error-store-changed-hint = 변경을 신뢰한다면 'pasejo store ack --store { $store }'을(를) 실행하세요. 그렇지 않으면 예를 들어 'git revert'로 저장소 파일을 기록에서 복원하세요.
error-store-unconfirmed = 저장소 '{ $store }'은(는) 기존 파일에서 추가되었고 이 장치에서 아직 아무도 수신자를 확인하지 않았습니다. 'pasejo store ack --store { $store }'을(를) 실행하여 확인하세요.
store-changed-recipient-added = 추가된 수신자: { $recipient }
store-changed-recipient-removed = 제거된 수신자: { $recipient }
store-changed-store-key-missing = 저장소 키가 없습니다: 이보다 오래된 pasejo 릴리스가 저장소를 다시 썼거나 누군가 처음부터 작성했습니다
store-changed-store-key-replaced = 저장소 키가 교체되었습니다: 이 저장소를 읽은 적이 없는 누군가가 작성했거나 다른 장치가 수신자를 제거했습니다
store-changed-rolled-back = 세대 { $pinned }에서 { $found }(으)로 되돌아갔습니다
error-pin-unreadable = 저장소의 고정된 상태를 읽을 수 없습니다: { $path }
error-pin-unwritable = 저장소의 고정된 상태를 쓸 수 없습니다: { $path }
store-ack-recipients = 저장소 '{ $store }'의 암호화 대상:
store-ack-changes = 이 장치가 마지막으로 본 이후 저장소 '{ $store }'이(가) 변경되었습니다:
store-ack-other-version = 병합이 저장소 '{ $store }'의 다른 버전을 거부했습니다. 변경 사항:
prompt-store-ack = 표시된 대로 저장소 '{ $store }'을(를) 신뢰하시겠습니까?
store-ack-success = 저장소 '{ $store }'을(를) 표시된 대로 신뢰합니다
store-ack-nothing = 저장소 '{ $store }'이(가) 이 장치가 마지막으로 본 것과 일치합니다. 확인할 것이 없습니다
error-store-ack-declined = 저장소 '{ $store }'은(는) 계속 신뢰하지 않습니다
error-store-ack-needs-yes = 터미널 없이 저장소 '{ $store }'을(를) 신뢰하려면 --yes를 전달하세요
store-add-unconfirmed = 저장소 파일이 이미 있습니다: 사용하기 전에 'pasejo store ack --store { $store }'(으)로 수신자를 확인하세요
error-file-store-not-a-store = 여기에는 파일 저장소가 없습니다.
error-file-store-unknown-format = 이 파일 저장소의 형식은 이 pasejo 릴리스가 알지 못하는 형식입니다. pasejo를 업그레이드하세요.
error-file-store-format-changed = 이 장치가 마지막으로 연 뒤에 이 저장소의 FORMAT 파일이 제거되거나 교체되었습니다. 누군가 저장소를 변조했을 수 있습니다. 백업이나 다른 장치에서 파일을 복원하세요.
error-file-store-occupied = { $path } 경로가 이미 있으며 빈 디렉터리가 아닙니다. 저장소를 둘 다른 위치를 선택하세요.
error-file-store-missing-keys = 이 장치에는 저장소의 키가 없습니다{ $known ->
        [yes] { " " }(키 에포크 { $epoch })
       *[no] { "" }
    }. 저장소의 모든 파일이 도착할 때까지 기다리세요. 그래도 해결되지 않으면 접근 권한을 준 사람에게 이 장치에 키를 다시 달라고 요청하세요.
error-file-store-genesis-mismatch = 저장소를 만든 사람이 이 장치가 예상하는 사람과 다릅니다. 저장소를 만든 사람과 지문을 비교하기 전에는 사용하지 마세요.
error-file-store-ambiguous-genesis = 파일에 둘 이상의 저장소의 시작이 들어 있습니다. 올바른 저장소의 지문을 만든 사람에게 확인하세요.
error-file-store-forked = 저장소의 접근 권한 기록에 서로 모순되는 갈래가 { $count }개 있습니다. 마지막으로 접근 권한을 변경한 사람들에게 어느 갈래가 맞는지 묻고 그 갈래에서 계속하세요.
error-file-store-pin-gone = 이 장치가 마지막으로 저장소를 열었을 때 있던 접근 권한 기록의 항목 { $seq }이(가) 사라졌습니다. 작성자가 철회했거나 누군가 저장소를 이전 상태로 되돌렸습니다. 저장소를 그대로 받아들이기 전에 확인하세요.
error-file-store-pinned-version-gone = 이 장치가 이미 본 저장소 버전이 사라졌습니다. 누군가 저장소를 이전 상태로 되돌렸을 수 있습니다. 누락된 파일을 복원하거나, 저장소를 사용하는 다른 사람들에게 물어본 뒤 그대로 받아들이세요.
error-file-store-withheld = 접근 권한 기록의 항목 { $seq } 이전 항목이 누락되었습니다. 모든 파일이 도착할 때까지 기다리세요. 그래도 해결되지 않으면 장치 { $device }을(를) 사용하는 사람이 누락된 파일을 가져와야 합니다.
error-file-store-newer-log = 접근 권한 기록의 항목 { $seq }은(는) 더 새로운 pasejo 릴리스가 썼거나 그런 항목 뒤에 이어지므로 이 릴리스로는 저장소를 열 수 없습니다. pasejo를 업그레이드하세요.
error-file-store-keys-differ = 에포크 { $epoch }의 키가 접근 권한 기록에 명시된 키와 다릅니다. 저장소 관리자에게 이 장치에 키를 다시 달라고 요청하세요.
error-file-store-not-entitled = 이 장치는 더 이상 저장소에 접근할 수 없습니다. 저장소 관리자가 다시 접근 권한을 줄 수 있습니다.
error-file-store-read-only = { $reason ->
        [keyholder] 이 키로는 저장소를 읽을 수만 있습니다. 변경하려면 쓰기 권한이 있는 사람의 장치를 사용하세요.
        [names] 이 장치는 저장소의 이름은 읽을 수 있지만 값은 읽을 수 없습니다. 저장소를 변경하려면 다른 장치를 사용하세요.
        [paper] 종이 키로는 저장소를 변경할 수 없습니다. 다른 장치를 사용하세요.
       *[role] 이 저장소를 읽을 수는 있지만 변경할 수는 없습니다. 저장소 관리자가 쓰기 권한을 줄 수 있습니다.
    }
error-file-store-foreign-branch = 다른 사람이 동시에 저장소의 접근 권한을 변경했고 두 변경이 서로 모순됩니다. 저장소를 읽을 수는 있지만, 두 변경 중 하나가 철회될 때까지 아무도 쓰지 않아야 합니다.
error-file-store-files-missing = 저장소의 파일이 아직 도착하지 않았습니다. 동기화가 끝날 때까지 기다린 뒤 다시 시도하세요.
error-file-store-rotation-due = 저장소 접근 권한을 잃은 사람이 아직 키를 가지고 있을 수 있으므로, 키가 교체될 때까지 아무것도 쓰지 않습니다. 교체할 수 있는 사람: { $people }.
error-file-store-rotation-due-no-admin = 저장소 접근 권한을 잃은 사람이 아직 키를 가지고 있을 수 있는데, 키를 교체할 수 있는 관리자가 저장소에 없습니다. 관리자를 지정할 수 있는 사람: { $people }.
error-file-store-unseen-rotation = 저장소의 파일 { $count }개가 이 장치에 없는 키에 속하므로 아무것도 쓰지 않습니다. 이 장치가 모르는 사이에 누군가 접근 권한을 잃었거나, 두 관리자가 동시에 키를 교체했을 수 있습니다. 모든 파일이 도착할 때까지 기다리거나 저장소 관리자에게 이 장치에 키를 달라고 요청하세요.
error-file-store-newer-release = 저장소 로그의 항목 { $count }개를 더 새로운 pasejo 릴리스가 썼거나 그런 항목 뒤에 이어지므로 아무것도 쓰지 않습니다. 이 릴리스는 누가 저장소에 접근할 수 있는지 판단할 수 없습니다. pasejo를 업그레이드하세요.
error-file-store-only-waiting = 이 저장소에 쓴 사람들은 쓰기 권한을 잃었고, 아직 아무도 그 버전을 이어받지 않았습니다. 이어서 진행할 버전을 선택하세요.
error-file-store-not-waiting = 선택한 버전은 이어받기를 기다리고 있지 않습니다. 저장소를 다시 여세요.
error-file-store-lookup-missing = '{ $name }'의 값이 아직 도착하지 않았으며, 지금 쓰면 검색 필드가 사라집니다. 동기화가 끝날 때까지 기다린 뒤 다시 시도하세요.
error-file-store-object-missing = '{ $name }'의 값이 아직 도착하지 않았습니다. 동기화가 끝날 때까지 기다린 뒤 다시 시도하세요.
error-file-store-open-again = 저장소가 열려 있는 동안 키가 교체되었습니다. 저장소를 다시 여세요.
error-file-store-unsafe = 저장소의 { $path }은(는) 링크이거나 다른 특수 파일입니다. pasejo는 이런 파일을 따라가지 않습니다. 누가 두었는지 확인하고 제거하세요.
error-file-store-too-many-files = 저장소에 pasejo가 읽는 것보다 많은 파일이 있습니다. 그중 { $junk }개는 절대 유효할 수 없고, { $unproven }개는 이 장치가 누구의 것인지 알 수 없습니다. 앞의 파일은 살펴본 뒤에, 나머지는 저장소를 사용하는 모든 사람에게 물어본 뒤에만 제거하세요.
error-file-store-outgrown = 저장소가 이 pasejo 릴리스가 읽을 수 있는 크기를 넘었습니다. pasejo를 업그레이드하세요.
error-file-store-too-many-wrappings = 이 장치용 키 파일에서 쓸 수 있는 키를 얻을 수 없고, 파일 수가 pasejo가 한 번에 시도하는 수보다 많습니다. 그중 { $junk }개에서는 절대 키를 얻을 수 없고, { $unproven }개는 파일이 아직 도착하지 않은 누군가의 것일 수 있습니다. 앞의 파일은 살펴본 뒤에, 나머지는 출처를 아는 사람이 없을 때만 제거한 뒤 다시 시도하세요.
error-file-store-too-large = { $part }이(가) { $size }바이트가 되지만 저장소는 그곳에 최대 { $limit }바이트만 허용합니다. 아무것도 쓰지 않았습니다.
error-file-store-io = 저장소의 파일 { $path }을(를) 읽거나 쓸 수 없습니다: { $reason }
