```
$ pasejo secret add some-secret
? 1
Error: 구성에서 저장소를 찾을 수 없습니다. 먼저 'pasejo store add ...'를 실행하여 추가하세요

$ pasejo store add --path store --name primary
'[CWD]/store'에 'primary' 저장소가 추가되었습니다

$ pasejo store add --path other --name primary
? 1
Error: 저장소 이름이 이미 존재합니다. 다른 이름을 사용하세요.

$ pasejo store set-default missing
? 2
error: invalid value 'missing' for '<NAME>': 이름 'missing'을(를) 가진 저장소가 구성에 존재하지 않습니다

For more information, try '--help'.

$ pasejo config set ignore-missing-identities tru
? 1
Error: 옵션 'ignore-missing-identities'의 값 'tru'이(가) 잘못되었습니다. true, false, 1, 0, yes, no, y, n 중 하나를 입력하세요

$ pasejo store decrypt
? 1
Error: 복호화를 거부했습니다: 모든 비밀이 평문으로 stdout에 출력됩니다. 확인을 위해 --yes-i-know를 전달하세요.

$ pasejo browser install-manifest --browser chrome --print --binary /usr/local/bin/pasejo
? 1
Error: Chromium 계열 브라우저의 확장 프로그램 ID는 압축 해제된 확장 프로그램의 공개 키에서 파생되므로 브라우저 'chrome'에는 --extension-id가 필요합니다.

$ pasejo browser install-manifest --browser firefox --print --binary /usr/local/bin/pasejo --host-name ../escape
? 1
Error: --host-name '../escape'은(는) firefox에 유효한 네이티브 메시징 호스트 이름이 아닙니다. 문자, 숫자, 밑줄로 된 부분을 점으로 구분해야 하며, firefox를 제외한 모든 브라우저에서는 소문자여야 합니다.

$ pasejo browser install-manifest --browser firefox --extension-id 'evil" & calc' --print --binary /usr/local/bin/pasejo
? 1
Error: --extension-id 'evil" & calc'은(는) 올바른 확장 프로그램 ID가 아닙니다. ASCII 문자, 숫자, '@', '.', '_', '-', 중괄호만 사용할 수 있습니다.

$ pasejo otp add --type totp --secret JBSWY3DPEHPK3PX0 not-base32
? 1
Error: 일회용 비밀번호의 시크릿은 비어 있지 않은 base32 문자열(문자 A-Z와 숫자 2-7)이어야 합니다

$ pasejo otp add --url otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PX0 not-base32-url
? 1
Error: otpauth URL이 유효한 일회용 비밀번호를 나타내지 않습니다

$ pasejo exec --env 1TOKEN=api/token -- true
? 2
error: invalid value '1TOKEN=api/token' for '--env <VARIABLE=SECRET>': '1TOKEN'은(는) 유효한 환경 변수 이름이 아닙니다. 문자, 숫자, 밑줄을 사용하고 숫자로 시작하지 마세요

For more information, try '--help'.

$ pasejo exec --env-field USER=database -- true
? 2
error: invalid value 'USER=database' for '--env-field <VARIABLE=SECRET=FIELD>': 'USER=database'은(는) VARIABLE=SECRET=FIELD 형식이 아닙니다

For more information, try '--help'.

$ pasejo provider register --scheme Pasejo --print
? 1
Error: 'Pasejo'은(는) 올바른 secretspec 공급자 스킴이 아닙니다. 소문자로 시작해야 하며 소문자, 숫자, '-'만 포함할 수 있습니다.

```
