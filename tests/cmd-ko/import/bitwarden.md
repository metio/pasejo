```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import bitwarden encrypted.json
? 1
Error: 이 파일은 암호화된 Bitwarden 내보내기입니다. 보관함을 암호화되지 않은 JSON 형식으로 다시 내보내세요.

$ pasejo import bitwarden not-json.json
? 1
Error: 이 파일은 읽을 수 있는 Bitwarden JSON 내보내기가 아닙니다.

Caused by:
    expected ident at line 1 column 2

$ pasejo import bitwarden no-password.json
? 1
Error: 이 항목에는 비밀번호가 없습니다: blank. 아무것도 가져오지 않았습니다.

$ pasejo import bitwarden line-break.json
? 1
Error: 이 항목의 이름, URL, 사용자 이름, 비밀번호 또는 일회용 비밀번호에 줄바꿈이 있습니다: #1. 아무것도 가져오지 않았습니다.

$ pasejo import bitwarden no-name.json
? 1
Error: 이 항목에는 이름도 호스트가 있는 URL도 없습니다: #1. 아무것도 가져오지 않았습니다.

$ pasejo import bitwarden bad-otp.json
? 1
Error: 이 비밀의 일회용 비밀번호는 유효한 otpauth URL이 아닙니다: game. 아무것도 가져오지 않았습니다.

$ pasejo import bitwarden vault.json
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.
가져온 비밀: 2
경고: 이 항목은 로그인이 아니므로 제외했습니다: Wi-Fi
경고: 이 로그인에는 비밀번호가 없어 제외했습니다: Passkey only

```
