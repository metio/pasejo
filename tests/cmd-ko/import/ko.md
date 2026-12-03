```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import google-csv no-username.csv
? 1
Error: 파일에 username 열이 없습니다.

$ pasejo import google-csv two-passwords.csv
? 1
Error: 파일에 password 열이 둘 이상 있습니다.

$ pasejo import google-csv no-password.csv
? 1
Error: 이 행에는 비밀번호가 없습니다 (줄 2, 4). 아무것도 가져오지 않았습니다.

$ pasejo import google-csv line-break.csv
? 1
Error: 이 행의 이름, URL, 사용자 이름 또는 비밀번호에 줄바꿈이 있습니다 (줄 2). 아무것도 가져오지 않았습니다.

$ pasejo import google-csv no-name.csv
? 1
Error: 이 행에는 이름도 호스트가 있는 URL도 없습니다 (줄 2). 아무것도 가져오지 않았습니다.

$ pasejo import google-csv not-utf8.csv
? 1
Error: 이 파일은 읽을 수 있는 CSV 파일이 아닙니다.

Caused by:
    CSV parse error: record 1 (line 2, field: 3, byte: 27): invalid utf-8: invalid UTF-8 in field 3 near byte index 0

$ pasejo secret generate example.com
[..]
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo import google-csv passwords.csv
? 1
Error: 이 비밀은 이미 존재합니다: example.com. 덮어쓰려면 --force, 유지하려면 --skip-existing을 사용하세요. 아무것도 가져오지 않았습니다.

$ pasejo import google-csv --skip-existing passwords.csv
이 비밀은 이미 존재하여 유지했습니다: example.com
가져온 비밀: 1
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

```
