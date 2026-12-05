```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo secret generate --length 0 zero
? 1
Error: 비밀번호 길이는 0일 수 없습니다

$ pasejo secret generate --length 2 short
? 1
Error: 비밀번호 길이가 필요한 문자 종류에 비해 너무 짧습니다

$ pasejo secret generate --no-numbers --no-lowercase-letters --no-uppercase-letters none
? 1
Error: 최소 한 종류의 문자를 활성화해야 합니다

$ pasejo secret generate edited
[..]
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo secret edit edited
? 1
...
Error: edited의 비밀을 읽을 수 없습니다

Caused by:
    편집기 'false'이(가) 상태 1(으)로 종료되어 비밀이 변경되지 않았습니다

```
