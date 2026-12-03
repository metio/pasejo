```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo otp add --type hotp --secret JEQDYMZAN5YGK3RAONXXK4TDMU --counter 18446744073709551615 exhausted
[..]
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo otp show exhausted
? 1
Error: HOTP 카운터가 최대값에 도달하여 더 이상 증가할 수 없습니다

```
