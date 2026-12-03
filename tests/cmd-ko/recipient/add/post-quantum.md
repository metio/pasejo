```
$ pasejo store add --path store --name something
'[CWD]/store'에 'something' 저장소가 추가되었습니다

$ pasejo identity add --file some-identity --store something
'[CWD]/some-identity' 파일을 사용하는 신원이 추가되었습니다

$ pasejo recipient add --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
? 1
Error: 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 양자 내성 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 저장소를 허용하세요.

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --quiet

$ pasejo secret generate some-secret
'some-secret'에 비밀을 생성했습니다
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo recipient add --file pq.pub
? 1
Error: 저장소를 암호화할 수 없습니다

Caused by:
    포스트 양자 수신자 'age1pq1evmz72j3n53tc…vycgfst0'는 기존 방식 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'와 함께 사용할 수 없습니다. 기존 방식 수신자의 키를 깨는 사람은 저장소를 복호화할 수 있기 때문입니다. 'pasejo recipient add --replace ...'로 모든 수신자를 한 번에 교체하세요.

$ pasejo recipient add --file pq.pub --replace
? 1
Error: 저장소의 어떤 ID도 새 수신자에게 암호화된 저장소를 복호화할 수 없으므로 저장소를 변경하지 않았습니다. 먼저 'pasejo identity add ...'로 새 수신자 중 하나의 ID를 추가하세요.

Caused by:
    No matching keys found

```
