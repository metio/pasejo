```
$ pasejo store add --path store --name s
'[CWD]/store'에 's' 저장소가 추가되었습니다

$ pasejo identity add --file some-identity --store s
'[CWD]/some-identity' 파일을 사용하는 신원이 추가되었습니다

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd --name me
'age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd' 수신자가 추가되었습니다

$ pasejo store exec -- cp store older

$ pasejo secret generate some-secret
'some-secret'에 비밀을 생성했습니다
저장소 's'은(는) 기존 방식의 수신자 'me'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo store exec -- cp older store

$ pasejo secret list
? 1
Error: 저장소 's'이(가) 이 장치가 하지 않은 방식으로 변경되어 pasejo가 읽거나 쓰지 않습니다:
  세대 2에서 1(으)로 되돌아갔습니다
변경을 신뢰한다면 'pasejo store ack --store s'을(를) 실행하세요. 그렇지 않으면 예를 들어 'git revert'로 저장소 파일을 기록에서 복원하세요.

$ pasejo store ack
? 1
이 장치가 마지막으로 본 이후 저장소 's'이(가) 변경되었습니다:
  세대 2에서 1(으)로 되돌아갔습니다
Error: 터미널 없이 저장소 's'을(를) 신뢰하려면 --yes를 전달하세요

$ pasejo store ack --yes
이 장치가 마지막으로 본 이후 저장소 's'이(가) 변경되었습니다:
  세대 2에서 1(으)로 되돌아갔습니다
저장소 's'을(를) 표시된 대로 신뢰합니다

$ pasejo secret list

$ pasejo store exec -- cp store other

$ pasejo store add --path other --name t
'[CWD]/other'에 't' 저장소가 추가되었습니다
저장소 파일이 이미 있습니다: 사용하기 전에 'pasejo store ack --store t'(으)로 수신자를 확인하세요

$ pasejo identity add --file some-identity --store t
'[CWD]/some-identity' 파일을 사용하는 신원이 추가되었습니다

$ pasejo secret list --store t
? 1
Error: 저장소 't'은(는) 기존 파일에서 추가되었고 이 장치에서 아직 아무도 수신자를 확인하지 않았습니다. 'pasejo store ack --store t'을(를) 실행하여 확인하세요.

$ pasejo store ack --store t --yes
저장소 't'의 암호화 대상:
  me (age1fdalwkzzv0vztxm0…qssxx8qd)
저장소 't'을(를) 표시된 대로 신뢰합니다

```
