```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo passkey setting
저장소에 패스키 설정이 없으며, 한 사람만 읽는 동안 패스키를 허용합니다.

$ pasejo recipient add --public-key age1h0fd3l7c99kruc5n2h488vpgm4vxa4s7tca5u5ltv9lcjfxr6cfqw9lf04
[..]
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo passkey setting
저장소에 패스키 설정이 없으며, 여러 사람이 읽기 때문에 패스키를 거부합니다.

$ pasejo import bitwarden vault.json
? failed
Error: 저장소가 패스키를 거부하므로 아무것도 쓰지 않았습니다: work/Mail, Forge. 저장소의 패스키는 모든 독자가 갖는 자격 증명입니다. 모든 독자가 가져도 될 때만 'pasejo passkey setting allow'를 실행하세요.

$ pasejo passkey setting allow
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.
저장소가 패스키를 허용합니다.

$ pasejo import bitwarden vault.json
경고: 여러 사람이 이 저장소를 읽으며, 각자 다음 패스키로 로그인할 수 있습니다: work/Mail, Forge. 독자를 제거해도 패스키를 회수할 수 없습니다. 신뢰 당사자에서 새 패스키를 등록하고 그곳에서 이전 패스키를 삭제해야 합니다. 또한 모든 독자는 패스키에서 같은 PRF 결과를 얻으므로, 사이트가 그 패스키로 암호화한 데이터를 누구나 열 수 있습니다.
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.
가져온 비밀: 3
경고: 다음 로그인은 단일 ES256 패스키가 아니어서 패스키 없이 가져왔습니다: Old

$ pasejo passkey list
Forge  forge.example.org  bob
work/Mail  mail.example.com  alice@example.com

$ pasejo export bitwarden --out export.json
경고: 내보내기에는 모든 비밀이 평문으로 포함됩니다.
다음 패스키는 내보내기에 포함되지 않았습니다. 개인 키와 함께 내보내려면 --passkeys를 지정하세요: Forge, work/Mail
내보내기를 'export.json'에 작성했습니다

$ pasejo export bitwarden --passkeys --out export.json
경고: 내보내기에는 모든 비밀이 평문으로 포함됩니다.
경고: 내보내기에 패스키 2개의 개인 키가 들어 있습니다. 이를 가진 사람은 누구나 그 패스키로 로그인할 수 있습니다.
내보내기를 'export.json'에 작성했습니다

$ pasejo export google-csv --out export.csv
경고: 내보내기에는 모든 비밀이 평문으로 포함됩니다.
경고: Google CSV 형식에는 패스키가 없으므로 다음은 내보내기에 포함되지 않았습니다: Forge, work/Mail
내보내기를 'export.csv'에 작성했습니다

$ pasejo passkey remove Forge --force
패스키 'Forge'을(를) 제거했습니다. 신뢰 당사자는 그곳 계정에서 삭제할 때까지 이 패스키를 계속 허용합니다.
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.

$ pasejo passkey remove Forge --force
? failed
Error: 'Forge'에서 패스키를 찾을 수 없습니다

$ pasejo passkey setting refuse
저장소 'something'은(는) 기존 방식의 수신자 'age1fdalwkzzv0vztxm0…qssxx8qd'에게 암호화되어 있습니다. 양자 컴퓨터로 그 키를 깨는 사람은 저장소를 복호화할 수 있습니다. 'pasejo recipient add --replace ...'로 저장소를 양자 내성 수신자로 옮기세요.
저장소가 새 패스키를 거부합니다.

```
