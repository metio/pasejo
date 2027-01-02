```
$ pasejo recipient list
? 1
Error: 저장소 'team'은(는) 원격 저장소이므로 수신자, 훅, 병합이 적용되지 않습니다.

$ pasejo hook get
? 1
Error: 저장소 'team'은(는) 원격 저장소이므로 수신자, 훅, 병합이 적용되지 않습니다.

$ pasejo store grant bob@example.com reader --expires 2026-02-30
? 2
error: invalid value '2026-02-30' for '--expires <EXPIRES>': '2026-02-30'은(는) YYYY-MM-DD 형식의 날짜가 아닙니다.

For more information, try '--help'.

$ pasejo store rekey --store files
? 1
Error: 저장소 'files'은(는) 원격 저장소가 아닙니다.

$ pasejo org devices --org nope
? 1
Error: 'nope'과(와) 일치하는 등록된 조직이 없습니다.

$ pasejo org plan --org nope
? 1
Error: 'nope'과(와) 일치하는 등록된 조직이 없습니다.

$ pasejo org join https://other.example fedcba9876543210fedcba9876543210
? 1
Error: https://other.example에 등록된 서버가 없습니다. 'pasejo server login https://other.example'을 실행하세요.

$ pasejo audit account --server https://other.example
? 1
Error: https://other.example에 등록된 서버가 없습니다. 'pasejo server login https://other.example'을 실행하세요.

$ pasejo org devices
? 1
Error: 이 기기는 https://pasejo.example에 로그인되어 있지 않습니다. 'pasejo server login https://pasejo.example'을 실행하세요.

$ pasejo server login https://other.example --emergency
? 1
Error: 긴급 로그인에는 https://other.example에 이미 등록된 기기가 필요합니다.

$ pasejo org policy set clipboard_allowed
? 1
Error: clipboard_allowed은(는) KEY=VALUE 형식이 아닙니다.

$ pasejo org policy set org_future=1
? 1
Error: 이 pasejo는 정책 org_future을(를) 알지 못합니다. 서버가 적용하는 정책에는 --server를 지정하세요.

$ pasejo org policy set unlock_max_seconds=5
? 1
Error: 5은(는) 정책 unlock_max_seconds에 유효한 값이 아닙니다.

$ pasejo org policy unset Bad_Key
? 1
Error: Bad_Key은(는) 정책 이름이 아닙니다. 이름은 영문 소문자, 숫자, 밑줄로 이루어지며 문자로 시작합니다.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem에 PEM 인증서가 없습니다.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation one-certificate.pem
? 1
Error: one-certificate.pem에는 인증서가 정확히 두 개 있어야 합니다. YubiKey 슬롯의 증명, 그다음 슬롯 f9에 있는 YubiKey 자체 인증서입니다.

$ pasejo server keys https://pasejo.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation not-an-attestation.pem
? 1
Error: not-an-attestation.pem에 PEM 인증서가 없습니다.

$ pasejo server login https://yubikey.example --recipient age1yubikey1qwsty007m06gpd0cky5ccern8v5tmg8m3n5ec7c64s9n8hzlaqrv6u3njvu --attestation-from-yubikey
? 1
Error: 이 pasejo는 YubiKey 지원 없이 빌드되었습니다. ykman으로 증명을 기록한 뒤 --attestation으로 전달하세요.

$ pasejo server login https://yubikey.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p --attestation-from-yubikey
? 1
Error: age1ql3z7hjy54pw3hyw…aqmcac8p은(는) age-plugin-yubikey 수신자가 아니므로 YubiKey가 증명할 수 없습니다.

$ pasejo org paper-device create --output not-an-attestation.pem
? 1
Error: not-an-attestation.pem이(가) 이미 있습니다. 종이 키는 다른 파일을 덮어쓰지 않습니다.

$ pasejo org paper-device approve --key not-an-attestation.pem 0123456789abcdef0123456789abcdef --fingerprint abc
? 1
Error: not-an-attestation.pem은(는) 종이 키 파일이 아닙니다.

$ pasejo org webhook set not-a-url
? 2
error: invalid value 'not-a-url' for '<URL>': 'not-a-url'은(는) http 또는 https URL이 아닙니다.

For more information, try '--help'.

$ pasejo org export --output config.toml
? 1
Error: config.toml이(가) 이미 있습니다. 바꾸려면 --force를 지정하세요.

$ pasejo server login https://classic.example --recipient age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 수신자 'age1ql3z7hjy54pw3hyw…aqmcac8p'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 이 장치가 받는 모든 저장소 키를 복호화할 수 있습니다. 양자 내성 신원 또는 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 장치를 허용하세요.

$ pasejo org recovery set age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p
? 1
Error: 복구 수신자 'age1ql3z7hjy54pw3hyw…aqmcac8p'은(는) 기존 방식입니다. 양자 컴퓨터로 그 키를 깨는 사람은 조직의 모든 저장소를 복호화할 수 있습니다. 양자 내성 수신자(age1pq1..., age1tagpq1...)를 사용하거나 '--allow-classic'으로 기존 방식의 복구 수신자를 허용하세요.

$ pasejo org create founded
? 1
Error: 이 장치의 수신자 'age1ql3z7hjy54pw3hyw…aqmcac8p'은(는) 기존 방식인데, 새 조직은 양자 내성 장치만 받습니다. 'pasejo server keys --recipient age1pq1...'로 이 장치의 키를 바꾸거나 '--pq-wrappings false'로 기존 방식 키를 허용하는 조직을 만드세요.

```
