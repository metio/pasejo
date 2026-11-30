```
$ pasejo store add --path store.age --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo import pass empty
? 1
Error: 'empty'에 .gpg 파일이 없습니다. 아무것도 가져오지 않았습니다.

$ pasejo import pass store --gpg ./no-such-gpg
? 1
Error: './no-such-gpg'을(를) 실행할 수 없습니다. GnuPG를 설치하거나 --gpg로 프로그램을 지정하세요. 아무것도 가져오지 않았습니다.

Caused by:
    [..]

```
