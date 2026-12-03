```
$ pasejo store add --path store --name something
[..]

$ pasejo identity add --file some-identity --store something
[..]

$ pasejo recipient add --allow-classic --public-key age1fdalwkzzv0vztxm08gmh6geddk095x0ww9ztfjdtlf673ynwugqssxx8qd
[..]

$ pasejo import passage empty --identity some-identity
? 1
Error: 'empty'에 .age 파일이 없습니다. 아무것도 가져오지 않았습니다.

$ pasejo import passage foreign --identity some-identity
? 1
Error: 'foreign/x.age'을(를) 복호화할 수 없습니다. 아무것도 가져오지 않았습니다.

Caused by:
    No matching keys found

```
