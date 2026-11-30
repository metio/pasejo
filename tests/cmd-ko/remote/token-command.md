```
$ pasejo server login https://new.example --workload-token-command "'unbalanced"
? 1
Error: 워크로드 토큰 명령 ''unbalanced'에 프로그램이 없거나 따옴표가 짝이 맞지 않습니다.

$ pasejo org devices --org both
? 1
Error: https://both.example의 등록에 워크로드 토큰 파일과 워크로드 토큰 명령이 모두 지정되어 있습니다. 둘 중 하나를 제거하세요.

$ pasejo org devices --org missing
? 1
Error: 워크로드 토큰 명령 /nonexistent/pasejo-token-command을(를) 시작할 수 없습니다.

Caused by:
    No such file or directory (os error 2)

$ pasejo org devices --org failing
? 1
Error: 워크로드 토큰 명령 false이(가) 종료 코드 1(으)로 실패했습니다.

```
