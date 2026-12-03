```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo recipient add --allow-classic --public-key dgdsfgdfg
? 1
Error: Cannot encrypt store

Caused by:
    Invalid recipient '⁨dgdsfgdfg⁩': ⁨invalid Bech32 encoding⁩.

```
