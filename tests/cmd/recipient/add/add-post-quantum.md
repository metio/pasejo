A store encrypted to a hybrid post-quantum recipient opens with its `AGE-SECRET-KEY-PQ-1…` identity.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file pq-identity --store something
Identity using file '[CWD]/pq-identity' added

$ pasejo recipient add --file pq.pub --name laptop --quiet

$ pasejo secret add some-secret
Added secret at 'some-secret'

$ pasejo secret list
some-secret

```
