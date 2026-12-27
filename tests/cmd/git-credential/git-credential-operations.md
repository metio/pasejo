Operations other than `get` are ignored, whether git names them today or adds
them later, and a `get` that names no host is answered with nothing.

```
$ pasejo store add --path store --name something
Store 'something' added at '[CWD]/store'

$ pasejo identity add --file some-identity --store something
Identity using file '[CWD]/some-identity' added

$ pasejo git-credential store

$ pasejo git-credential erase

$ pasejo git-credential some-later-operation

$ pasejo git-credential get

```
