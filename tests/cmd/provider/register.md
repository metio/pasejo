`provider register --print` shows the claim secretspec reads, naming the
running executable, and writes nothing.

```
$ pasejo provider register --print
{
  "executable": "[..]",
  "environment": [
    "PASEJO_*",
    "PINENTRY_PROGRAM"
  ]
}

$ pasejo provider register --scheme Pasejo --print
? 1
Error: 'Pasejo' is not a valid secretspec provider scheme: it must start with a lowercase letter and contain only lowercase letters, digits and '-'.

$ pasejo provider register --scheme pasejo_work
? 1
Error: 'pasejo_work' is not a valid secretspec provider scheme: it must start with a lowercase letter and contain only lowercase letters, digits and '-'.

```
