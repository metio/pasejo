`store` and `erase` are refused on both streams, and a `get` without a server
URL or without a configured store is refused before anything is decrypted.

```
$ pasejo docker-credential version
docker-credential-pasejo (pasejo) [..]

$ pasejo docker-credential store
? 1
pasejo saves and removes no registry logins. Edit the secret with pasejo instead.
pasejo saves and removes no registry logins. Edit the secret with pasejo instead.

$ pasejo docker-credential erase
? 1
pasejo saves and removes no registry logins. Edit the secret with pasejo instead.
pasejo saves and removes no registry logins. Edit the secret with pasejo instead.

$ pasejo docker-credential get
? 1
no credentials server URL

$ pasejo docker-credential list
? 1
No store found in configuration. Run 'pasejo store add ...' first to add one
pasejo did not release a registry login; the reason is on standard error.

$ pasejo docker-credential login
? 2
error: invalid value 'login' for '<OPERATION>'
  [possible values: get, list, store, erase, version]

For more information, try '--help'.

```
